//! The tunnel: one iroh connection between side A and side B, carrying
//! TCP as QUIC streams and UDP as unreliable QUIC datagrams.

use crate::config::{Config, LOCALHOST, Proto, Rule};
use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{Connection, RecvStream, SendStream, presets},
};
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional, join},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
};

const ALPN: &[u8] = b"p2p-ports/2";
/// Datagram header: port u16, flow u32, dir u8, packet id u16, fragment index u8, fragment count u8.
const HDR: usize = 11;
const TO_SHARED: u8 = 0;
const REPLY: u8 = 1;

/// Limits that keep a misbehaving peer or local app from exhausting this machine.
const MAX_UPSTREAM: usize = 256; // UDP flows the peer may open to our shared ports at once
const UPSTREAM_IDLE: Duration = Duration::from_secs(120); // a flow with no traffic either way is closed
const MAX_LOCAL_FLOWS: usize = 1024; // local UDP senders per brought port
const MAX_STREAMS: usize = 128; // TCP connections the peer may have open to us at once
const PORT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FRAGMENTS: usize = 64; // 64 x ~1.2 KB covers any UDP packet a game stream sends
const MAX_PARTIAL: usize = 256; // packets waiting for their remaining fragments
const PARTIAL_TTL: Duration = Duration::from_secs(2);
const UDP_BUF: usize = 65536;

pub type Status = Arc<Mutex<String>>;

pub fn set(status: &Status, msg: impl Into<String>) {
    let msg = msg.into();
    let mut s = status.lock().unwrap();
    if *s != msg {
        eprintln!("{msg}");
        *s = msg;
    }
}

/// Both keys come from the secret, so each side already knows the other's id. The public keys are
/// visible (published for discovery), so the derivation is a slow memory-hard hash: guessing the
/// secret offline from a key costs an argon2id run per guess. The real protection is a long random
/// secret, which the settings page generates.
pub fn keys(secret: &str, side: &str) -> Result<(SecretKey, EndpointId)> {
    let other = if side == "A" { "B" } else { "A" };
    Ok((derive(secret, side)?, derive(secret, other)?.public()))
}

fn derive(secret: &str, side: &str) -> Result<SecretKey> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|e| anyhow!("argon2 params: {e}"))?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret.trim().as_bytes(), format!("p2p-ports v2 side {side}").as_bytes(), &mut out)
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(SecretKey::from_bytes(&out))
}

struct Upstream {
    sock: Arc<UdpSocket>,
    last: AtomicU64, // ms since `epoch`, last packet sent through this flow
}

struct Shared {
    conn: Mutex<Option<Connection>>,
    /// Shared ports and where each is served (this computer or a device on its network).
    allowed: HashMap<(Proto, u16), IpAddr>,
    /// Flows we started (brought ports): (their port, flow) -> where to send replies.
    replies: Mutex<HashMap<(u16, u32), (Arc<UdpSocket>, SocketAddr)>>,
    /// Flows they started (shared ports): (our port, flow) -> socket talking to the local service.
    upstream: Mutex<HashMap<(u16, u32), Arc<Upstream>>>,
    /// Reader tasks of `upstream` sockets, aborted when the tunnel stops.
    readers: Mutex<JoinSet<()>>,
    streams: Arc<Semaphore>,
    next_flow: AtomicU32,
    next_pkt: AtomicU16,
    epoch: Instant,
    status: Status,
}

impl Shared {
    fn conn(&self) -> Option<Connection> {
        self.conn.lock().unwrap().clone()
    }
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }
}

/// Runs until `stop` resolves.
pub async fn run(cfg: Config, status: Status, stop: impl Future<Output = ()>) -> Result<()> {
    cfg.validate()?;
    let shared = Arc::new(Shared {
        conn: Mutex::new(None),
        allowed: cfg.shared()?.iter().map(|r| ((r.proto, r.local), r.host)).collect(),
        replies: Mutex::default(),
        upstream: Mutex::default(),
        readers: Mutex::new(JoinSet::new()),
        streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        // Random start, so flow ids from a restarted side don't land on the peer's old flows.
        next_flow: AtomicU32::new(rand::random()),
        next_pkt: AtomicU16::new(0),
        epoch: Instant::now(),
        status: status.clone(),
    });

    // Bind every local port first so a clash is reported right away.
    let mut tasks = JoinSet::new();
    if let Err(e) = bind_all(&shared, &cfg.brought()?, &mut tasks).await {
        tasks.shutdown().await;
        return Err(e);
    }
    tasks.spawn(watch_path(shared.clone()));

    set(&status, "starting");
    let (secret, side) = (cfg.secret.clone(), cfg.side.clone());
    let (me, peer) = tokio::task::spawn_blocking(move || keys(&secret, &side)).await??;
    let ep = Endpoint::builder(presets::N0).secret_key(me).alpns(vec![ALPN.to_vec()]).bind().await?;
    let other = if cfg.side == "A" { "B" } else { "A" };
    set(&status, format!("side {} ready, looking for side {other}", cfg.side));

    let main = async {
        if cfg.side == "A" {
            dial(&ep, peer, &shared).await
        } else {
            listen(&ep, peer, &shared).await
        }
    };
    tokio::select! {
        _ = main => {}
        _ = stop => {}
    }
    // Close everything this run opened so a restart can bind the same ports again.
    ep.close().await;
    shared.conn.lock().unwrap().take();
    tasks.shutdown().await;
    let mut readers = std::mem::take(&mut *shared.readers.lock().unwrap());
    readers.shutdown().await;
    shared.upstream.lock().unwrap().clear();
    shared.replies.lock().unwrap().clear();
    Ok(())
}

async fn bind_all(sh: &Arc<Shared>, rules: &[Rule], tasks: &mut JoinSet<()>) -> Result<()> {
    for &rule in rules {
        let addr = SocketAddr::from(([127, 0, 0, 1], rule.local));
        match rule.proto {
            Proto::Tcp => {
                let l = TcpListener::bind(addr).await.with_context(|| format!("tcp port {} is busy here", rule.local))?;
                tasks.spawn(bring_tcp(sh.clone(), l, rule));
            }
            Proto::Udp => {
                let s = UdpSocket::bind(addr).await.with_context(|| format!("udp port {} is busy here", rule.local))?;
                tasks.spawn(bring_udp(sh.clone(), Arc::new(s), rule));
            }
        }
    }
    Ok(())
}

/// Side A keeps dialing side B.
async fn dial(ep: &Endpoint, peer: EndpointId, sh: &Arc<Shared>) {
    loop {
        match ep.connect(peer, ALPN).await {
            Ok(conn) => serve(sh.clone(), conn).await,
            Err(e) => set(&sh.status, format!("waiting for side B ({e})")),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Side B accepts side A, and only side A.
async fn listen(ep: &Endpoint, peer: EndpointId, sh: &Arc<Shared>) {
    let mut conns = JoinSet::new();
    while let Some(incoming) = ep.accept().await {
        while conns.try_join_next().is_some() {}
        let sh = sh.clone();
        conns.spawn(async move {
            let Ok(conn) = incoming.await else { return };
            if conn.remote_id() != peer {
                conn.close(1u32.into(), b"wrong secret");
                return;
            }
            serve(sh, conn).await;
        });
    }
}

/// Handles one live connection until it closes. A newer connection from the peer replaces it.
async fn serve(sh: Arc<Shared>, conn: Connection) {
    if let Some(old) = sh.conn.lock().unwrap().replace(conn.clone()) {
        old.close(0u32.into(), b"replaced");
    }
    set(&sh.status, "connected");
    let streams = async {
        while let Ok((send, recv)) = conn.accept_bi().await {
            let Ok(permit) = sh.streams.clone().try_acquire_owned() else {
                eprintln!("too many tcp connections from the peer, refusing one");
                let mut send = send;
                let _ = send.reset(2u32.into());
                continue;
            };
            let sh = sh.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_stream(sh, send, recv).await {
                    eprintln!("tcp forward: {e:#}");
                }
                drop(permit);
            });
        }
    };
    let datagrams = async {
        let mut asm = Reassembler::default();
        while let Ok(d) = conn.read_datagram().await {
            let Some(h) = Header::parse(&d) else { continue };
            // Drop what we would refuse anyway before it can take reassembly memory.
            let wanted = if h.dir == REPLY {
                sh.replies.lock().unwrap().contains_key(&(h.port, h.flow))
            } else {
                sh.allowed.contains_key(&(Proto::Udp, h.port))
            };
            if !wanted {
                continue;
            }
            if let Some(payload) = asm.push(&h, d) {
                handle_datagram(&sh, h, payload).await;
            }
        }
    };
    tokio::join!(streams, datagrams);
    let mut cur = sh.conn.lock().unwrap();
    if cur.as_ref().map(|c| c.stable_id()) == Some(conn.stable_id()) {
        *cur = None;
        drop(cur);
        set(&sh.status, "disconnected, retrying");
    }
}

/// A TCP connection the peer opened to one of our shared ports.
async fn serve_stream(sh: Arc<Shared>, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let mut port = [0u8; 2];
    tokio::time::timeout(PORT_HEADER_TIMEOUT, AsyncReadExt::read_exact(&mut recv, &mut port))
        .await
        .context("peer sent no port")??;
    let port = u16::from_be_bytes(port);
    let Some(&host) = sh.allowed.get(&(Proto::Tcp, port)) else {
        let _ = send.reset(3u32.into());
        anyhow::bail!("refused tcp {port}: not shared");
    };
    let mut tcp = match TcpStream::connect((host, port)).await {
        Ok(t) => t,
        Err(e) => {
            let _ = send.reset(4u32.into());
            return Err(e.into());
        }
    };
    tcp.set_nodelay(true)?;
    pipe(&mut tcp, send, recv).await;
    Ok(())
}

/// Copies both ways. On an error the QUIC side is reset, so the other end sees a broken
/// connection instead of a clean end of stream.
async fn pipe(tcp: &mut TcpStream, send: SendStream, recv: RecvStream) {
    let mut quic = join(recv, send);
    if copy_bidirectional(tcp, &mut quic).await.is_err() {
        let (_, mut send) = quic.into_inner();
        let _ = send.reset(5u32.into());
    }
}

/// Local TCP port that leads to the peer's port.
async fn bring_tcp(sh: Arc<Shared>, listener: TcpListener, rule: Rule) {
    loop {
        let mut tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(e) => {
                // e.g. out of file descriptors: back off instead of spinning
                eprintln!("tcp {}: accept failed: {e}", rule.local);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(conn) = sh.conn() else { continue }; // not connected: drop it
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let Ok((mut send, recv)) = conn.open_bi().await else { return };
            if AsyncWriteExt::write_all(&mut send, &rule.remote.to_be_bytes()).await.is_ok() {
                pipe(&mut tcp, send, recv).await;
            }
        });
    }
}

/// Local UDP port that leads to the peer's port. Each local sender is its own flow.
async fn bring_udp(sh: Arc<Shared>, sock: Arc<UdpSocket>, rule: Rule) {
    // ponytail: flows of a local sender are kept for the whole run (capped); sweep idle ones if needed.
    let mut flows: HashMap<SocketAddr, u32> = HashMap::new();
    let mut buf = vec![0u8; UDP_BUF];
    loop {
        // Errors here are per packet (e.g. Windows reports ICMP unreachable); keep going.
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        let flow = match flows.get(&from) {
            Some(f) => *f,
            None if flows.len() >= MAX_LOCAL_FLOWS => continue,
            None => {
                let f = sh.next_flow.fetch_add(1, Ordering::Relaxed);
                sh.replies.lock().unwrap().insert((rule.remote, f), (sock.clone(), from));
                flows.insert(from, f);
                f
            }
        };
        if let Some(conn) = sh.conn() {
            send_frags(&conn, rule.remote, flow, TO_SHARED, &sh.next_pkt, &buf[..n]);
        }
    }
}

async fn handle_datagram(sh: &Arc<Shared>, h: Header, payload: Bytes) {
    if h.dir == REPLY {
        let target = sh.replies.lock().unwrap().get(&(h.port, h.flow)).cloned();
        if let Some((sock, addr)) = target {
            let _ = sock.send_to(&payload, addr).await;
        }
        return;
    }
    let existing = sh.upstream.lock().unwrap().get(&(h.port, h.flow)).cloned();
    let up = match existing {
        Some(u) => u,
        None => match open_upstream(sh, h.port, h.flow).await {
            Ok(Some(u)) => u,
            Ok(None) => return, // too many flows
            Err(e) => return eprintln!("udp {}: {e}", h.port),
        },
    };
    up.last.store(sh.now_ms(), Ordering::Relaxed);
    let _ = up.sock.send(&payload).await;
}

/// New socket to a local shared UDP service, with a task relaying its replies back until the flow
/// has been idle for UPSTREAM_IDLE.
async fn open_upstream(sh: &Arc<Shared>, port: u16, flow: u32) -> Result<Option<Arc<Upstream>>> {
    if sh.upstream.lock().unwrap().len() >= MAX_UPSTREAM {
        eprintln!("udp {port}: too many flows from the peer, dropping a new one");
        return Ok(None);
    }
    let host = sh.allowed.get(&(Proto::Udp, port)).copied().unwrap_or(LOCALHOST);
    // Loopback for this computer; any local address to reach another device on the network.
    let bind: IpAddr = match host {
        h if h.is_loopback() => h,
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let sock = UdpSocket::bind((bind, 0)).await?;
    sock.connect((host, port)).await?;
    let up = Arc::new(Upstream { sock: Arc::new(sock), last: AtomicU64::new(sh.now_ms()) });
    sh.upstream.lock().unwrap().insert((port, flow), up.clone());
    let (sh2, reader) = (sh.clone(), up.clone());
    sh.readers.lock().unwrap().spawn(async move {
        let mut buf = vec![0u8; UDP_BUF];
        loop {
            match tokio::time::timeout(UPSTREAM_IDLE, reader.sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    reader.last.store(sh2.now_ms(), Ordering::Relaxed);
                    if let Some(conn) = sh2.conn() {
                        send_frags(&conn, port, flow, REPLY, &sh2.next_pkt, &buf[..n]);
                    }
                }
                Ok(Err(_)) => {} // e.g. ICMP unreachable for the last packet sent
                Err(_) => {
                    let idle = sh2.now_ms().saturating_sub(reader.last.load(Ordering::Relaxed));
                    if idle >= UPSTREAM_IDLE.as_millis() as u64 {
                        break;
                    }
                }
            }
        }
        sh2.upstream.lock().unwrap().remove(&(port, flow));
    });
    Ok(Some(up))
}

/// Splits a UDP packet into datagrams that fit the current path.
fn send_frags(conn: &Connection, port: u16, flow: u32, dir: u8, pkt: &AtomicU16, data: &[u8]) {
    let max = conn.max_datagram_size().unwrap_or(1200).saturating_sub(HDR).max(256);
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![data] } else { data.chunks(max).collect() };
    if chunks.len() > MAX_FRAGMENTS {
        return;
    }
    let count = chunks.len() as u8;
    let id = pkt.fetch_add(1, Ordering::Relaxed);
    for (i, chunk) in chunks.iter().enumerate() {
        let mut b = Vec::with_capacity(HDR + chunk.len());
        b.extend_from_slice(&port.to_be_bytes());
        b.extend_from_slice(&flow.to_be_bytes());
        b.push(dir);
        b.extend_from_slice(&id.to_be_bytes());
        b.push(i as u8);
        b.push(count);
        b.extend_from_slice(chunk);
        let _ = conn.send_datagram(b.into());
    }
}

struct Header {
    port: u16,
    flow: u32,
    dir: u8,
    pkt: u16,
    idx: usize,
    count: usize,
}

impl Header {
    fn parse(d: &[u8]) -> Option<Header> {
        if d.len() < HDR {
            return None;
        }
        let h = Header {
            port: u16::from_be_bytes([d[0], d[1]]),
            flow: u32::from_be_bytes([d[2], d[3], d[4], d[5]]),
            dir: d[6],
            pkt: u16::from_be_bytes([d[7], d[8]]),
            idx: d[9] as usize,
            count: d[10] as usize,
        };
        let ok = (h.dir == TO_SHARED || h.dir == REPLY) && h.count >= 1 && h.count <= MAX_FRAGMENTS && h.idx < h.count;
        ok.then_some(h)
    }
}

struct Partial {
    started: Instant,
    parts: Vec<Option<Bytes>>,
}

#[derive(Default)]
struct Reassembler {
    partial: HashMap<(u16, u32, u8, u16), Partial>,
}

impl Reassembler {
    /// Takes a datagram with a parsed header; returns the whole packet once all fragments arrived.
    fn push(&mut self, h: &Header, d: Bytes) -> Option<Bytes> {
        if h.count == 1 {
            return Some(d.slice(HDR..));
        }
        let now = Instant::now();
        let key = (h.port, h.flow, h.dir, h.pkt);
        if !self.partial.contains_key(&key) && self.partial.len() >= MAX_PARTIAL {
            self.partial.retain(|_, p| now.duration_since(p.started) < PARTIAL_TTL);
            if self.partial.len() >= MAX_PARTIAL {
                return None; // full of fresh partial packets: drop this one
            }
        }
        let slot = self.partial.entry(key).or_insert_with(|| Partial { started: now, parts: vec![None; h.count] });
        // A stale or mismatched slot is an old packet with a reused id: start over.
        if slot.parts.len() != h.count || now.duration_since(slot.started) >= PARTIAL_TTL {
            *slot = Partial { started: now, parts: vec![None; h.count] };
        }
        // Copy, so a kept fragment doesn't pin the whole receive buffer behind it.
        slot.parts[h.idx] = Some(Bytes::copy_from_slice(&d[HDR..]));
        if !slot.parts.iter().all(Option::is_some) {
            return None;
        }
        let whole: Vec<u8> = self.partial.remove(&key)?.parts.into_iter().flatten().flatten().collect();
        Some(whole.into())
    }
}

/// Keeps the status line saying whether traffic goes direct or through the relay.
async fn watch_path(sh: Arc<Shared>) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(conn) = sh.conn() else { continue };
        let paths = conn.paths();
        let msg = match paths.iter().find(|p| p.is_selected()) {
            Some(p) if p.is_ip() => format!("connected: direct, {} ms", p.rtt().as_millis()),
            Some(p) => format!("connected: via relay (slow), {} ms", p.rtt().as_millis()),
            None => "connected".to_string(),
        };
        set(&sh.status, msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(port: u16, flow: u32, pkt: u16, idx: u8, count: u8, body: &[u8]) -> Bytes {
        let mut b = port.to_be_bytes().to_vec();
        b.extend_from_slice(&flow.to_be_bytes());
        b.push(TO_SHARED);
        b.extend_from_slice(&pkt.to_be_bytes());
        b.extend_from_slice(&[idx, count]);
        b.extend_from_slice(body);
        b.into()
    }

    fn push(r: &mut Reassembler, f: Bytes) -> Option<Bytes> {
        let h = Header::parse(&f)?;
        r.push(&h, f)
    }

    #[test]
    fn reassembles_out_of_order() {
        let mut r = Reassembler::default();
        assert_eq!(&push(&mut r, frame(47998, 7, 1, 0, 1, b"one")).unwrap()[..], b"one");
        assert!(push(&mut r, frame(47998, 7, 2, 1, 2, b"world")).is_none());
        assert_eq!(&push(&mut r, frame(47998, 7, 2, 0, 2, b"hello ")).unwrap()[..], b"hello world");
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(Header::parse(&frame(1, 1, 3, 5, 2, b"x")).is_none()); // index past count
        assert!(Header::parse(&frame(1, 1, 3, 0, 0, b"x")).is_none()); // zero fragments
        assert!(Header::parse(&frame(1, 1, 3, 0, (MAX_FRAGMENTS + 1) as u8, b"x")).is_none());
        let mut bad_dir = frame(1, 1, 3, 0, 1, b"x").to_vec();
        bad_dir[6] = 9;
        assert!(Header::parse(&bad_dir).is_none());
        assert!(Header::parse(&[0u8; HDR - 1]).is_none());
    }

    #[test]
    fn partial_packets_are_bounded() {
        let mut r = Reassembler::default();
        for i in 0..(MAX_PARTIAL as u16 + 50) {
            assert!(push(&mut r, frame(1, 1, i, 0, 2, b"a")).is_none());
        }
        assert_eq!(r.partial.len(), MAX_PARTIAL);
        // a packet already in progress can still complete
        assert_eq!(&push(&mut r, frame(1, 1, 0, 1, 2, b"b")).unwrap()[..], b"ab");
    }

    #[test]
    fn stale_fragment_is_not_spliced() {
        let mut r = Reassembler::default();
        assert!(push(&mut r, frame(1, 1, 9, 0, 2, b"old-")).is_none());
        r.partial.values_mut().for_each(|p| p.started -= PARTIAL_TTL);
        assert!(push(&mut r, frame(1, 1, 9, 1, 2, b"new")).is_none()); // old half was discarded
        assert_eq!(&push(&mut r, frame(1, 1, 9, 0, 2, b"fresh-")).unwrap()[..], b"fresh-new");
    }

    #[test]
    fn keys_pair_up() {
        let (a, b_id) = keys("maple-otter-sunset-42", "A").unwrap();
        let (b, a_id) = keys("maple-otter-sunset-42", "B").unwrap();
        assert_eq!(a.public(), a_id);
        assert_eq!(b.public(), b_id);
        assert_ne!(a.public(), b.public());
        assert_ne!(keys("another-secret-entirely", "A").unwrap().0.public(), a.public());
    }
}
