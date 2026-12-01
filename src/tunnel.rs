//! The tunnel: one iroh connection between side A and side B, carrying
//! TCP as QUIC streams and UDP as unreliable QUIC datagrams.

use crate::config::{Config, Proto, Rule};
use anyhow::{Context, Result};
use bytes::Bytes;
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{Connection, RecvStream, SendStream, presets},
};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional, join},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};

const ALPN: &[u8] = b"p2p-ports/1";
/// Datagram header: port u16, flow u32, dir u8, packet id u16, fragment index u8, fragment count u8.
const HDR: usize = 11;
const TO_SHARED: u8 = 0;
const REPLY: u8 = 1;

pub type Status = Arc<Mutex<String>>;

pub fn set(status: &Status, msg: impl Into<String>) {
    let msg = msg.into();
    let mut s = status.lock().unwrap();
    if *s != msg {
        eprintln!("{msg}");
        *s = msg;
    }
}

/// Both keys come from the secret, so each side already knows the other's id.
pub fn keys(secret: &str, side: &str) -> (SecretKey, EndpointId) {
    let key = |s: &str| {
        let ctx = format!("p2p-ports v1 side {s}");
        SecretKey::from_bytes(&blake3::derive_key(&ctx, secret.trim().as_bytes()))
    };
    let other = if side == "A" { "B" } else { "A" };
    (key(side), key(other).public())
}

struct Shared {
    conn: Mutex<Option<Connection>>,
    allowed: HashSet<(Proto, u16)>,
    /// Flows we started (brought ports): (their port, flow) -> where to send replies.
    replies: Mutex<HashMap<(u16, u32), (Arc<UdpSocket>, SocketAddr)>>,
    /// Flows they started (shared ports): (our port, flow) -> socket talking to the local service.
    // ponytail: never pruned; a handful of sockets per stream session. Add idle expiry if it ever matters.
    upstream: Mutex<HashMap<(u16, u32), Arc<UdpSocket>>>,
    next_flow: AtomicU32,
    next_pkt: AtomicU16,
    status: Status,
}

impl Shared {
    fn conn(&self) -> Option<Connection> {
        self.conn.lock().unwrap().clone()
    }
}

/// Runs until `stop` resolves.
pub async fn run(cfg: Config, status: Status, stop: impl Future<Output = ()>) -> Result<()> {
    cfg.validate()?;
    let (me, peer) = keys(&cfg.secret, &cfg.side);
    let shared = Arc::new(Shared {
        conn: Mutex::new(None),
        allowed: cfg.shared()?.iter().map(|r| (r.proto, r.local)).collect(),
        replies: Mutex::default(),
        upstream: Mutex::default(),
        next_flow: AtomicU32::new(0),
        next_pkt: AtomicU16::new(0),
        status: status.clone(),
    });

    // Bind every local port first so a clash is reported right away.
    let mut tasks = JoinSet::new();
    for rule in cfg.brought()? {
        let addr = SocketAddr::from(([127, 0, 0, 1], rule.local));
        match rule.proto {
            Proto::Tcp => {
                let l = TcpListener::bind(addr).await.with_context(|| format!("tcp port {} is busy here", rule.local))?;
                tasks.spawn(bring_tcp(shared.clone(), l, rule));
            }
            Proto::Udp => {
                let s = UdpSocket::bind(addr).await.with_context(|| format!("udp port {} is busy here", rule.local))?;
                tasks.spawn(bring_udp(shared.clone(), Arc::new(s), rule));
            }
        }
    }
    tasks.spawn(watch_path(shared.clone()));

    set(&status, "starting");
    let ep = Endpoint::builder(presets::N0)
        .secret_key(me)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    set(&status, format!("side {} ready, looking for side {}", cfg.side, if cfg.side == "A" { "B" } else { "A" }));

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
    ep.close().await;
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
    while let Some(incoming) = ep.accept().await {
        let sh = sh.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            if conn.remote_id() != peer {
                conn.close(1u32.into(), b"wrong secret");
                return;
            }
            serve(sh, conn).await;
        });
    }
}

/// Handles one live connection until it closes.
async fn serve(sh: Arc<Shared>, conn: Connection) {
    *sh.conn.lock().unwrap() = Some(conn.clone());
    set(&sh.status, "connected");
    let streams = async {
        while let Ok((send, recv)) = conn.accept_bi().await {
            let sh = sh.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_stream(sh, send, recv).await {
                    eprintln!("tcp forward: {e:#}");
                }
            });
        }
    };
    let datagrams = async {
        let mut asm = Reassembler::default();
        while let Ok(d) = conn.read_datagram().await {
            if let Some((h, payload)) = asm.push(d) {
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
async fn serve_stream(sh: Arc<Shared>, send: SendStream, mut recv: RecvStream) -> Result<()> {
    let mut port = [0u8; 2];
    AsyncReadExt::read_exact(&mut recv, &mut port).await?;
    let port = u16::from_be_bytes(port);
    if !sh.allowed.contains(&(Proto::Tcp, port)) {
        eprintln!("refused tcp {port}: not shared");
        return Ok(());
    }
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    tcp.set_nodelay(true)?;
    copy_bidirectional(&mut tcp, &mut join(recv, send)).await?;
    Ok(())
}

/// Local TCP port that leads to the peer's port.
async fn bring_tcp(sh: Arc<Shared>, listener: TcpListener, rule: Rule) {
    loop {
        let Ok((mut tcp, _)) = listener.accept().await else { continue };
        let Some(conn) = sh.conn() else { continue }; // not connected: drop it
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let Ok((mut send, recv)) = conn.open_bi().await else { return };
            if AsyncWriteExt::write_all(&mut send, &rule.remote.to_be_bytes()).await.is_ok() {
                let _ = copy_bidirectional(&mut tcp, &mut join(recv, send)).await;
            }
        });
    }
}

/// Local UDP port that leads to the peer's port. Each local sender is its own flow.
async fn bring_udp(sh: Arc<Shared>, sock: Arc<UdpSocket>, rule: Rule) {
    let mut flows: HashMap<SocketAddr, u32> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    loop {
        // Errors here are per packet (e.g. Windows reports ICMP unreachable); keep going.
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        let flow = *flows.entry(from).or_insert_with(|| {
            let f = sh.next_flow.fetch_add(1, Ordering::Relaxed);
            sh.replies.lock().unwrap().insert((rule.remote, f), (sock.clone(), from));
            f
        });
        if let Some(conn) = sh.conn() {
            send_frags(&conn, rule.remote, flow, TO_SHARED, &sh.next_pkt, &buf[..n]);
        }
    }
}

struct Header {
    port: u16,
    flow: u32,
    dir: u8,
}

async fn handle_datagram(sh: &Arc<Shared>, h: Header, payload: Bytes) {
    if h.dir == REPLY {
        let target = sh.replies.lock().unwrap().get(&(h.port, h.flow)).cloned();
        if let Some((sock, addr)) = target {
            let _ = sock.send_to(&payload, addr).await;
        }
        return;
    }
    if !sh.allowed.contains(&(Proto::Udp, h.port)) {
        return;
    }
    let existing = sh.upstream.lock().unwrap().get(&(h.port, h.flow)).cloned();
    let sock = match existing {
        Some(s) => s,
        None => match open_upstream(sh, h.port, h.flow).await {
            Ok(s) => s,
            Err(e) => return eprintln!("udp {}: {e}", h.port),
        },
    };
    let _ = sock.send(&payload).await;
}

/// New socket to a local shared UDP service, with a task relaying its replies back.
async fn open_upstream(sh: &Arc<Shared>, port: u16, flow: u32) -> Result<Arc<UdpSocket>> {
    let sock = UdpSocket::bind(("127.0.0.1", 0)).await?;
    sock.connect(("127.0.0.1", port)).await?;
    let sock = Arc::new(sock);
    sh.upstream.lock().unwrap().insert((port, flow), sock.clone());
    let (sh, reader) = (sh.clone(), sock.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok(n) = reader.recv(&mut buf).await else { continue };
            if let Some(conn) = sh.conn() {
                send_frags(&conn, port, flow, REPLY, &sh.next_pkt, &buf[..n]);
            }
        }
    });
    Ok(sock)
}

/// Splits a UDP packet into datagrams that fit the current path.
fn send_frags(conn: &Connection, port: u16, flow: u32, dir: u8, pkt: &AtomicU16, data: &[u8]) {
    let max = conn.max_datagram_size().unwrap_or(1200).saturating_sub(HDR).max(256);
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![data] } else { data.chunks(max).collect() };
    let Ok(count) = u8::try_from(chunks.len()) else { return };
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

#[derive(Default)]
struct Reassembler {
    // ponytail: partial packets are dropped wholesale past 4096 entries; a lost fragment just ages out that way.
    parts: HashMap<(u16, u32, u8, u16), Vec<Option<Bytes>>>,
}

impl Reassembler {
    fn push(&mut self, d: Bytes) -> Option<(Header, Bytes)> {
        if d.len() < HDR {
            return None;
        }
        let port = u16::from_be_bytes([d[0], d[1]]);
        let flow = u32::from_be_bytes([d[2], d[3], d[4], d[5]]);
        let (dir, pkt) = (d[6], u16::from_be_bytes([d[7], d[8]]));
        let (idx, count) = (d[9] as usize, d[10] as usize);
        let h = Header { port, flow, dir };
        if count == 1 {
            return Some((h, d.slice(HDR..)));
        }
        if idx >= count {
            return None;
        }
        if self.parts.len() > 4096 {
            self.parts.clear();
        }
        let key = (port, flow, dir, pkt);
        let slot = self.parts.entry(key).or_insert_with(|| vec![None; count]);
        if slot.len() != count {
            return None;
        }
        slot[idx] = Some(d.slice(HDR..));
        if !slot.iter().all(Option::is_some) {
            return None;
        }
        let whole: Vec<u8> = self.parts.remove(&key)?.into_iter().flatten().flatten().collect();
        Some((h, whole.into()))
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

    #[test]
    fn reassembles_out_of_order() {
        let mut r = Reassembler::default();
        let (h, p) = r.push(frame(47998, 7, 1, 0, 1, b"one")).unwrap();
        assert_eq!((h.port, h.flow, &p[..]), (47998, 7, &b"one"[..]));
        assert!(r.push(frame(47998, 7, 2, 1, 2, b"world")).is_none());
        let (_, p) = r.push(frame(47998, 7, 2, 0, 2, b"hello ")).unwrap();
        assert_eq!(&p[..], b"hello world");
        assert!(r.push(frame(1, 1, 3, 5, 2, b"x")).is_none());
    }

    #[test]
    fn keys_pair_up() {
        let (a, b_id) = keys("maple-otter-42", "A");
        let (b, a_id) = keys("maple-otter-42", "B");
        assert_eq!(a.public(), a_id);
        assert_eq!(b.public(), b_id);
        assert_ne!(a.public(), b.public());
        assert_ne!(keys("other-secret", "A").0.public(), a.public());
    }
}
