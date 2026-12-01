use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

/// What the user types in the UI. Port lists are one entry per line:
///   share: "tcp 22", "udp 47998-48010", or on another device of this network: "udp 9296 192.168.1.50"
///   bring: "tcp 47989" (same port here) or "tcp 22:2222" (their 22 -> my 2222)
#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Config {
    pub secret: String,
    pub side: String, // "A" or "B"
    #[serde(default)]
    pub share: Vec<String>,
    #[serde(default)]
    pub bring: Vec<String>,
}

/// Shortest secret accepted. Keys are derived from it and the public keys are visible, so it must
/// resist offline guessing; the settings page generates 26 random base32 characters (130 bits).
pub const MIN_SECRET: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

pub const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// One forwarded port: the peer's `remote` port appears here on `local`. For a shared port, `host`
/// is where it is served: this computer, or another device on its network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rule {
    pub proto: Proto,
    pub host: IpAddr,
    pub remote: u16,
    pub local: u16,
}

impl Config {
    pub fn path() -> PathBuf {
        std::env::home_dir()
            .unwrap_or_default()
            .join(".config")
            .join("p2p-ports.json")
    }

    pub fn load(path: &PathBuf) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Writes the config readable only by this user: it holds the secret.
    pub fn save(&self, path: &PathBuf) -> Result<()> {
        if let Some(dir) = path.parent().filter(|d| !d.exists()) {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            b.create(dir)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?; // an older file may be 0644
        }
        std::io::Write::write_all(&mut f, serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.secret.trim().chars().count() < MIN_SECRET {
            bail!("secret must be at least {MIN_SECRET} characters; use Generate for a strong one");
        }
        if self.side != "A" && self.side != "B" {
            bail!("side must be A or B");
        }
        let mut shared = std::collections::HashSet::new();
        for r in self.shared()? {
            if !shared.insert((r.proto, r.local)) {
                bail!("{} port {} is shared twice", r.proto.name(), r.local);
            }
        }
        let mut seen = std::collections::HashSet::new();
        for r in self.brought()? {
            if !seen.insert((r.proto, r.local)) {
                bail!("local {} port {} is listed twice under bring", r.proto.name(), r.local);
            }
        }
        Ok(())
    }

    /// Ports the peer may open: on this machine, or on the device a line names. A share line names
    /// ports as they are served, so it takes no `:` mapping.
    pub fn shared(&self) -> Result<Vec<Rule>> {
        parse_all(&self.share, true)
    }

    /// Peer ports to open locally, always on 127.0.0.1.
    pub fn brought(&self) -> Result<Vec<Rule>> {
        parse_all(&self.bring, false)
    }
}

fn parse_all(lines: &[String], share: bool) -> Result<Vec<Rule>> {
    let mut out = Vec::new();
    for line in lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        out.extend(parse_line(line, share).with_context(|| format!("bad port line: {line:?}"))?);
    }
    Ok(out)
}

/// bring: "tcp 47984-47990", "udp 22:2222", "tcp 47984-47990:57984"
/// share: "tcp 22", "udp 9295-9297 192.168.1.50"
fn parse_line(line: &str, share: bool) -> Result<Vec<Rule>> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (proto, ports, host) = match words[..] {
        [p, ports] => (p, ports, LOCALHOST),
        [p, ports, host] if share => (p, ports, host.parse::<IpAddr>().context("the device must be an IP address")?),
        [_, _, _] => bail!("bring lines take no device address: brought ports open on this computer"),
        _ => bail!("expected '<tcp|udp> <port>'"),
    };
    if share && ports.contains(':') {
        bail!("share lines take no ':' mapping");
    }
    if host.is_unspecified() || host.is_multicast() {
        bail!("not a device address: {host}");
    }
    let proto = match proto.to_ascii_lowercase().as_str() {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => bail!("protocol must be tcp or udp"),
    };
    let (range, local_start) = match ports.trim().split_once(':') {
        Some((r, l)) => (r, Some(l.trim().parse::<u16>()?)),
        None => (ports.trim(), None),
    };
    let (start, end) = match range.split_once('-') {
        Some((a, b)) => (a.trim().parse::<u16>()?, b.trim().parse::<u16>()?),
        None => {
            let p = range.parse::<u16>()?;
            (p, p)
        }
    };
    if start == 0 || end < start {
        bail!("invalid port range");
    }
    let local_start = local_start.unwrap_or(start);
    (start..=end)
        .map(|remote| {
            let local = local_start
                .checked_add(remote - start)
                .filter(|p| *p != 0)
                .context("local port out of range")?;
            Ok(Rule { proto, host, remote, local })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines() {
        let rule = |proto, host, remote, local| Rule { proto, host, remote, local };
        let lan: IpAddr = "192.168.1.50".parse().unwrap();
        assert_eq!(parse_line("tcp 22", false).unwrap(), vec![rule(Proto::Tcp, LOCALHOST, 22, 22)]);
        assert_eq!(parse_line("UDP 22:2222", false).unwrap(), vec![rule(Proto::Udp, LOCALHOST, 22, 2222)]);
        let r = parse_line("udp 47998-48000:57998", false).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[2], rule(Proto::Udp, LOCALHOST, 48000, 58000));
        assert!(parse_line("icmp 1", false).is_err());
        assert!(parse_line("tcp 10-5", false).is_err());
        assert!(parse_line("tcp 65535:65535", false).is_ok());
        assert!(parse_line("tcp 65534-65535:65535", false).is_err());
        // a shared port on another device of this network
        let r = parse_line("udp 9295-9297 192.168.1.50", true).unwrap();
        assert_eq!(r, vec![rule(Proto::Udp, lan, 9295, 9295), rule(Proto::Udp, lan, 9296, 9296), rule(Proto::Udp, lan, 9297, 9297)]);
        assert_eq!(parse_line("tcp 9295 fe80::1", true).unwrap()[0].host, "fe80::1".parse::<IpAddr>().unwrap());
        assert!(parse_line("tcp 9295 ps5.local", true).is_err()); // IP addresses only
        assert!(parse_line("tcp 9295 0.0.0.0", true).is_err());
        assert!(parse_line("tcp 9295 192.168.1.50", false).is_err()); // bring takes no device
        assert!(parse_line("tcp 22:2222", true).is_err()); // share takes no mapping
    }

    fn cfg(share: &[&str], bring: &[&str]) -> Config {
        Config {
            secret: "abcdefghijklmnopqrstuvwxyz".into(),
            side: "A".into(),
            share: share.iter().map(|s| s.to_string()).collect(),
            bring: bring.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn validates() {
        assert!(cfg(&["tcp 22"], &["tcp 22:2222", "udp 2222"]).validate().is_ok());
        assert!(cfg(&["tcp 22:2222"], &[]).validate().is_err()); // share takes no mapping
        assert!(cfg(&[], &["tcp 22:2222", "tcp 23:2222"]).validate().is_err()); // same local port twice
        assert!(cfg(&["tcp 9295 192.168.1.50"], &[]).validate().is_ok());
        assert!(cfg(&["tcp 9295 192.168.1.50", "tcp 9295"], &[]).validate().is_err()); // one port, two places
        let mut short = cfg(&[], &[]);
        short.secret = "too-short".into();
        assert!(short.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn saves_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("p2p-ports-test-{}", std::process::id()));
        let path = dir.join("sub").join("c.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        cfg(&[], &[]).save(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(Config::load(&path).unwrap().secret, "abcdefghijklmnopqrstuvwxyz");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
