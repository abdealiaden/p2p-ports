use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// What the user types in the UI. Port lists are one entry per line:
///   share: "tcp 22", "udp 47998-48010"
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

/// One forwarded port: the peer's `remote` port appears here on `local`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rule {
    pub proto: Proto,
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
        self.shared()?;
        let mut seen = std::collections::HashSet::new();
        for r in self.brought()? {
            if !seen.insert((r.proto, r.local)) {
                bail!("local {} port {} is listed twice under bring", r.proto.name(), r.local);
            }
        }
        Ok(())
    }

    /// Ports the peer may open on this machine. A share line names ports as they are here, so it
    /// takes no `:` mapping.
    pub fn shared(&self) -> Result<Vec<Rule>> {
        if let Some(l) = self.share.iter().find(|l| l.contains(':')) {
            bail!("share lines take no ':' mapping: {l:?}");
        }
        parse_all(&self.share)
    }

    /// Peer ports to open locally.
    pub fn brought(&self) -> Result<Vec<Rule>> {
        parse_all(&self.bring)
    }
}

fn parse_all(lines: &[String]) -> Result<Vec<Rule>> {
    let mut out = Vec::new();
    for line in lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        out.extend(parse_line(line).with_context(|| format!("bad port line: {line:?}"))?);
    }
    Ok(out)
}

/// "tcp 47984-47990" or "udp 22:2222" or "tcp 47984-47990:57984"
fn parse_line(line: &str) -> Result<Vec<Rule>> {
    let (proto, ports) = line.split_once(char::is_whitespace).context("expected '<tcp|udp> <port>'")?;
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
            Ok(Rule { proto, remote, local })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines() {
        let r = parse_line("tcp 22").unwrap();
        assert_eq!(r, vec![Rule { proto: Proto::Tcp, remote: 22, local: 22 }]);
        let r = parse_line("UDP 22:2222").unwrap();
        assert_eq!(r, vec![Rule { proto: Proto::Udp, remote: 22, local: 2222 }]);
        let r = parse_line("udp 47998-48000:57998").unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[2], Rule { proto: Proto::Udp, remote: 48000, local: 58000 });
        assert!(parse_line("icmp 1").is_err());
        assert!(parse_line("tcp 10-5").is_err());
        assert!(parse_line("tcp 65535:65535").is_ok());
        assert!(parse_line("tcp 65534-65535:65535").is_err());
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
