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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Proto {
    Tcp,
    Udp,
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

    pub fn save(&self, path: &PathBuf) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.secret.trim().len() < 8 {
            bail!("secret must be at least 8 characters");
        }
        if self.side != "A" && self.side != "B" {
            bail!("side must be A or B");
        }
        self.shared()?;
        self.brought()?;
        Ok(())
    }

    /// Ports the peer may open on this machine.
    pub fn shared(&self) -> Result<Vec<Rule>> {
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
}
