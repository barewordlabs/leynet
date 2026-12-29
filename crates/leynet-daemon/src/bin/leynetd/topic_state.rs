use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::config::{max_topics, valid_topic_name};
use crate::{Failure, Result};

// The old owner image stores a 32-bit length followed by one raw checkpoint.
// Mark a named section in that length so old daemons reject it rather than
// opening it as an unrelated roster or checkpoint.
pub const NAMED_SECTION: u32 = 1 << 31;
const COUNT_BYTES: usize = 1;
const ENTRY_HEADER_BYTES: usize = 1 + 4;

#[derive(Default)]
pub enum TopicState {
    #[default]
    Empty,
    Single(Zeroizing<Vec<u8>>),
    Named(BTreeMap<String, Zeroizing<Vec<u8>>>),
}

impl TopicState {
    pub fn metadata_bytes(names: &[String]) -> usize {
        if names.len() < 2 {
            return 0;
        }
        COUNT_BYTES
            + names
                .iter()
                .map(|n| ENTRY_HEADER_BYTES + n.len())
                .sum::<usize>()
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(log) => log.len(),
            Self::Named(logs) => {
                COUNT_BYTES
                    + logs
                        .iter()
                        .map(|(n, log)| ENTRY_HEADER_BYTES + n.len() + log.len())
                        .sum::<usize>()
            }
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let flag = if matches!(self, Self::Named(_)) {
            NAMED_SECTION
        } else {
            0
        };
        out.extend_from_slice(&((self.len() as u32) | flag).to_be_bytes());
        match self {
            Self::Empty => (),
            Self::Single(log) => out.extend_from_slice(log),
            Self::Named(logs) => {
                out.push(logs.len() as u8);
                for (name, log) in logs {
                    out.push(name.len() as u8);
                    out.extend_from_slice(name.as_bytes());
                    out.extend_from_slice(&(log.len() as u32).to_be_bytes());
                    out.extend_from_slice(log);
                }
            }
        }
    }

    pub fn decode(named: bool, mut data: &[u8]) -> Result<Self> {
        if !named {
            return Ok(if data.is_empty() {
                Self::Empty
            } else {
                Self::Single(Zeroizing::new(data.to_vec()))
            });
        }
        let (&count, rest) = data.split_first().ok_or(Failure::Seal)?;
        if !(2..=max_topics()).contains(&usize::from(count)) {
            return Err(Failure::Seal);
        }
        data = rest;
        let mut logs = BTreeMap::new();
        for _ in 0..count {
            let (&name_len, rest) = data.split_first().ok_or(Failure::Seal)?;
            let (name, rest) = rest
                .split_at_checked(usize::from(name_len))
                .ok_or(Failure::Seal)?;
            let name = std::str::from_utf8(name).map_err(|_| Failure::Seal)?;
            if !valid_topic_name(name) || logs.contains_key(name) {
                return Err(Failure::Seal);
            }
            let (len, rest) = rest.split_first_chunk::<4>().ok_or(Failure::Seal)?;
            let len = u32::from_be_bytes(*len) as usize;
            let (log, rest) = rest.split_at_checked(len).ok_or(Failure::Seal)?;
            if log.is_empty() {
                return Err(Failure::Seal);
            }
            logs.insert(name.to_owned(), Zeroizing::new(log.to_vec()));
            data = rest;
        }
        if !data.is_empty() {
            return Err(Failure::Seal);
        }
        Ok(Self::Named(logs))
    }

    pub fn check_names(&self, names: &[String]) -> Result<()> {
        match self {
            Self::Empty => Ok(()),
            Self::Single(_) if names.len() == 1 => Ok(()),
            Self::Named(logs) if logs.keys().eq(names.iter()) => Ok(()),
            _ => Err(Failure::Topics),
        }
    }

    pub fn get(&self, name: &str) -> Option<&Zeroizing<Vec<u8>>> {
        match self {
            Self::Empty => None,
            Self::Single(log) => Some(log),
            Self::Named(logs) => logs.get(name),
        }
    }

    pub fn replace(&mut self, name: &str, data: &[u8]) {
        let data = Zeroizing::new(data.to_vec());
        match self {
            Self::Named(logs) => {
                logs.insert(name.to_owned(), data);
            }
            _ => *self = Self::Single(data),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_sections_preserve_legacy_bytes_and_bind_all_named_checkpoints() -> Result<()> {
        let single = TopicState::decode(false, b"legacy-checkpoint")?;
        let mut encoded = Vec::new();
        single.encode(&mut encoded);
        assert_eq!(
            encoded,
            [b"\x00\x00\x00\x11".as_slice(), b"legacy-checkpoint"].concat()
        );
        assert!(single.check_names(&["changes".into()]).is_ok());
        assert!(single.check_names(&[]).is_err());
        let names = ["changes".into(), "events".into()];
        assert!(single.check_names(&names).is_err());

        let mut named = TopicState::Named(BTreeMap::new());
        named.replace("events", b"pending");
        named.replace("changes", b"acknowledged");
        encoded.clear();
        named.encode(&mut encoded);
        let data = &encoded[4..];
        assert_eq!(data.len(), TopicState::metadata_bytes(&names) + 19);
        let named = TopicState::decode(true, data)?;
        named.check_names(&names)?;
        assert!(named.check_names(&[]).is_err());
        assert!(
            named
                .check_names(&["changes".into(), "other".into()])
                .is_err()
        );
        assert!(named.check_names(&["events".into()]).is_err());
        assert_eq!(named.get("changes").unwrap().as_slice(), b"acknowledged");
        assert_eq!(named.get("events").unwrap().as_slice(), b"pending");
        assert!(TopicState::decode(true, &data[..data.len() - 1]).is_err());
        encoded.push(0);
        assert!(TopicState::decode(true, &encoded[4..]).is_err());
        assert!(
            TopicState::decode(true, b"\x02\x01A\x00\x00\x00\x01a\x01A\x00\x00\x00\x01b").is_err()
        );
        Ok(())
    }
}
