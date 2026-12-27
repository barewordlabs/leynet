//! Issues passes for a meeting point and checks them (`LNP1`). See
//! [`leynet_core::pass`].

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use leynet_core::pass::{Holder, MeetingPass};
use leynet_core::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The most keys that one meeting point knows. It may have to try all of them.
const KEYS: usize = 8;

/// Signs passes. Only the operator of a meeting point has this, not the meeting point.
pub struct PassIssuer(Ed25519KeyPair);

impl PassIssuer {
    /// A new secret for [`Self::from_secret`]. Whoever has it can issue passes.
    pub fn secret() -> Result<Zeroizing<[u8; 32]>> {
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::fill(&mut secret[..]).map_err(|_| Error::Entropy)?;
        Ok(secret)
    }

    pub fn from_secret(secret: &[u8; 32]) -> Result<Self> {
        let pair = Ed25519KeyPair::from_seed_unchecked(secret);
        pair.map(Self).map_err(|_| Error::Configuration)
    }

    /// What a meeting point has to know. See [`Passes::new`].
    pub fn public_key(&self) -> [u8; 32] {
        let mut key = [0; 32];
        key.copy_from_slice(self.0.public_key().as_ref());
        key
    }

    /// A pass that is valid before `until`, a Unix time in seconds.
    pub fn issue(&self, holder: Holder, until: u64) -> Result<MeetingPass> {
        let unsigned = MeetingPass::new(holder, until, &[0; 64]);
        let signature = self.0.sign(&unsigned.message());
        let signature = signature.as_ref().try_into().map_err(|_| Error::State)?;
        Ok(MeetingPass::new(holder, until, signature))
    }
}

/// Turns whatever an operator calls somebody, such as a license number, into a holder.
/// A meeting point sees only that.
pub fn holder_of(name: &str) -> Holder {
    let hash = Sha256::new()
        .chain_update(b"leynet/v1/pass-holder\0")
        .chain_update(name)
        .finalize();
    let mut holder = Holder::default();
    holder.copy_from_slice(&hash[..16]);
    holder
}

/// Which passes a meeting point accepts.
#[derive(Clone, Debug)]
pub struct Passes {
    keys: Vec<[u8; 32]>,
    blocked: HashSet<Holder>,
}

impl Passes {
    /// `keys` are the public keys of those who issue passes. There has to be one, or
    /// nobody could use the meeting point.
    pub fn new(
        keys: impl IntoIterator<Item = [u8; 32]>,
        blocked: impl IntoIterator<Item = Holder>,
    ) -> Result<Self> {
        let keys: Vec<_> = keys.into_iter().take(KEYS + 1).collect();
        if !(1..=KEYS).contains(&keys.len()) {
            return Err(Error::Configuration);
        }
        let blocked = blocked.into_iter().collect();
        Ok(Self { keys, blocked })
    }

    /// The same from hex digits in settings. `None` without keys: then everybody can use
    /// the meeting point.
    pub fn from_text(keys: &[String], blocked: &[String]) -> Result<Option<Self>> {
        fn read<const N: usize>(text: &[String]) -> Result<Vec<[u8; N]>> {
            let read = |text: &String| {
                let mut out = [0; N];
                hex::decode_to_slice(text.trim(), &mut out).map(|()| out)
            };
            let all: std::result::Result<_, _> = text.iter().map(read).collect();
            all.map_err(|_| Error::Configuration)
        }
        match (keys, blocked) {
            ([], []) => Ok(None),
            _ => Self::new(read(keys)?, read(blocked)?).map(Some),
        }
    }

    pub(super) fn accepts(&self, pass: &MeetingPass) -> bool {
        let (message, signature) = (pass.message(), pass.signature());
        let signed = |key: &[u8; 32]| {
            let key = UnparsedPublicKey::new(&ED25519, key);
            key.verify(&message, signature).is_ok()
        };
        !is_over(pass.until())
            && !self.blocked.contains(&pass.holder())
            && self.keys.iter().any(signed)
    }
}

/// Whether a pass that is valid before `until` is over. A clock that shows a time before
/// 1970 proves nothing, so then everything is.
pub(super) fn is_over(until: u64) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(true, |now| now.as_secs() >= until)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_pass_of_a_known_issuer_counts_and_only_in_its_time() -> Result<()> {
        let [ours, other] = [[1; 32], [2; 32]].map(|secret| PassIssuer::from_secret(&secret));
        let (ours, other) = (ours?, other?);
        let (one, two) = (holder_of("one"), holder_of("two"));
        let passes = Passes::new([[7; 32], ours.public_key()], [two])?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_err(|_| Error::State)?.as_secs();

        let good = ours.issue(one, now + 60)?;
        assert!(passes.accepts(&good));
        assert!(
            !passes.accepts(&other.issue(one, now + 60)?),
            "another issuer"
        );
        assert!(!passes.accepts(&ours.issue(one, now)?), "it is over");
        assert!(!passes.accepts(&ours.issue(two, now + 60)?), "blocked");
        // Nobody can change what it says, or make one from nothing.
        for at in 4..good.as_bytes().len() {
            let mut bytes = *good.as_bytes();
            bytes[at] ^= 1;
            assert!(!passes.accepts(&MeetingPass::decode(&bytes)?), "{at}");
        }
        assert!(Passes::new([], []).is_err() && Passes::new([[7; 32]; 9], []).is_err());

        let [key, wrong] = [ours.public_key(), other.public_key()].map(hex::encode);
        let block = hex::encode(one);
        let read = |keys: &[&String], blocked: &[&String]| {
            let own = |text: &[&String]| text.iter().map(|t| t.to_string()).collect::<Vec<_>>();
            Passes::from_text(&own(keys), &own(blocked))
        };
        assert!(read(&[], &[])?.is_none());
        assert!(read(&[&wrong, &key], &[])?.is_some_and(|p| p.accepts(&good)));
        assert!(read(&[&key], &[&block])?.is_some_and(|p| !p.accepts(&good)));
        // A mistake must not open it to everybody.
        assert!(read(&[], &[&block]).is_err());
        assert!(read(&[&block], &[]).is_err() && read(&[&key], &[&key]).is_err());
        assert_ne!(PassIssuer::secret()?, PassIssuer::secret()?);
        Ok(())
    }

    #[test]
    fn settings_hold_a_pass_as_text_and_errors_do_not_repeat_it() -> Result<()> {
        let pass = PassIssuer::from_secret(&[1; 32])?.issue([7; 16], 1)?;
        let text = serde_json::to_string(&pass).map_err(|_| Error::State)?;
        assert_eq!(serde_json::from_str::<MeetingPass>(&text).ok(), Some(pass));
        let damaged = text.replace("4c4e5031", "4c4e5032");
        let error = serde_json::from_str::<MeetingPass>(&damaged).err();
        let error = error.ok_or(Error::State)?.to_string();
        assert!(!error.contains("0707"), "{error}");
        Ok(())
    }

    /// Other programs issue passes, too. They need the same bytes for the same secret.
    #[test]
    fn a_pass_is_the_same_wherever_it_is_issued() -> Result<()> {
        let issuer = PassIssuer::from_secret(&[1; 32])?;
        let pass = issuer.issue(holder_of("license 4711"), 1_800_000_000)?;
        let text = include_str!("pass.txt");
        assert_eq!(*pass.expose(), text.trim());
        Ok(())
    }
}
