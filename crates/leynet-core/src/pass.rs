//! Passes for a meeting point (`LNP1`), without I/O and without their signature check.
//!
//! An operator signs a pass and gives it to somebody. A meeting point that knows the
//! operator's public key can tell that it is genuine without asking anyone.

use std::fmt;
use std::str::FromStr;

use zeroize::Zeroizing;

use crate::{Error, Result};

/// 4-byte pass magic.
pub const MAGIC: &[u8; 4] = b"LNP1";
/// Fixed byte length of a pass (`4+16+8+64`).
pub const PASS_LEN: usize = 92;
/// What the signature covers of the pass itself.
const SIGNED: usize = 28;
/// Goes before that, so that a signature for something else is never a pass.
const CONTEXT: &[u8; 23] = b"leynet/v1/meeting-pass\0";

/// Whom an operator gave a pass to. Nobody else can tell who that is.
pub type Holder = [u8; 16];

/// Allows somebody to use a meeting point. Whoever has it can use it, so it is not
/// shown in debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct MeetingPass(Zeroizing<[u8; PASS_LEN]>);

impl MeetingPass {
    /// Puts a pass together from what an operator has signed. See [`Self::message`].
    pub fn new(holder: Holder, until: u64, signature: &[u8; 64]) -> Self {
        let mut out = Zeroizing::new([0; PASS_LEN]);
        out[..4].copy_from_slice(MAGIC);
        out[4..20].copy_from_slice(&holder);
        out[20..SIGNED].copy_from_slice(&until.to_be_bytes());
        out[SIGNED..].copy_from_slice(signature);
        Self(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let pass: [u8; PASS_LEN] = bytes.try_into().map_err(|_| Error::Packet)?;
        let pass = Zeroizing::new(pass);
        match &pass[..4] == MAGIC {
            true => Ok(Self(pass)),
            false => Err(Error::Packet),
        }
    }

    pub fn as_bytes(&self) -> &[u8; PASS_LEN] {
        &self.0
    }

    pub fn holder(&self) -> Holder {
        let mut holder = Holder::default();
        holder.copy_from_slice(&self.0[4..20]);
        holder
    }

    /// Unix time in seconds. The pass is valid before that.
    pub fn until(&self) -> u64 {
        let mut until = [0; 8];
        until.copy_from_slice(&self.0[20..SIGNED]);
        u64::from_be_bytes(until)
    }

    pub fn signature(&self) -> &[u8] {
        &self.0[SIGNED..]
    }

    /// What the operator signs with Ed25519.
    pub fn message(&self) -> [u8; CONTEXT.len() + SIGNED] {
        let mut out = [0; CONTEXT.len() + SIGNED];
        out[..CONTEXT.len()].copy_from_slice(CONTEXT);
        out[CONTEXT.len()..].copy_from_slice(&self.0[..SIGNED]);
        out
    }

    /// The pass as text, for a settings file or a license. This is the pass itself.
    pub fn expose(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.0[..]))
    }
}

impl fmt::Debug for MeetingPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MeetingPass(until {})", self.until())
    }
}

impl FromStr for MeetingPass {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let mut out = Zeroizing::new([0; PASS_LEN]);
        hex::decode_to_slice(text.trim(), &mut out[..]).map_err(|_| Error::Configuration)?;
        Self::decode(&out[..]).map_err(|_| Error::Configuration)
    }
}

/// As text, like [`MeetingPass::expose`].
#[cfg(feature = "serde")]
impl serde::Serialize for MeetingPass {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.expose())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for MeetingPass {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        // The message must not repeat what was there.
        text.parse()
            .map_err(|_| serde::de::Error::custom("this is not a pass for a meeting point"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pass_survives_bytes_and_text_and_stays_out_of_logs() -> Result<()> {
        let pass = MeetingPass::new([7; 16], 1_800_000_000, &[9; 64]);
        assert_eq!(MeetingPass::decode(pass.as_bytes())?, pass);
        assert_eq!(
            format!(" {}\n", *pass.expose()).parse::<MeetingPass>()?,
            pass
        );
        assert_eq!((pass.holder(), pass.until()), ([7; 16], 1_800_000_000));
        assert_eq!(pass.signature(), [9; 64]);
        // The signature covers everything else, and says what it is for.
        let signed = pass.message();
        assert!(signed.starts_with(b"leynet/v1/meeting-pass\0LNP1"));
        assert_eq!(signed[27..], pass.as_bytes()[4..28]);
        let shown = format!("{pass:?}");
        assert!(
            !shown.contains("0707") && !shown.contains("0909"),
            "{shown}"
        );
        Ok(())
    }

    #[test]
    fn whatever_is_no_pass_is_refused() {
        let good = *MeetingPass::new([7; 16], 1, &[9; 64]).as_bytes();
        let mut other = good;
        other[3] = b'2';
        for bad in [&good[..91], &[good.as_slice(), &[0]].concat(), &other, &[]] {
            assert!(MeetingPass::decode(bad).is_err());
            assert!(hex::encode(bad).parse::<MeetingPass>().is_err());
        }
        assert!("not hex".parse::<MeetingPass>().is_err());
    }
}
