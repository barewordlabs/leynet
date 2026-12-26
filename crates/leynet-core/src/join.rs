//! One-use 8-digit SPAKE2 rendezvous (`LNJ1`).
//!
//! The application owns the listener, deadline, and attempt budget. Ordinary
//! Noise KK transport (`LNM1`) still pins both static keys independently.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Fixed byte length of a join hello (`purpose(1) || x25519_pk(32) || spake2(33)`).
pub const HELLO: usize = 66;
/// Fixed byte length of an HMAC-SHA256 confirmation proof.
pub const PROOF: usize = 32;
/// Fixed ASCII digit count of a short join code (`2` public selector + `6` secret).
pub const CODE: usize = 8;

const OFFERER_ID: &[u8] = b"leynet/v1/join/offerer";
const JOINER_ID: &[u8] = b"leynet/v1/join/joiner";
const HKDF_SALT: &[u8] = b"leynet/v1/join";

type Tag = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Offerer,
    Joiner,
}

pub struct Exchange {
    role: Role,
    hello: [u8; HELLO],
    state: Spake2<Ed25519Group>,
}

pub struct Confirmation {
    expected: Tag,
    /// What the offerer sends instead of its proof if it does not want this joiner.
    /// Only somebody with the right code can make it.
    refusal: Tag,
    role: Role,
    peer: [u8; 32],
    secret: Zeroizing<[u8; 16]>,
}

impl Exchange {
    /// Start a short-code exchange binding `code`, `purpose`, and `card`
    /// (the caller's 32-byte X25519 static public key).
    pub fn start(
        role: Role,
        code: &[u8; CODE],
        card: &[u8; 32],
        purpose: u8,
    ) -> Result<(Self, [u8; HELLO])> {
        if !code.iter().all(u8::is_ascii_digit)
            || crate::identity::validate_public_key(card).is_err()
        {
            return Err(Error::Configuration);
        }
        let offerer = Identity::new(OFFERER_ID);
        let joiner = Identity::new(JOINER_ID);
        let pw = Password::new(code);
        let (state, message) = match role {
            Role::Offerer => Spake2::start_a(&pw, &offerer, &joiner),
            Role::Joiner => Spake2::start_b(&pw, &offerer, &joiner),
        };
        let mut hello = [0u8; HELLO];
        hello[0] = purpose;
        hello[1..33].copy_from_slice(card);
        if message.len() != HELLO - 33 {
            return Err(Error::State);
        }
        hello[33..].copy_from_slice(&message);
        Ok((Self { role, hello, state }, hello))
    }

    pub fn finish(self, other: &[u8; HELLO]) -> Result<(Confirmation, [u8; PROOF])> {
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&other[1..33]);
        if other[0] != self.hello[0]
            || crate::identity::validate_public_key(&peer).is_err()
            || peer == self.hello[1..33]
        {
            return Err(Error::Authentication);
        }
        let shared = Zeroizing::new(
            self.state
                .finish(&other[33..])
                .map_err(|_| Error::Authentication)?,
        );
        let (offerer, joiner) = match self.role {
            Role::Offerer => (&self.hello, other),
            Role::Joiner => (other, &self.hello),
        };
        let kdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), &shared);
        let mut keys = Zeroizing::new([0u8; 80]);
        kdf.expand_multi_info(&[b"confirm+secret", offerer, joiner], keys.as_mut())
            .map_err(|_| Error::State)?;
        let tag = |key: &[u8]| -> Result<Tag> {
            let mut mac = Tag::new_from_slice(key).map_err(|_| Error::State)?;
            mac.update(offerer);
            mac.update(joiner);
            Ok(mac)
        };
        let offerer_proof = tag(&keys[..32])?;
        let joiner_proof = tag(&keys[32..64])?;
        let mut refusal = tag(&keys[..32])?;
        refusal.update(b"declined");
        let (outgoing, expected) = match self.role {
            Role::Offerer => (offerer_proof, joiner_proof),
            Role::Joiner => (joiner_proof, offerer_proof),
        };
        let mut secret = Zeroizing::new([0u8; 16]);
        secret.copy_from_slice(&keys[64..]);
        Ok((
            Confirmation {
                expected,
                refusal,
                role: self.role,
                peer,
                secret,
            },
            outgoing.finalize().into_bytes().into(),
        ))
    }
}

impl Confirmation {
    /// Fails with [`Error::Declined`] if the offerer knows the code but does not
    /// want this joiner.
    pub fn verify(self, proof: &[u8; PROOF]) -> Result<([u8; 32], Zeroizing<[u8; 16]>)> {
        if self.role == Role::Joiner && self.refusal.verify_slice(proof).is_ok() {
            return Err(Error::Declined);
        }
        self.expected
            .verify_slice(proof)
            .map_err(|_| Error::Authentication)?;
        Ok((self.peer, self.secret))
    }
    /// The offerer's answer to a joiner that has proved the code but is not wanted.
    pub fn refusal(&self) -> [u8; PROOF] {
        self.refusal.clone().finalize().into_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_proofs_bind_the_same_key_to_one_exchange() -> Result<()> {
        for purpose in [0u8, 1, 2, 42] {
            let (a, p) = Exchange::start(Role::Offerer, b"00931245", &[3; 32], purpose)?;
            let (b, q) = Exchange::start(Role::Joiner, b"00931245", &[4; 32], purpose)?;
            let (left, pa) = a.finish(&q)?;
            let (right, pb) = b.finish(&p)?;
            let (peer_b, ka) = left.verify(&pb)?;
            let (peer_a, kb) = right.verify(&pa)?;
            assert_eq!(peer_a, [3; 32]);
            assert_eq!(peer_b, [4; 32]);
            assert!(ka == kb);
            let (c, _) = Exchange::start(Role::Offerer, b"00931245", &[3; 32], purpose)?;
            assert!(c.finish(&q)?.0.verify(&pb).is_err());
        }
        Ok(())
    }

    #[test]
    fn a_refusal_shows_that_the_code_was_right() -> Result<()> {
        let start = |code, role, key| Exchange::start(role, code, &[key; 32], 2);
        let (a, p) = start(b"00931245", Role::Offerer, 3)?;
        let (b, q) = start(b"00931245", Role::Joiner, 4)?;
        let ((left, pa), (right, _)) = (a.finish(&q)?, b.finish(&p)?);
        let refusal = left.refusal();
        assert!(refusal != pa);
        // The offerer never takes its own message for one of the joiner.
        assert!(matches!(left.verify(&refusal), Err(Error::Authentication)));
        assert!(matches!(right.verify(&refusal), Err(Error::Declined)));

        // It says nothing to somebody who guessed another code.
        let (b, q) = start(b"00931246", Role::Joiner, 4)?;
        let (a, p) = start(b"00931245", Role::Offerer, 3)?;
        let ((left, _), (right, _)) = (a.finish(&q)?, b.finish(&p)?);
        let answer = right.verify(&left.refusal());
        assert!(matches!(answer, Err(Error::Authentication)));
        Ok(())
    }

    #[test]
    fn rejects_wrong_code_role_reflection_purpose_and_key_substitution() -> Result<()> {
        assert!(Exchange::start(Role::Offerer, b"1234567x", &[3; 32], 0).is_err());
        for case in 0..5 {
            let (a, p) = Exchange::start(Role::Offerer, b"12345678", &[3; 32], 0)?;
            let code = if case == 0 { b"12345679" } else { b"12345678" };
            let (b, mut q) = Exchange::start(Role::Joiner, code, &[4; 32], u8::from(case == 1))?;
            if case == 1 {
                assert!(a.finish(&q).is_err());
                continue;
            }
            if case == 2 {
                q[4] ^= 1;
            }
            if case == 3 {
                q[33..].copy_from_slice(&p[33..]);
                assert!(a.finish(&q).is_err());
                continue;
            }
            let (left, pa) = a.finish(&q)?;
            let (right, pb) = b.finish(&p)?;
            assert!(left.verify(if case == 4 { &pa } else { &pb }).is_err());
            assert!(right.verify(if case == 4 { &pb } else { &pa }).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_non_canonical_and_low_order_x25519_keys() -> Result<()> {
        let low_order = [0u8; 32];
        let non_canonical = [0xffu8; 32];
        assert!(Exchange::start(Role::Offerer, b"12345678", &low_order, 0).is_err());
        assert!(Exchange::start(Role::Offerer, b"12345678", &non_canonical, 0).is_err());

        let (offerer, _) = Exchange::start(Role::Offerer, b"12345678", &[3; 32], 0)?;
        let (_, mut joiner_hello) = Exchange::start(Role::Joiner, b"12345678", &[4; 32], 0)?;
        joiner_hello[1..33].copy_from_slice(&non_canonical);
        assert!(offerer.finish(&joiner_hello).is_err());
        Ok(())
    }
}
