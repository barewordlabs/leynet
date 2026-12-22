//! Static X25519 operations delegated to an application-owned key slot.
use super::*;
use snow::{
    Builder,
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Random},
};
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// An immutable, thread-safe X25519 slot. Return raw RFC 7748 agreement
/// bytes, with no KDF. Fail if the slot disappears or changes identity.
pub trait StaticKey: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    fn agree(&self, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>>;
}

enum Key {
    Local(Identity),
    External(Arc<dyn StaticKey>),
}

/// Cloneable reference to an identity. No private-key export operation.
#[derive(Clone)]
pub struct KeyHandle {
    pub id: Id,
    public: [u8; 32],
    key: Arc<Key>,
}

impl From<Identity> for KeyHandle {
    fn from(key: Identity) -> Self {
        Self {
            id: key.id,
            public: key.public,
            key: Arc::new(Key::Local(key)),
        }
    }
}

impl KeyHandle {
    /// Confirm the slot matches its public key before advertising a card.
    pub fn external(slot: Arc<dyn StaticKey>) -> Result<Self> {
        let public = slot.public_key();
        validate_public_key(&public)?;
        let probe = StaticSecret::from(random::<32>()?);
        let expected = probe.diffie_hellman(&PublicKey::from(public));
        if !expected.was_contributory() {
            return Err(Error::Authentication);
        }
        let actual = slot.agree(&PublicKey::from(&probe).to_bytes())?;
        if !bool::from(actual.ct_eq(expected.as_bytes())) {
            return Err(Error::Authentication);
        }
        Ok(Self {
            id: Id::of_public_key(&public),
            public,
            key: Arc::new(Key::External(slot)),
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn contact(&self) -> String {
        format_contact_card(&self.public)
    }

    pub fn channel_room(&self, card: &str, domain: [u8; 8]) -> Result<[u8; 32]> {
        match self.key.as_ref() {
            Key::Local(id) => id.channel_room(card, domain),
            Key::External(slot) => {
                let pk = parse_contact_card(card)?;
                let shared = agreement(slot.as_ref(), &self.public, &pk)?;
                room(self.public, pk, domain, &shared)
            }
        }
    }

    /// Key that authenticates handshake frames between this pair. Both ends
    /// derive it from their static agreement. It never protects payloads.
    pub(crate) fn hello_key(&self, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let shared = match self.key.as_ref() {
            Key::Local(id) => {
                let agreed =
                    StaticSecret::from(*id.secret_bytes()).diffie_hellman(&PublicKey::from(*peer));
                if !agreed.was_contributory() {
                    return Err(Error::Authentication);
                }
                Zeroizing::new(agreed.to_bytes())
            }
            Key::External(slot) => agreement(slot.as_ref(), &self.public, peer)?,
        };
        let (a, b) = if self.public < *peer {
            (&self.public, peer)
        } else {
            (peer, &self.public)
        };
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(HELLO_SALT), shared.as_ref())
            .expand_multi_info(&[a, b], key.as_mut())
            .map_err(|_| Error::State)?;
        Ok(key)
    }

    pub(crate) fn handshake(&self) -> Result<Builder<'_>> {
        let params = "Noise_KK_25519_ChaChaPoly_SHA256".parse()?;
        Ok(match self.key.as_ref() {
            Key::Local(id) => Builder::new(params).local_private_key(id.secret_bytes())?,
            // The custom resolver treats set() as slot selection only.
            Key::External(slot) => {
                Builder::with_resolver(params, Box::new(Resolver(slot.clone(), self.public)))
                    .local_private_key(&self.public)?
            }
        })
    }
}

fn agreement(
    slot: &dyn StaticKey,
    public: &[u8; 32],
    peer: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    validate_public_key(peer)?;
    if slot.public_key() != *public {
        return Err(Error::Authentication);
    }
    let shared = slot.agree(peer)?;
    if bool::from(shared.ct_eq(&[0; 32])) {
        return Err(Error::Authentication);
    }
    Ok(shared)
}

struct Resolver(Arc<dyn StaticKey>, [u8; 32]);

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        Some(Box::new(SlotDh {
            slot: self.0.clone(),
            public: self.1,
            mode: Mode::Empty,
            ephemeral: DefaultResolver.resolve_dh(choice)?,
        }))
    }
}

enum Mode {
    Empty,
    Static,
    Ephemeral,
}

// Snow calls set for the configured static key and generate for the
// ephemeral key. Do not depend on resolver construction order.
struct SlotDh {
    slot: Arc<dyn StaticKey>,
    public: [u8; 32],
    mode: Mode,
    ephemeral: Box<dyn Dh>,
}
impl Dh for SlotDh {
    fn name(&self) -> &'static str {
        self.ephemeral.name()
    }
    fn pub_len(&self) -> usize {
        32
    }
    fn priv_len(&self) -> usize {
        32
    }
    fn set(&mut self, selector: &[u8]) {
        self.mode = if selector == self.public {
            Mode::Static
        } else {
            Mode::Empty
        };
    }
    fn generate(&mut self, rng: &mut dyn Random) -> std::result::Result<(), snow::Error> {
        if matches!(self.mode, Mode::Static) {
            return Err(snow::Error::Dh);
        }
        self.ephemeral.generate(rng)?;
        self.mode = Mode::Ephemeral;
        Ok(())
    }
    fn pubkey(&self) -> &[u8] {
        match self.mode {
            Mode::Static => &self.public,
            Mode::Ephemeral => self.ephemeral.pubkey(),
            Mode::Empty => &[],
        }
    }
    fn privkey(&self) -> &[u8] {
        match self.mode {
            Mode::Ephemeral => self.ephemeral.privkey(),
            _ => &[],
        }
    }
    fn dh(&self, peer: &[u8], out: &mut [u8]) -> std::result::Result<(), snow::Error> {
        match self.mode {
            Mode::Empty => Err(snow::Error::Dh),
            Mode::Ephemeral => self.ephemeral.dh(peer, out),
            Mode::Static => {
                let remote = peer.first_chunk().ok_or(snow::Error::Dh)?;
                let secret = agreement(self.slot.as_ref(), &self.public, remote)
                    .map_err(|_| snow::Error::Dh)?;
                out.get_mut(..32)
                    .ok_or(snow::Error::Dh)?
                    .copy_from_slice(secret.as_ref());
                Ok(())
            }
        }
    }
}
