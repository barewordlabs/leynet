//! Encrypted-at-rest CLI identity key (`identity.enc`) using PBKDF2-HMAC-SHA256
//! and XChaCha20-Poly1305 with header authentication.

use std::io::{BufRead, IsTerminal, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use leynet_host::Error;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Failure, Result};

const MAGIC: &[u8; 4] = b"LNK2";
const DEFAULT_ITERATIONS: u32 = 600_000;
const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 5_000_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 4 + 4 + SALT_LEN + NONCE_LEN;
pub const ENCRYPTED_LEN: usize = HEADER_LEN + 32 + 16;
const MIN_PASSPHRASE_LEN: usize = 8;
const MAX_PASSPHRASE_LEN: usize = 1024;

pub const PASSPHRASE_ENV: &str = "LEYNET_KEY_PASSPHRASE";
pub const NEW_PASSPHRASE_ENV: &str = "LEYNET_NEW_KEY_PASSPHRASE";

#[cfg(unix)]
struct EchoGuard {
    fd: libc::c_int,
    saved: libc::termios,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable() -> Option<Self> {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        let mut saved = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: `fd` is the live standard input descriptor and `saved` is valid for writes.
        if unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: `tcgetattr` succeeded and initialized `saved`.
        let saved = unsafe { saved.assume_init() };
        let mut hidden = saved;
        hidden.c_lflag &= !libc::ECHO;
        // SAFETY: `hidden` is a valid termios value derived from `tcgetattr`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
            return None;
        }
        Some(Self { fd, saved })
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: restores the original termios saved before reading the passphrase.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

#[cfg(windows)]
struct EchoGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
    saved: u32,
}

#[cfg(windows)]
impl EchoGuard {
    fn disable() -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        // SAFETY: querying the process standard input handle.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut saved = 0u32;
        // SAFETY: `handle` is valid and `saved` is a valid out pointer.
        if unsafe { GetConsoleMode(handle, &mut saved) } == 0 {
            return None;
        }
        // SAFETY: disables console echo on the live stdin handle.
        if unsafe { SetConsoleMode(handle, saved & !ENABLE_ECHO_INPUT) } == 0 {
            return None;
        }
        Some(Self { handle, saved })
    }
}

#[cfg(windows)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::SetConsoleMode;
        // SAFETY: restores the console mode saved before reading the passphrase.
        unsafe {
            let _ = SetConsoleMode(self.handle, self.saved);
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct EchoGuard;

#[cfg(not(any(unix, windows)))]
impl EchoGuard {
    fn disable() -> Option<Self> {
        None
    }
}

/// RFC 2898 PBKDF2-HMAC-SHA256 producing a single 32-byte block (`dkLen = 32`).
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if password.len() > 64 {
        let digest = Sha256::digest(password);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_base = Sha256::new();
    inner_base.update(*ipad);
    let mut outer_base = Sha256::new();
    outer_base.update(*opad);

    let mut inner = inner_base.clone();
    inner.update(salt);
    inner.update(1u32.to_be_bytes());
    let mut outer = outer_base.clone();
    outer.update(inner.finalize());
    let mut u = Zeroizing::new(<[u8; 32]>::from(outer.finalize()));
    let mut derived = Zeroizing::new(*u);
    for _ in 1..iterations {
        let mut inner = inner_base.clone();
        inner.update(*u);
        let mut outer = outer_base.clone();
        outer.update(inner.finalize());
        *u = <[u8; 32]>::from(outer.finalize());
        let mut idx = 0;
        while idx < 32 {
            derived[idx] ^= u[idx];
            idx += 1;
        }
    }
    derived
}

pub fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(Failure::Message(format!(
            "Passphrase must be at least {MIN_PASSPHRASE_LEN} characters."
        )));
    }
    if passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(Failure::Message(format!(
            "Passphrase must be at most {MAX_PASSPHRASE_LEN} bytes."
        )));
    }
    Ok(())
}

/// Seal a 32-byte device secret with a passphrase into the 96-byte `LNK2` envelope.
pub fn seal(secret: &[u8; 32], passphrase: &str) -> Result<Vec<u8>> {
    validate_passphrase(passphrase)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| Error::Entropy)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;

    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(MAGIC);
    header[4..8].copy_from_slice(&DEFAULT_ITERATIONS.to_be_bytes());
    header[8..24].copy_from_slice(&salt);
    header[24..48].copy_from_slice(&nonce);

    let key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, DEFAULT_ITERATIONS);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &header,
            },
        )
        .map_err(|_| Failure::from("Could not encrypt the device key."))?;

    let mut out = Vec::with_capacity(ENCRYPTED_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Validate the envelope length, magic, and KDF iteration bounds without decrypting.
pub fn validate_header(blob: &[u8]) -> Result<u32> {
    if blob.len() != ENCRYPTED_LEN || &blob[0..4] != MAGIC {
        return Err("The encrypted device key is damaged or unsupported.".into());
    }
    let iter_bytes = <[u8; 4]>::try_from(&blob[4..8])
        .map_err(|_| Failure::from("The encrypted device key is damaged."))?;
    let iterations = u32::from_be_bytes(iter_bytes);
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("The encrypted device key uses an unsupported iteration count.".into());
    }
    Ok(iterations)
}

/// Decrypt a 96-byte `LNK2` envelope back into the 32-byte device secret.
pub fn open(blob: &[u8], passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    let iterations = validate_header(blob)?;
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err("Wrong passphrase for the encrypted device key.".into());
    }
    let header = &blob[..HEADER_LEN];
    let salt = &blob[8..24];
    let nonce = &blob[24..48];
    let ciphertext = &blob[HEADER_LEN..];

    let key = pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| Failure::from("Wrong passphrase or damaged encrypted device key."))?,
    );
    let secret = <[u8; 32]>::try_from(plaintext.as_slice())
        .map_err(|_| Failure::from("The encrypted device key is damaged."))?;
    Ok(Zeroizing::new(secret))
}

fn read_stdin_line(prompt: &str, env_hint: &str) -> Result<Zeroizing<String>> {
    let is_tty = std::io::stdin().is_terminal();
    if is_tty {
        let mut err = std::io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
    }
    let guard = is_tty.then(EchoGuard::disable).flatten();
    let mut text = Zeroizing::new(String::with_capacity(128));
    let max_read = (MAX_PASSPHRASE_LEN + 2) as u64;
    let read_res = std::io::Read::take(std::io::stdin().lock(), max_read).read_line(&mut text);
    let was_hidden = guard.is_some();
    drop(guard);
    if was_hidden {
        let _ = writeln!(std::io::stderr().lock());
    }
    let n = read_res?;
    if n == 0 {
        return Err(Failure::Message(format!(
            "No passphrase provided. Set {env_hint} or enter it interactively."
        )));
    }
    while text.ends_with(['\n', '\r']) {
        text.pop();
    }
    Ok(text)
}

fn read_passphrase_inner(
    env_var: &str,
    prompt: &str,
    confirm_prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    if let Ok(raw) = std::env::var(env_var) {
        let pass = Zeroizing::new(raw);
        if confirm {
            validate_passphrase(&pass)?;
        } else if pass.is_empty() {
            return Err(Failure::Message(format!("{env_var} is empty.")));
        }
        return Ok(pass);
    }
    let first = read_stdin_line(prompt, env_var)?;
    if confirm {
        validate_passphrase(&first)?;
        if std::io::stdin().is_terminal() {
            let second = read_stdin_line(confirm_prompt, env_var)?;
            if *first != *second {
                return Err("Passphrases did not match.".into());
            }
        }
    } else if first.is_empty() {
        return Err("Passphrase cannot be empty.".into());
    }
    Ok(first)
}

/// Obtain a key passphrase from `LEYNET_KEY_PASSPHRASE` or standard input.
/// Disables terminal echo when reading interactively; never accepts CLI argv.
pub fn read_passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    read_passphrase_inner(
        PASSPHRASE_ENV,
        "Passphrase: ",
        "Confirm passphrase: ",
        confirm,
    )
}

/// Obtain a replacement passphrase for `leynet key rotate`.
pub fn read_new_passphrase() -> Result<Zeroizing<String>> {
    read_passphrase_inner(
        NEW_PASSPHRASE_ENV,
        "New passphrase: ",
        "Confirm new passphrase: ",
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Standard PBKDF2-HMAC-SHA256 test vectors (matched against RFC 7914 / OpenSSL).
    #[test]
    fn pbkdf2_hmac_sha256_vectors() {
        let c1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(*c1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let c2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(*c2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        let c4096 = pbkdf2_hmac_sha256(b"password", b"salt", 4096);
        assert_eq!(
            hex::encode(*c4096),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        let long_pass = pbkdf2_hmac_sha256(&[b'p'; 80], b"long-salt-vector", 2);
        assert_ne!(&*long_pass, &[0u8; 32]);
    }

    #[test]
    fn seal_open_and_tamper_rejection() -> Result<()> {
        let secret = [0x42u8; 32];
        assert!(seal(&secret, "short").is_err());

        let blob = seal(&secret, "correct horse battery staple")?;
        assert_eq!(blob.len(), ENCRYPTED_LEN);
        assert_eq!(validate_header(&blob)?, DEFAULT_ITERATIONS);

        let opened = open(&blob, "correct horse battery staple")?;
        assert_eq!(&*opened, &secret);

        assert!(open(&blob, "wrong passphrase").is_err());

        // Header tampering (AAD) fails authentication.
        let mut tampered_header = blob.clone();
        tampered_header[10] ^= 1;
        assert!(open(&tampered_header, "correct horse battery staple").is_err());

        // Ciphertext tampering fails authentication.
        let mut tampered_ct = blob.clone();
        tampered_ct[HEADER_LEN + 5] ^= 1;
        assert!(open(&tampered_ct, "correct horse battery staple").is_err());

        // Out-of-bounds iteration count fails closed before KDF runs.
        let mut low_iter = blob.clone();
        low_iter[4..8].copy_from_slice(&10u32.to_be_bytes());
        assert!(validate_header(&low_iter).is_err());
        assert!(open(&low_iter, "correct horse battery staple").is_err());

        let mut high_iter = blob.clone();
        high_iter[4..8].copy_from_slice(&10_000_000u32.to_be_bytes());
        assert!(validate_header(&high_iter).is_err());

        Ok(())
    }
}
