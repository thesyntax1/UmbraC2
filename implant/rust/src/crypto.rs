//! Key schedule and AEAD layer for the umbra/v1 protocol.
//!
//! Identical to `server/internal/crypt` (Go) and `operator/umbra_cli/crypto.py`;
//! contracts/vectors.json pins every derived value.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::wire::{SUITE_AES256_GCM, SUITE_CHACHA20_POLY1305};

pub const ROLE_AGENT: u8 = 1;
pub const ROLE_OPERATOR: u8 = 2;

pub const LABEL_BOOTSTRAP: &[u8] = b"umbra/v1/bootstrap";
/// The label of the attestation: a signature over a report is not a
/// signature over a frame.
pub const LABEL_ATTEST: &[u8] = b"umbra/w1/attest";
pub const LABEL_SESSION: &[u8] = b"umbra/v1/session";
pub const LABEL_REKEY: &[u8] = b"umbra/v1/rekey";

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    UnsupportedSuite(u8),
    BadKeyLength,
    AuthFailed,
    Kdf,
    Exchange,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::UnsupportedSuite(s) => write!(f, "unsupported suite {s}"),
            CryptoError::BadKeyLength => write!(f, "invalid key length"),
            CryptoError::AuthFailed => write!(f, "authentication failed"),
            CryptoError::Kdf => write!(f, "key derivation failed"),
            CryptoError::Exchange => write!(f, "key exchange failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

type Result<T> = std::result::Result<T, CryptoError>;

/// Directional keys plus their 4-byte nonce prefixes.
#[derive(Clone)]
pub struct KeyMaterial {
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
    pub c2s_prefix: [u8; 4],
    pub s2c_prefix: [u8; 4],
}

// ---------------------------------------------------------------------------
// hashes / MACs / KDFs
// ---------------------------------------------------------------------------

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::Kdf)?;
    let mut out = vec![0u8; len];
    hk.expand(info, &mut out).map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, len)
}

/// Overwrite a buffer with zeroes.
///
/// The compiler is allowed to drop a write that is never read again, so a
/// plain `buf.fill(0)` can be optimised away.  A volatile write cannot: the
/// memory is written whether the program looks at it or not.  Every buffer
/// that holds key material or a module image goes through this on the way
/// out.
pub fn zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// A buffer that wipes itself when it goes out of scope.
///
/// The trait is implemented for the two shapes the implant actually holds
/// secrets in: a slice and a vector.  The vector implementation also wipes
/// the spare capacity, because a `Vec` that was shrunk still holds the tail
/// of the secret in the allocator.
pub trait Zeroize {
    /// Wipe the buffer.
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        zeroize(self);
    }
}

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        zeroize(self.as_mut_slice());
        // The tail of the allocation is not part of the slice any more, but
        // it still holds whatever was written there before the vector was
        // shrunk.
        let len = self.len();
        let capacity = self.capacity();
        if capacity > len {
            unsafe {
                std::ptr::write_bytes(self.as_mut_ptr().add(len), 0, capacity - len);
            }
        }
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        zeroize(self.as_mut_slice());
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        // The bytes are wiped before the string is emptied: the length of a
        // secret is not a secret, its contents are.
        let bytes = unsafe { self.as_mut_vec() };
        bytes.zeroize();
        self.clear();
    }
}

/// A guard that wipes its contents when it is dropped.
///
/// The point of the guard is the error path: a buffer that is wiped by hand
/// is only wiped when the code reaches the line that wipes it, and a `?` in
/// between skips it.  A guard is wiped on every path out of the scope,
/// including the panicking one.
///
/// ```ignore
/// let secret = Zeroizing::new(key.to_vec());
/// // the key is gone when `secret` goes out of scope, whatever happened
/// ```
pub struct Zeroizing<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Zeroizing<T> {
    /// Wrap a value.
    pub fn new(inner: T) -> Self {
        Zeroizing { inner }
    }
    /// Take the value back.  The caller becomes responsible for the wipe.
    pub fn into_inner(mut self) -> T
    where
        T: Default,
    {
        std::mem::take(&mut self.inner)
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> std::ops::Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T: Zeroize> std::ops::DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: Zeroize> From<T> for Zeroizing<T> {
    fn from(inner: T) -> Self {
        Zeroizing::new(inner)
    }
}

impl<T: Zeroize> std::fmt::Debug for Zeroizing<T> {
    /// The contents are never printed: a debug log of a key is a key in a
    /// log file.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Zeroizing(..)")
    }
}

/// PBKDF2-HMAC-SHA256 (RFC 2898).  The browser key derivations are
/// built on it: the Chromium logins do not use it, the Firefox key
/// database does, for every credential it protects.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, dklen: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut block = 1u32;
    while out.len() < dklen {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha256(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(dklen);
    out
}

/// Multiply in GF(2^8) modulo the AES polynomial x^8+x^4+x^3+x+1.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

fn gf_inverse(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exponent = 254u16;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

/// The AES substitution box, derived rather than transcribed: the
/// multiplicative inverse in GF(2^8) under the affine map.
fn aes_sboxes() -> ([u8; 256], [u8; 256]) {
    let mut sbox = [0u8; 256];
    let mut inv = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        let x = gf_inverse(i as u8);
        let s =
            x ^ x.rotate_left(1) ^ x.rotate_left(2) ^ x.rotate_left(3) ^ x.rotate_left(4) ^ 0x63;
        *slot = s;
        inv[s as usize] = i as u8;
    }
    (sbox, inv)
}

/// Expand a 32-byte AES-256 key into the fifteen round keys, each a
/// 16-byte column-major state as AES defines it.
fn aes256_round_keys(key: &[u8]) -> [[u8; 16]; 15] {
    let (sbox, _) = aes_sboxes();
    let mut w = [[0u8; 4]; 60];
    w[..8].copy_from_slice(by_chunks(key));
    let rcon: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                sbox[temp[1] as usize] ^ rcon[i / 8 - 1],
                sbox[temp[2] as usize],
                sbox[temp[3] as usize],
                sbox[temp[0] as usize],
            ];
        } else if i % 8 == 4 {
            temp = [
                sbox[temp[0] as usize],
                sbox[temp[1] as usize],
                sbox[temp[2] as usize],
                sbox[temp[3] as usize],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - 8][j] ^ temp[j];
        }
    }
    let mut keys = [[0u8; 16]; 15];
    for round in 0..15 {
        for word in 0..4 {
            for row in 0..4 {
                keys[round][word * 4 + row] = w[round * 4 + word][row];
            }
        }
    }
    keys
}

fn by_chunks(key: &[u8]) -> [[u8; 4]; 8] {
    let mut out = [[0u8; 4]; 8];
    for (i, chunk) in key.chunks_exact(4).enumerate().take(8) {
        out[i].copy_from_slice(chunk);
    }
    out
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= round_key[i];
    }
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for row in 0..4 {
        for col in 0..4 {
            state[row + 4 * col] = old[row + 4 * ((col + 4 - row) % 4)];
        }
    }
}

fn inv_sub_bytes(state: &mut [u8; 16], inv_sbox: &[u8; 256]) {
    for byte in state.iter_mut() {
        *byte = inv_sbox[*byte as usize];
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let i = col * 4;
        let (a, b, c, d) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = gf_mul(a, 14) ^ gf_mul(b, 11) ^ gf_mul(c, 13) ^ gf_mul(d, 9);
        state[i + 1] = gf_mul(a, 9) ^ gf_mul(b, 14) ^ gf_mul(c, 11) ^ gf_mul(d, 13);
        state[i + 2] = gf_mul(a, 13) ^ gf_mul(b, 9) ^ gf_mul(c, 14) ^ gf_mul(d, 11);
        state[i + 3] = gf_mul(a, 11) ^ gf_mul(b, 13) ^ gf_mul(c, 9) ^ gf_mul(d, 14);
    }
}

/// Decrypt one 16-byte block under AES-256.
fn aes256_decrypt_block(key: &[u8], block: &[u8]) -> [u8; 16] {
    let keys = aes256_round_keys(key);
    let (_, inv_sbox) = aes_sboxes();
    let mut state = [0u8; 16];
    state.copy_from_slice(&block[..16]);
    add_round_key(&mut state, &keys[14]);
    for round in (1..14).rev() {
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state, &inv_sbox);
        add_round_key(&mut state, &keys[round]);
        inv_mix_columns(&mut state);
    }
    inv_shift_rows(&mut state);
    inv_sub_bytes(&mut state, &inv_sbox);
    add_round_key(&mut state, &keys[0]);
    state
}

/// AES-256-CBC decryption with PKCS#7 unpadding: the shape the
/// Firefox key database wraps its credentials in.  The ring provider
/// the AEAD suites use has no CBC mode, so this is the small
/// dependency-free decryptor for it; an input whose length is not a
/// block multiple, or whose padding is wrong, is refused.
pub fn aes256_cbc_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if key.len() != 32 || ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut previous = *iv;
    for chunk in ciphertext.chunks_exact(16) {
        let plain = aes256_decrypt_block(key, chunk);
        for i in 0..16 {
            out.push(plain[i] ^ previous[i]);
        }
        previous.copy_from_slice(chunk);
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

fn material_from_okm(okm: &[u8]) -> KeyMaterial {
    let mut km = KeyMaterial {
        c2s_key: [0u8; 32],
        s2c_key: [0u8; 32],
        c2s_prefix: [0u8; 4],
        s2c_prefix: [0u8; 4],
    };
    km.c2s_key.copy_from_slice(&okm[0..32]);
    km.s2c_key.copy_from_slice(&okm[32..64]);
    km.c2s_prefix.copy_from_slice(&okm[64..68]);
    km.s2c_prefix.copy_from_slice(&okm[68..72]);
    km
}

/// Bind the PSK to the negotiated suite.
fn normalise_psk(psk: &[u8], suite: u8) -> Vec<u8> {
    let mut salt = LABEL_BOOTSTRAP.to_vec();
    salt.extend_from_slice(b"/psk");
    hkdf_sha256(psk, &salt, &[b's', b'u', b'i', b't', b'e', b':', suite], 32)
        .expect("hkdf expand of 32 bytes cannot fail")
}

/// PSK-phase directional key (handshake only, never used for data).
pub fn derive_bootstrap_key(psk: &[u8], direction: &str, suite: u8) -> Result<[u8; 32]> {
    let normalized = normalise_psk(psk, suite);
    let info = format!("{}/{}", String::from_utf8_lossy(LABEL_BOOTSTRAP), direction);
    let okm = hkdf_sha256(&normalized, LABEL_BOOTSTRAP, info.as_bytes(), 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    Ok(key)
}

pub fn bootstrap_nonce_prefix(key: &[u8]) -> Result<[u8; 4]> {
    let okm = hkdf_sha256(key, LABEL_BOOTSTRAP, b"nonce-prefix", 4)?;
    let mut p = [0u8; 4];
    p.copy_from_slice(&okm);
    Ok(p)
}

/// Derive the session PRK and first key set from a fresh X25519 secret.
pub fn derive_session(
    shared: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<([u8; 32], KeyMaterial)> {
    if client_nonce.len() != 16 || server_nonce.len() != 16 {
        return Err(CryptoError::Kdf);
    }
    let mut salt_input = LABEL_SESSION.to_vec();
    salt_input.extend_from_slice(client_nonce);
    salt_input.extend_from_slice(server_nonce);
    let salt = sha256(&salt_input);
    let prk = hkdf_extract(&salt, shared);
    let mut info = LABEL_SESSION.to_vec();
    info.extend_from_slice(b"/keys");
    let okm = hkdf_expand(&prk, &info, 72)?;
    Ok((prk, material_from_okm(&okm)))
}

/// Mix a fresh 32-byte seed into the PRK; returns the new PRK and key set.
pub fn derive_rekey(prk: &[u8], seed: &[u8]) -> Result<([u8; 32], KeyMaterial)> {
    if seed.len() != 32 {
        return Err(CryptoError::Kdf);
    }
    let new_prk = hkdf_extract(seed, prk);
    let mut info = LABEL_REKEY.to_vec();
    info.extend_from_slice(b"/keys");
    let okm = hkdf_expand(&new_prk, &info, 72)?;
    Ok((new_prk, material_from_okm(&okm)))
}

// ---------------------------------------------------------------------------
// handshake transcript authentication
// ---------------------------------------------------------------------------

pub fn hello_auth(
    psk: &[u8],
    role: u8,
    ident: &[u8],
    client_pub: &[u8],
    client_nonce: &[u8],
    timestamp: u64,
    suite: u8,
) -> Result<[u8; 32]> {
    if ident.len() > 255 {
        return Err(CryptoError::AuthFailed);
    }
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(LABEL_BOOTSTRAP);
    msg.extend_from_slice(b"/auth/hello");
    msg.push(role);
    msg.push(ident.len() as u8);
    msg.extend_from_slice(ident);
    msg.extend_from_slice(client_pub);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(&timestamp.to_be_bytes());
    msg.push(suite);
    Ok(hmac_sha256(psk, &msg))
}

pub fn ack_auth(
    psk: &[u8],
    ident: &[u8],
    client_pub: &[u8],
    server_pub: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
    session_id: &[u8],
    suite: u8,
) -> Result<[u8; 32]> {
    if ident.len() > 255 {
        return Err(CryptoError::AuthFailed);
    }
    let mut msg = Vec::with_capacity(160);
    msg.extend_from_slice(LABEL_BOOTSTRAP);
    msg.extend_from_slice(b"/auth/ack");
    msg.push(ident.len() as u8);
    msg.extend_from_slice(ident);
    msg.extend_from_slice(client_pub);
    msg.extend_from_slice(server_pub);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    msg.extend_from_slice(session_id);
    msg.push(suite);
    Ok(hmac_sha256(psk, &msg))
}

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

pub fn x25519_keypair() -> (x25519_dalek::EphemeralSecret, [u8; 32]) {
    let secret = x25519_dalek::EphemeralSecret::random_from_rng(OsRng);
    let public = x25519_dalek::PublicKey::from(&secret);
    (secret, public.to_bytes())
}

/// The shared secret of one handshake.
///
/// The secret is taken by value because `EphemeralSecret::diffie_hellman`
/// consumes it: a key that was used once cannot be used twice, and that is
/// the property the type is built around.  A signature that borrowed it
/// would have to clone it first, which is exactly what the type forbids.
pub fn x25519_shared(secret: x25519_dalek::EphemeralSecret, peer_pub: &[u8]) -> Result<[u8; 32]> {
    if peer_pub.len() != 32 {
        return Err(CryptoError::Exchange);
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(peer_pub);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(pk));
    if !shared.was_contributory() {
        return Err(CryptoError::Exchange);
    }
    Ok(shared.to_bytes())
}

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

/// Suites compiled into this beacon, in preference order.
pub fn supported_suites() -> Vec<u8> {
    let mut v = Vec::new();
    #[cfg(feature = "chacha")]
    v.push(SUITE_CHACHA20_POLY1305);
    v.push(SUITE_AES256_GCM);
    v
}

pub fn aead_encrypt(suite: u8, key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 32 || nonce.len() != 12 {
        return Err(CryptoError::BadKeyLength);
    }
    match suite {
        SUITE_AES256_GCM => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::BadKeyLength)?;
            cipher
                .encrypt(Nonce::from_slice(nonce), Payload { msg: pt, aad })
                .map_err(|_| CryptoError::AuthFailed)
        }
        SUITE_CHACHA20_POLY1305 => {
            #[cfg(feature = "chacha")]
            {
                use chacha20poly1305::aead::Aead as _;
                use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, Nonce as CNonce};
                let cipher =
                    ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::BadKeyLength)?;
                cipher
                    .encrypt(CNonce::from_slice(nonce), Payload { msg: pt, aad })
                    .map_err(|_| CryptoError::AuthFailed)
            }
            #[cfg(not(feature = "chacha"))]
            {
                let _ = (pt, aad);
                Err(CryptoError::UnsupportedSuite(suite))
            }
        }
        other => Err(CryptoError::UnsupportedSuite(other)),
    }
}

pub fn aead_decrypt(suite: u8, key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 32 || nonce.len() != 12 {
        return Err(CryptoError::BadKeyLength);
    }
    match suite {
        SUITE_AES256_GCM => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::BadKeyLength)?;
            cipher
                .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
                .map_err(|_| CryptoError::AuthFailed)
        }
        SUITE_CHACHA20_POLY1305 => {
            #[cfg(feature = "chacha")]
            {
                use chacha20poly1305::aead::Aead as _;
                use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, Nonce as CNonce};
                let cipher =
                    ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::BadKeyLength)?;
                cipher
                    .decrypt(CNonce::from_slice(nonce), Payload { msg: ct, aad })
                    .map_err(|_| CryptoError::AuthFailed)
            }
            #[cfg(not(feature = "chacha"))]
            {
                let _ = (ct, aad);
                Err(CryptoError::UnsupportedSuite(suite))
            }
        }
        other => Err(CryptoError::UnsupportedSuite(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_rfc7677() {
        // RFC 7677, PBKDF2-HMAC-SHA256 with password "password", salt "salt".
        let vectors = [
            (
                1u32,
                "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            ),
            (
                2,
                "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            ),
            (
                4096,
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            ),
        ];
        for (count, want) in vectors {
            let dk = pbkdf2_sha256(b"password", b"salt", count, 32);
            assert_eq!(hex_encode(&dk), want, "iterations={count}");
        }
    }

    #[test]
    fn aes256_cbc_decrypts_reference_vectors() {
        // Key 0x00..=0x1f, IV 0x10..=0x1f; ciphertexts from a reference
        // AES-256-CBC encryption (PKCS#7 padded), including the
        // full-block padding case a 16-byte plaintext produces.
        let key: Vec<u8> = (0u8..32).collect();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&(16u8..32).collect::<Vec<u8>>());
        let cases: [(&[u8], &str); 3] = [
            (b"test", "abfcfda35a656fb5946f0fcb517ef1f0"),
            (
                b"0123456789abcdef",
                "879adb94b99e35f6f6d9680548bb71d1a509dfb8c1d49c21bd828cbaa86365eb",
            ),
            (
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "721e60c585fdbe8ef631cd482b8fb4bcd8d60bf693fa0db43cbea9af54dbcb16",
            ),
        ];
        for (want, ct_hex) in cases {
            let ct = hex_decode(ct_hex).unwrap();
            assert_eq!(aes256_cbc_decrypt(&key, &iv, &ct).unwrap(), want);
        }
        // The FIPS-197 block under CBC with a zero IV and one padding
        // block appended is not a case; a wrong key simply fails, and
        // a truncated input is refused rather than decrypted short.
        let ct = hex_decode("abfcfda35a656fb5946f0fcb517ef1f0").unwrap();
        assert!(aes256_cbc_decrypt(&[9u8; 32], &iv, &ct).is_none());
        assert!(aes256_cbc_decrypt(&key, &iv, &ct[..8]).is_none());
    }

    #[test]
    fn hkdf_matches_rfc5869() {
        // RFC 5869, test case 1.
        let ikm = vec![0x0b; 22];
        let salt = (0u8..=0x0c).collect::<Vec<u8>>();
        let info = (0xf0u8..=0xf9).collect::<Vec<u8>>();
        let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
        let want =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        assert_eq!(hex_encode(&okm), want);
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let aad = b"prelude";
        let ct = aead_encrypt(SUITE_AES256_GCM, &key, &nonce, aad, b"secret").unwrap();
        assert_eq!(
            aead_decrypt(SUITE_AES256_GCM, &key, &nonce, aad, &ct).unwrap(),
            b"secret"
        );
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(aead_decrypt(SUITE_AES256_GCM, &key, &nonce, aad, &bad).is_err());
    }

    #[test]
    fn the_zeroizer_clears_the_buffer() {
        let mut buf = vec![0xaau8; 64];
        super::zeroize(&mut buf);
        assert!(buf.iter().all(|b| *b == 0));
    }

    pub fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        for pair in bytes.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
        }
        Some(out)
    }
}
