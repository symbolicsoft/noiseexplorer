/* ---------------------------------------------------------------- *
 * TYPES                                                            *
 * ---------------------------------------------------------------- */
use constant_time_eq::constant_time_eq;
use crate::{
    consts::{DHLEN, EMPTY_KEY, HASHLEN, MAX_NONCE, forbidden_curve_values},
    error::NoiseError,
};
use getrandom::fill as getrandom;
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

fn decode_str_32(s: &str) -> Result<[u8; DHLEN], NoiseError> {
    if let Ok(x) = hex::decode(s) {
        if x.len() == DHLEN {
            let mut temp: [u8; DHLEN] = [0_u8; DHLEN];
            temp.copy_from_slice(&x[..]);
            Ok(temp)
        } else {
            Err(NoiseError::InvalidInputError)
        }
    } else {
        Err(NoiseError::InvalidInputError)
    }
}

#[derive(Clone)]
pub(crate) struct Hash {
    h: [u8; HASHLEN],
}
impl Hash {
    pub(crate) fn clear(&mut self) {
        self.h.zeroize();
    }
    pub(crate) fn from_bytes(hash: [u8; HASHLEN]) -> Self {
        Self {
            h: hash,
        }
    }
    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.h
    }
    pub(crate) fn new() -> Self {
        Self::from_bytes([0_u8; HASHLEN])
    }
}
impl Drop for Hash {
    fn drop(&mut self) {
        self.clear();
    }
}

#[wasm_bindgen]
#[derive(Clone, Default)]
pub struct Key {
    k: [u8; DHLEN],
}
impl Key {
    pub(crate) fn clear(&mut self) {
        self.k.zeroize();
    }
    /// Instantiates a new empty `Key`.
    pub fn new() -> Self {
        Self::from_bytes(EMPTY_KEY)
    }
    /// Instantiates a new `Key` from an array of `DHLEN` bytes.
    pub fn from_bytes(key: [u8; DHLEN]) -> Self {
        Self {
            k: key,
        }
    }
    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.k
    }
    /// Checks whether a `Key` object is empty or not.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::Key,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let empty_key1 = Key::from_str("0000000000000000000000000000000000000000000000000000000000000000")?;
    ///     let empty_key2 = Key::new();
    ///     let k = Key::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    ///     assert!(empty_key1.is_empty());
    ///     assert!(empty_key2.is_empty());
    ///     assert!(!k.is_empty());
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        constant_time_eq(&self.k[..], &EMPTY_KEY)
    }
    /// Derives a `PublicKey` from the `Key` and returns it.
    pub fn generate_public_key(&self) -> PublicKey {
        let secret = StaticSecret::from(self.k);
        let pub_key = X25519PublicKey::from(&secret);
        PublicKey::from_bytes(pub_key.to_bytes()).unwrap_or_else(|_| PublicKey::empty())
    }
}
impl Drop for Key {
    fn drop(&mut self) {
        self.clear();
    }
}
impl std::str::FromStr for Key {
    type Err = NoiseError;
    /// Instantiates a new `Key` from a string of hexadecimal values.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::Key,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let k = Key::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    fn from_str(key: &str) -> Result<Self, NoiseError> {
        let a = decode_str_32(key)?;
        Ok(Self::from_bytes(a))
    }
}

#[wasm_bindgen]
pub struct Psk {
    psk: [u8; DHLEN],
}
impl Default for Psk {
    /// Instantiates a new empty `Psk`.
    fn default() -> Self {
        Self::from_bytes(EMPTY_KEY)
    }
}
impl Psk {
    pub(crate) fn clear(&mut self) {
        self.psk.zeroize();
    }
    /// Instantiates a new `Psk` from an array of `DHLEN` bytes.
    pub fn from_bytes(k: [u8; DHLEN]) -> Self {
        Self {
            psk: k,
        }
    }
    #[allow(dead_code)]
    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.psk
    }
    /// Checks whether a `Psk` object is empty or not.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::Psk,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let empty_key1 = Psk::from_str("0000000000000000000000000000000000000000000000000000000000000000")?;
    ///     let empty_key2 = Psk::default();
    ///     let k = Psk::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    ///     assert!(empty_key1.is_empty());
    ///     assert!(empty_key2.is_empty());
    ///     assert!(!k.is_empty());
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        constant_time_eq(&self.psk[..], &EMPTY_KEY)
    }
}
impl Drop for Psk {
    fn drop(&mut self) {
        self.clear();
    }
}
impl Clone for Psk {
    fn clone(&self) -> Self {
        Self {
            psk: self.as_bytes(),
        }
    }
}
impl std::str::FromStr for Psk {
    type Err = NoiseError;
    /// Instantiates a new `Psk` from a string of hexadecimal values.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::Psk,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let k = Psk::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    fn from_str(k: &str) -> Result<Self, NoiseError> {
        let psk = decode_str_32(k)?;
        Ok(Self::from_bytes(psk))
    }
}

#[wasm_bindgen]
pub struct PrivateKey {
    k: [u8; DHLEN],
}
impl PrivateKey {
    pub(crate) fn clear(&mut self) {
        self.k.zeroize();
    }
    /// Instantiates a new empty `PrivateKey`.
    pub fn empty() -> Self {
        Self {
            k: EMPTY_KEY,
        }
    }
    /// Instantiates a new `PrivateKey` from an array of `DHLEN` bytes.
    pub fn from_bytes(k: [u8; DHLEN]) -> Self {
        Self {
            k,
        }
    }
    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.k
    }
    /// Checks whether a `PrivateKey` object is empty or not.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::PrivateKey,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let empty_key1 = PrivateKey::from_str("0000000000000000000000000000000000000000000000000000000000000000")?;
    ///     let empty_key2 = PrivateKey::empty();
    ///     let k = PrivateKey::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    ///     assert!(empty_key1.is_empty());
    ///     assert!(empty_key2.is_empty());
    ///     assert!(!k.is_empty());
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        constant_time_eq(&self.k[..], &EMPTY_KEY)
    }
    /// Derives a `PublicKey` from the `PrivateKey` then returns `Ok(PublicKey)` when successful and `Err(NoiseError)` otherwise.
    pub fn generate_public_key(&self) -> Result<PublicKey, NoiseError> {
        if self.is_empty() {
            return Err(NoiseError::InvalidKeyError);
        }
        let secret = StaticSecret::from(self.k);
        let pub_key = X25519PublicKey::from(&secret);
        PublicKey::from_bytes(pub_key.to_bytes())
    }
}
impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.clear();
    }
}
impl std::str::FromStr for PrivateKey {
    type Err = NoiseError;
    /// Instantiates a new `PrivateKey` from a string of hexadecimal values.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::PrivateKey,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let k = PrivateKey::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    fn from_str(key: &str) -> Result<Self, NoiseError> {
        let k = decode_str_32(key)?;
        Ok(Self::from_bytes(k))
    }
}

#[wasm_bindgen]
#[derive(Copy, Clone)]
pub struct PublicKey {
    k: [u8; DHLEN],
}
impl PublicKey {
    /// Instantiates a new empty `PublicKey`.
    pub fn empty() -> Self {
        Self {
            k: EMPTY_KEY,
        }
    }
    /// Instantiates a new `PublicKey` from an array of `DHLEN` bytes.
    pub fn from_bytes(k: [u8; DHLEN]) -> Result<Self, NoiseError> {
        let mut masked = k;
        masked[31] &= 0x7f;
        let mut invalid = false;
        for (idx, forbidden) in forbidden_curve_values.iter().enumerate() {
            invalid |= constant_time_eq(&k, forbidden);
            if idx < 7 {
                invalid |= constant_time_eq(&masked, forbidden);
            }
        }
        if invalid {
            return Err(NoiseError::InvalidPublicKeyError);
        }
        Ok(Self {
            k,
        })
    }

    pub(crate) fn clear(&mut self) {
        self.k.zeroize();
    }
    pub fn as_bytes(&self) -> [u8; DHLEN] {
        self.k
    }
    /// Checks whether a `PublicKey` object is empty or not.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::PublicKey,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let empty_key = PublicKey::empty();
    ///     let k = PublicKey::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    ///     assert!(empty_key.is_empty());
    ///     assert!(!k.is_empty());
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        constant_time_eq(&self.k[..], &EMPTY_KEY)
    }
}
impl std::str::FromStr for PublicKey {
    type Err = NoiseError;
    /// Instantiates a new `PublicKey` from a string of hexadecimal values.
    /// Returns `Ok(PublicKey)` when successful and `Err(NoiseError)` otherwise.
    /// # Example
    ///
    /// ```
    /// # use noiseexplorer_$NOISE2WASM_N$_wasm::{
    /// #   error::NoiseError,
    /// #   types::PublicKey,
    /// # };
    /// # use std::str::FromStr;
    /// # fn try_main() -> Result<(), NoiseError> {
    ///     let k = PublicKey::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")?;
    ///     println!("{:?}", k.as_bytes());
    /// #   Ok(())
    /// # }
    /// # fn main() {
    /// #   try_main().unwrap();
    /// # }
    /// ```
    fn from_str(key: &str) -> Result<Self, NoiseError> {
        let pk = decode_str_32(key)?;
        PublicKey::from_bytes(pk)
    }
}

#[derive(Copy, Clone)]
pub(crate) struct Nonce {
    n: u64,
}
impl Nonce {
    pub(crate) fn new() -> Self {
        Self {
            n: 0_u64,
        }
    }
    pub(crate) fn increment(&mut self) {
        self.n = self.n.saturating_add(1);
    }
    pub(crate) fn get_value(self) -> Result<u64, NoiseError> {
        if self.n == MAX_NONCE {
            return Err(NoiseError::ExhaustedNonceError);
        }
        Ok(self.n)
    }
}

#[wasm_bindgen]
pub struct Keypair {
    private_key: PrivateKey,
    public_key: PublicKey,
}
impl Default for Keypair {
    /// Instantiates a `Keypair` by generating a `PrivateKey` from random bytes using `getrandom`, then deriving the corresponding `PublicKey`.
    fn default() -> Self {
        loop {
            let mut key = [0_u8; DHLEN];
            getrandom(&mut key).expect("getrandom failed");
            let private_key: PrivateKey = PrivateKey::from_bytes(key);
            key.zeroize();
            if let Ok(public_key) = private_key.generate_public_key() {
                return Self {
                    private_key,
                    public_key,
                };
            }
        }
    }
}
impl Keypair {
    pub fn clear(&mut self) {
        self.private_key.clear();
        self.public_key.clear();
    }
    /// Instantiates a `Keypair` where the `PrivateKey` and `PublicKey` fields are filled with 0 bytes.
    pub fn new_empty() -> Self {
        Self {
            private_key: PrivateKey::empty(),
            public_key: PublicKey::empty(),
        }
    }

    pub(crate) fn dh(&self, public_key: &[u8; DHLEN]) -> [u8; DHLEN] {
        let mut sk = self.private_key.as_bytes();
        let secret = StaticSecret::from(sk);
        sk.zeroize();
        let peer = X25519PublicKey::from(*public_key);
        secret.diffie_hellman(&peer).to_bytes()
    }
    /// Checks if the `PrivateKey` field of a `Keypair` is empty and returns either `true` or `false` accordingly.
    pub fn is_empty(&self) -> bool {
        self.private_key.is_empty()
    }
    /// Derives a `PublicKey` from a `PrivateKey` object.
    /// Returns an `Ok(Keypair)` containing the previous two values and `Err(NoiseError)` otherwise.
    pub fn from_key(k: PrivateKey) -> Result<Self, NoiseError> {
        let public_key: PublicKey = k.generate_public_key()?;
        Ok(Self {
            private_key: k,
            public_key,
        })
    }
    /// Derives a `PublicKey` from a `PrivateKey`.
    /// Returns an `Ok(Keypair)` containing the previous two values and `Err(NoiseError)` otherwise.
    pub fn from_private_key(k: PrivateKey) -> Result<Self, NoiseError> {
        Self::from_key(k)
    }
    /// Returns the `PublicKey` value from the `Keypair`.
    pub fn get_public_key(&self) -> PublicKey {
        self.public_key
    }
}
impl Drop for Keypair {
    fn drop(&mut self) {
        self.clear();
    }
}

#[test]
fn public_key_validation_test() {
    let bad_public_keys = vec![
        PublicKey::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        PublicKey::from_bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        PublicKey::from_bytes([224, 235, 122, 124, 59, 65, 184, 174, 22, 86, 227, 250, 241, 159, 196, 106, 218, 9, 141, 235, 156, 50, 177, 253, 134, 98, 5, 22, 95, 73, 184, 0]),
        PublicKey::from_bytes([95, 156, 149, 188, 163, 80, 140, 36, 177, 208, 177, 85, 156, 131, 239, 91, 4, 68, 92, 196, 88, 28, 142, 134, 216, 34, 78, 221, 208, 159, 17, 87]),
        PublicKey::from_bytes([236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127]),
        PublicKey::from_bytes([237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127]),
        PublicKey::from_bytes([238, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127]),
        PublicKey::from_bytes([205, 235, 122, 124, 59, 65, 184, 174, 22, 86, 227, 250, 241, 159, 196, 106, 218, 9, 141, 235, 156, 50, 177, 253, 134, 98, 5, 22, 95, 73, 184, 128]),
        PublicKey::from_bytes([76, 156, 149, 188, 163, 80, 140, 36, 177, 208, 177, 85, 156, 131, 239, 91, 4, 68, 92, 196, 88, 28, 142, 134, 216, 34, 78, 221, 208, 159, 17, 215]),
        PublicKey::from_bytes([217, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]),
        PublicKey::from_bytes([218, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]),
        PublicKey::from_bytes([219, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]),
        // RFC 7748 bit-255-set equivalents of low-order points
        PublicKey::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128]),
        PublicKey::from_bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128]),
        PublicKey::from_bytes([236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]),
    ];

    for i in bad_public_keys {
        if i.is_ok() {
            panic!("Allowed forbidden Public Key value");
        }
    }

    if PublicKey::from_bytes(decode_str_32("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62").unwrap()).is_err() {
        panic!("Denied valid Public Key value");
    }
}
