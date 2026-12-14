/* ---------------------------------------------------------------- *
 * STATE MANAGEMENT                                                 *
 * ---------------------------------------------------------------- */

use crate::{
	consts::{DHLEN, EMPTY_HASH, EMPTY_KEY, HASHLEN, MAC_LENGTH, MAX_NONCE, ZEROLEN},
	error::NoiseError,
	prims::{decrypt, encrypt, hash, hash_with_context, hkdf},
	types::{Hash, Key, Keypair, Nonce, Psk, PublicKey},
	utils::from_slice_hashlen,
};
use zeroize::Zeroize;

#[derive(Clone)]
pub(crate) struct CipherState {
	k: Key,
	n: Nonce,
}
impl CipherState {
	pub(crate) fn new() -> Self {
		Self::from_key(Key::new())
	}

	pub(crate) fn clear_key(&mut self) {
		self.k.clear();
	}

	pub(crate) fn clear(&mut self) {
		self.k.clear();
		self.n = Nonce::new();
	}

	pub(crate) fn from_key(key: Key) -> Self {
		let nonce: Nonce = Nonce::new();
		Self {
			k: key,
			n: nonce,
		}
	}

	pub(crate) fn has_key(&self) -> bool {
		!self.k.is_empty()
	}

	#[allow(dead_code)]
	pub(crate) fn set_nonce(&mut self, n: Nonce) {
		self.n = n;
	}

	#[allow(dead_code)]
	pub(crate) fn get_nonce(&self) -> Nonce {
		self.n
	}

	pub(crate) fn encrypt_with_ad(
		&mut self, ad: &[u8], in_out: &mut [u8], mac: &mut [u8; MAC_LENGTH],
	) -> Result<(), NoiseError> {
		let nonce = self.n.get_value()?;
		if self.has_key() {
			let mut ciphertext: Vec<u8> = vec![0u8; in_out.len()];
			let mut key_bytes = self.k.as_bytes();
			encrypt(key_bytes, nonce, ad, in_out, &mut ciphertext[..], mac);
			key_bytes.zeroize();
			in_out.copy_from_slice(&ciphertext[..]);
			ciphertext.zeroize();
			self.n.increment();
			return Ok(());
		}
		Err(NoiseError::EmptyKeyError)
	}

	pub(crate) fn decrypt_with_ad(
		&mut self, ad: &[u8], in_out: &mut [u8], mac: &mut [u8; MAC_LENGTH],
	) -> Result<(), NoiseError> {
		let nonce = self.n.get_value()?;
		if self.has_key() {
			let mut plaintext: Vec<u8> = vec![0u8; in_out.len()];
			let mut key_bytes = self.k.as_bytes();
			let ok = decrypt(key_bytes, nonce, ad, &mut plaintext[..], in_out, mac);
			key_bytes.zeroize();
			if ok {
				in_out.copy_from_slice(&plaintext[..]);
				plaintext.zeroize();
				self.n.increment();
				return Ok(());
			}
			plaintext.zeroize();
			return Err(NoiseError::DecryptionError);
		}
		Err(NoiseError::EmptyKeyError)
	}

	#[allow(dead_code)]
	pub(crate) fn rekey(&mut self) {
		if !self.has_key() {
			return;
		}
		let mut out: [u8; DHLEN] = [0_u8; DHLEN];
		let mut key_bytes = self.k.as_bytes();
		encrypt(
			key_bytes,
			MAX_NONCE,
			&ZEROLEN[..],
			&EMPTY_KEY[..],
			&mut out[..],
			&mut [0u8; 16],
		);
		key_bytes.zeroize();
		self.k.clear();
		self.k = Key::from_bytes(out);
		out.zeroize();
	}

	pub(crate) fn write_message_regular(
		&mut self, in_out: &mut [u8],
	) -> Result<(), NoiseError> {
		if in_out.len() < MAC_LENGTH {
			return Err(NoiseError::UnsupportedMessageLengthError);
		}
		let (in_out, mac) = in_out.split_at_mut(in_out.len() - MAC_LENGTH);
		let mut temp_mac: [u8; MAC_LENGTH] = [0u8; MAC_LENGTH];
		self.encrypt_with_ad(&ZEROLEN[..], in_out, &mut temp_mac)?;
		mac.copy_from_slice(&temp_mac[..]);
		Ok(())
	}

	pub(crate) fn read_message_regular(
		&mut self, in_out: &mut [u8],
	) -> Result<(), NoiseError> {
		if in_out.len() < MAC_LENGTH {
			return Err(NoiseError::UnsupportedMessageLengthError);
		}
		let (in_out, mac) = in_out.split_at_mut(in_out.len() - MAC_LENGTH);
		let mut temp_mac: [u8; MAC_LENGTH] = [0u8; MAC_LENGTH];
		temp_mac.copy_from_slice(mac);
		self.decrypt_with_ad(&ZEROLEN[..], in_out, &mut temp_mac)?;
		mac.zeroize();
		temp_mac.zeroize();
		Ok(())
	}
}

impl Drop for CipherState {
	fn drop(&mut self) {
		self.clear();
	}
}

#[derive(Clone)]
pub(crate) struct SymmetricState {
	cs: CipherState,
	ck: Hash,
	h:  Hash,
}

impl SymmetricState {
	pub(crate) fn clear(&mut self) {
		self.cs.clear_key();
		self.ck.clear();
		self.h.clear();
	}

	pub(crate) fn initialize_symmetric(protocol_name: &[u8]) -> Self {
		let h: Hash = match protocol_name.len() {
			0..=31 => {
				let mut temp = [0u8; HASHLEN];
				let (protocol_name_len, _) = temp.split_at_mut(protocol_name.len());
				protocol_name_len.copy_from_slice(protocol_name);
				Hash::from_bytes(from_slice_hashlen(&temp[..]))
			},
			32 => Hash::from_bytes(from_slice_hashlen(protocol_name)),
			_ => Hash::from_bytes(hash(protocol_name)),
		};
		let ck: Hash = Hash::from_bytes(from_slice_hashlen(&h.as_bytes()[..]));
		let cs: CipherState = CipherState::new();
		Self {
			cs,
			ck,
			h,
		}
	}

	pub(crate) fn mix_key(&mut self, input_key_material: &[u8]) {
		let mut out0: [u8; HASHLEN] = EMPTY_HASH;
		let mut out1: [u8; HASHLEN] = EMPTY_HASH;
		let mut out2: [u8; HASHLEN] = EMPTY_HASH;
		hkdf(
			&self.ck.as_bytes()[..],
			input_key_material,
			2,
			&mut out0[..],
			&mut out1[..],
			&mut out2[..],
		);
		self.ck = Hash::from_bytes(out0);
		let mut temp_k: [u8; 32] = EMPTY_KEY;
		temp_k.copy_from_slice(&out1[..32]);
		self.cs = CipherState::from_key(Key::from_bytes(temp_k));
		out0.zeroize();
		out1.zeroize();
		out2.zeroize();
		temp_k.zeroize();
	}

	pub(crate) fn mix_hash(&mut self, data: &[u8]) {
		self.h = Hash::from_bytes(hash_with_context(&self.h.as_bytes()[..], data));
	}

	#[allow(dead_code)]
	pub(crate) fn mix_key_and_hash(&mut self, input_key_material: &[u8]) {
		let mut out0: [u8; HASHLEN] = EMPTY_HASH;
		let mut out1: [u8; HASHLEN] = EMPTY_HASH;
		let mut out2: [u8; HASHLEN] = EMPTY_HASH;
		hkdf(
			&self.ck.as_bytes()[..],
			input_key_material,
			3,
			&mut out0[..],
			&mut out1[..],
			&mut out2[..],
		);
		self.ck = Hash::from_bytes(out0);
		let mut temp_h: [u8; HASHLEN] = out1;
		let mut temp_k: [u8; DHLEN] = out2;
		self.mix_hash(&temp_h[..]);
		self.cs = CipherState::from_key(Key::from_bytes(temp_k));
		out0.zeroize();
		out1.zeroize();
		out2.zeroize();
		temp_h.zeroize();
		temp_k.zeroize();
	}

	#[allow(dead_code)]
	pub(crate) fn get_handshake_hash(&self) -> [u8; HASHLEN] {
		from_slice_hashlen(&self.h.as_bytes()[..])
	}

	pub(crate) fn encrypt_and_hash(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		if in_out.len() < MAC_LENGTH {
			return Err(NoiseError::MissingHsMacError);
		}
		let mut temp_mac: [u8; MAC_LENGTH] = [0u8; MAC_LENGTH];
		let (plaintext, mac) = in_out.split_at_mut(in_out.len() - MAC_LENGTH);
		self.cs.encrypt_with_ad(&self.h.as_bytes()[..], plaintext, &mut temp_mac)?;
		mac.copy_from_slice(&temp_mac[..]);
		self.mix_hash(in_out);
		Ok(())
	}

	pub(crate) fn decrypt_and_hash(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		if in_out.len() < MAC_LENGTH {
			return Err(NoiseError::MissingHsMacError);
		}
		let temp: Vec<u8> = in_out.to_vec();
		let (ciphertext, mac) = in_out.split_at_mut(in_out.len() - MAC_LENGTH);
		let mut temp_mac: [u8; MAC_LENGTH] = [0u8; MAC_LENGTH];
		temp_mac.copy_from_slice(mac);
		self.cs.decrypt_with_ad(&self.h.as_bytes()[..], ciphertext, &mut temp_mac)?;
		mac.zeroize();
		temp_mac.zeroize();
		self.mix_hash(&temp);
		Ok(())
	}

	pub(crate) fn split(&mut self) -> (CipherState, CipherState) {
		let mut temp_k1: [u8; HASHLEN] = EMPTY_HASH;
		let mut temp_k2: [u8; HASHLEN] = EMPTY_HASH;
		let mut out2: [u8; HASHLEN] = EMPTY_HASH;
		hkdf(
			&self.ck.as_bytes()[..],
			&ZEROLEN[..],
			2,
			&mut temp_k1[..],
			&mut temp_k2[..],
			&mut out2[..],
		);
		let cs1: CipherState =
			CipherState::from_key(Key::from_bytes(from_slice_hashlen(&temp_k1[..32])));
		temp_k1.zeroize();
		let cs2: CipherState =
			CipherState::from_key(Key::from_bytes(from_slice_hashlen(&temp_k2[..32])));
		temp_k2.zeroize();
		out2.zeroize();
		(cs1, cs2)
	}
}

impl Drop for SymmetricState {
	fn drop(&mut self) {
		self.clear();
	}
}

pub struct HandshakeState {
	ss:  SymmetricState,
	s:   Keypair,
	e:   Keypair,
	rs:  PublicKey,
	re:  PublicKey,
	psk: Psk,
}

impl HandshakeState {
	pub(crate) fn clear(&mut self) {
		self.ss.clear();
		self.s.clear();
		self.e.clear();
		self.re.clear();
		self.psk.clear();
	}

	pub(crate) fn get_remote_static_public_key(&self) -> PublicKey {
		self.rs
	}

	pub(crate) fn set_ephemeral_keypair(&mut self, e: Keypair) {
		self.e = e;
	}

	pub(crate) fn initialize_initiator(prologue: &[u8], s: Keypair, psk: Psk) -> HandshakeState {
		let protocol_name = b"Noise_X1X1_25519_ChaChaPoly_BLAKE2s";
		let mut ss: SymmetricState = SymmetricState::initialize_symmetric(&protocol_name[..]);
		ss.mix_hash(prologue);
		let rs = PublicKey::empty();
		let e = Keypair::new_empty();
		let re = PublicKey::empty();
		HandshakeState { ss, s, e, rs, re, psk }
	}

	pub(crate) fn initialize_responder(prologue: &[u8], s: Keypair, psk: Psk) -> HandshakeState {
		let protocol_name = b"Noise_X1X1_25519_ChaChaPoly_BLAKE2s";
		let mut ss: SymmetricState = SymmetricState::initialize_symmetric(&protocol_name[..]);
		ss.mix_hash(prologue);
		let rs = PublicKey::empty();
		let e = Keypair::new_empty();
		let re = PublicKey::empty();
		HandshakeState { ss, s, e, rs, re, psk }
	}
	pub(crate) fn write_message_a(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		let mut ss = self.ss.clone();
		if in_out.len() < DHLEN {
			return Err(NoiseError::MissingneError);
		}
		if self.e.is_empty() {
			self.e = Keypair::default();
		}
		let (ne, in_out) = in_out.split_at_mut(DHLEN);
		ne.copy_from_slice(&self.e.get_public_key().as_bytes()[..]);
		ss.mix_hash(ne);
		/* No PSK, so skipping mixKey */
		ss.mix_hash(in_out);
		self.ss = ss;
		Ok(())
	}

	pub(crate) fn write_message_b(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		let mut ss = self.ss.clone();
		if in_out.len() < DHLEN {
			return Err(NoiseError::MissingneError);
		}
		if self.e.is_empty() {
			self.e = Keypair::default();
		}
		let (ne, in_out) = in_out.split_at_mut(DHLEN);
		ne.copy_from_slice(&self.e.get_public_key().as_bytes()[..]);
		ss.mix_hash(ne);
		/* No PSK, so skipping mixKey */
		ss.mix_key(&self.e.dh(&self.re.as_bytes()));
		if in_out.len() < DHLEN + MAC_LENGTH {
			return Err(NoiseError::MissingnsError);
		}
		let (ns, in_out) = in_out.split_at_mut(DHLEN + MAC_LENGTH);
		ns[..DHLEN].copy_from_slice(&self.s.get_public_key().as_bytes()[..]);
		ss.encrypt_and_hash(ns)?;
		ss.encrypt_and_hash(in_out)?;
		self.ss = ss;
		Ok(())
	}

	pub(crate) fn write_message_c(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		let mut ss = self.ss.clone();
		ss.mix_key(&self.e.dh(&self.rs.as_bytes()));
		if in_out.len() < DHLEN + MAC_LENGTH {
			return Err(NoiseError::MissingnsError);
		}
		let (ns, in_out) = in_out.split_at_mut(DHLEN + MAC_LENGTH);
		ns[..DHLEN].copy_from_slice(&self.s.get_public_key().as_bytes()[..]);
		ss.encrypt_and_hash(ns)?;
		ss.encrypt_and_hash(in_out)?;
		self.ss = ss;
		Ok(())
	}

	pub(crate) fn write_message_d(&mut self, in_out: &mut [u8]) -> Result<(Hash, CipherState, CipherState), NoiseError> {
		let mut ss = self.ss.clone();
		ss.mix_key(&self.e.dh(&self.rs.as_bytes()));
		ss.encrypt_and_hash(in_out)?;
		let h: Hash = Hash::from_bytes(from_slice_hashlen(&ss.h.as_bytes()));
		let (cs1, cs2) = ss.split();
		ss.clear();
		self.ss = ss;
		Ok((h, cs1, cs2))
	}


	pub(crate) fn read_message_a(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		let mut ss = self.ss.clone();
		if in_out.len() < DHLEN {
			return Err(NoiseError::MissingreError);
		}
		let (re_bytes, in_out) = in_out.split_at_mut(DHLEN);
		let re = PublicKey::from_bytes(from_slice_hashlen(re_bytes))?;
		ss.mix_hash(&re.as_bytes()[..DHLEN]);
		/* No PSK, so skipping mixKey */
		ss.mix_hash(in_out);
		self.ss = ss;
		self.re = re;
		Ok(())
	}

	pub(crate) fn read_message_b(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		let mut ss = self.ss.clone();
		if in_out.len() < DHLEN {
			return Err(NoiseError::MissingreError);
		}
		let (re_bytes, in_out) = in_out.split_at_mut(DHLEN);
		let re = PublicKey::from_bytes(from_slice_hashlen(re_bytes))?;
		ss.mix_hash(&re.as_bytes()[..DHLEN]);
		/* No PSK, so skipping mixKey */
		ss.mix_key(&self.e.dh(&re.as_bytes()));
		if in_out.len() < MAC_LENGTH + DHLEN {
			return Err(NoiseError::MissingrsError);
		}
		let (rs_bytes, in_out) = in_out.split_at_mut(MAC_LENGTH + DHLEN);
		ss.decrypt_and_hash(rs_bytes)?;
		let rs = PublicKey::from_bytes(from_slice_hashlen(rs_bytes))?;
		ss.decrypt_and_hash(in_out)?;
		self.ss = ss;
		self.re = re;
		self.rs = rs;
		Ok(())
	}

	pub(crate) fn read_message_c(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {
		let mut ss = self.ss.clone();
		ss.mix_key(&self.s.dh(&self.re.as_bytes()));
		if in_out.len() < MAC_LENGTH + DHLEN {
			return Err(NoiseError::MissingrsError);
		}
		let (rs_bytes, in_out) = in_out.split_at_mut(MAC_LENGTH + DHLEN);
		ss.decrypt_and_hash(rs_bytes)?;
		let rs = PublicKey::from_bytes(from_slice_hashlen(rs_bytes))?;
		ss.decrypt_and_hash(in_out)?;
		self.ss = ss;
		self.rs = rs;
		Ok(())
	}

	pub(crate) fn read_message_d(&mut self, in_out: &mut [u8]) -> Result<(Hash, CipherState, CipherState), NoiseError> {
		let mut ss = self.ss.clone();
		ss.mix_key(&self.s.dh(&self.re.as_bytes()));
		ss.decrypt_and_hash(in_out)?;
		let h: Hash = Hash::from_bytes(from_slice_hashlen(&ss.h.as_bytes()));
		let (cs1, cs2) = ss.split();
		ss.clear();
		self.ss = ss;
		Ok((h, cs1, cs2))
	}


}

impl Drop for HandshakeState {
	fn drop(&mut self) {
		self.clear();
	}
}
