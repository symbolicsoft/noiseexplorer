/* ---------------------------------------------------------------- *
 * PRIMITIVES                                                       *
 * ---------------------------------------------------------------- */

use crate::{
	consts::{BLOCKLEN, DHLEN, EMPTY_HASH, HASHLEN, MAC_LENGTH},
	utils::{from_slice_hashlen, prep_nonce},
};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit, Nonce as AeadNonce, Tag};
use zeroize::Zeroize;

pub(crate) fn encrypt(k: [u8; DHLEN], n: u64, ad: &[u8], in_out: &mut [u8], mac: &mut [u8; MAC_LENGTH]) {
	let cipher = ChaCha20Poly1305::new(k.as_ref().into());
	let nonce = prep_nonce(n);
	let tag = cipher
		.encrypt_in_place_detached(AeadNonce::from_slice(&nonce), ad, in_out)
		.expect("ChaCha20Poly1305 encryption failed");
	mac.copy_from_slice(tag.as_slice());
}

pub(crate) fn decrypt(k: [u8; DHLEN], n: u64, ad: &[u8], in_out: &mut [u8], mac: &[u8; MAC_LENGTH]) -> bool {
	let cipher = ChaCha20Poly1305::new(k.as_ref().into());
	let nonce = prep_nonce(n);
	cipher
		.decrypt_in_place_detached(
			AeadNonce::from_slice(&nonce),
			ad,
			in_out,
			Tag::from_slice(mac),
		)
		.is_ok()
}

pub(crate) fn hash(data: &[u8]) -> [u8; HASHLEN] {
	let mut context = Blake2s256::new();
	context.update(data);
	from_slice_hashlen(context.finalize().as_slice())
}

pub(crate) fn hash_with_context(con: &[u8], data: &[u8]) -> [u8; HASHLEN] {
	let mut context = Blake2s256::new();
	context.update(con);
	context.update(data);
	from_slice_hashlen(context.finalize().as_slice())
}

pub(crate) fn hmac(key: &[u8], data: &[u8], out: &mut [u8]) {
	let mut context = Blake2s256::new();
	let mut ipad = [0x36_u8; BLOCKLEN];
	let mut opad = [0x5c_u8; BLOCKLEN];
	let mut hashed_key = [0_u8; HASHLEN];
	let key_bytes: &[u8] = if key.len() > BLOCKLEN {
		hashed_key = hash(key);
		&hashed_key
	} else {
		key
	};
	for count in 0..key_bytes.len() {
		ipad[count] ^= key_bytes[count];
		opad[count] ^= key_bytes[count];
	}
	context.update(&ipad[..BLOCKLEN]);
	context.update(data);
	let inner_output = context.finalize();
	let mut outer = Blake2s256::new();
	outer.update(&opad[..BLOCKLEN]);
	outer.update(inner_output.as_slice());
	out.copy_from_slice(outer.finalize().as_slice());
	ipad.zeroize();
	opad.zeroize();
	hashed_key.zeroize();
}

pub(crate) fn hkdf(
	chaining_key: &[u8], input_key_material: &[u8], outputs: usize, out1: &mut [u8],
	out2: &mut [u8], out3: &mut [u8],
) {
	let mut temp_key = EMPTY_HASH;
	hmac(chaining_key, input_key_material, &mut temp_key);
	hmac(&temp_key, &[1_u8], out1);
	if outputs == 1 {
		temp_key.zeroize();
		return;
	}
	let mut in2 = [0_u8; HASHLEN + 1];
	copy_slices!(&out1[0..HASHLEN], &mut in2);
	in2[HASHLEN] = 2;
	hmac(&temp_key, &in2[..=HASHLEN], out2);
	in2.zeroize();
	if outputs == 2 {
		temp_key.zeroize();
		return;
	}
	let mut in3 = [0_u8; HASHLEN + 1];
	copy_slices!(&out2[0..HASHLEN], &mut in3);
	in3[HASHLEN] = 3;
	hmac(&temp_key, &in3[..=HASHLEN], out3);
	in3.zeroize();
	temp_key.zeroize();
}
