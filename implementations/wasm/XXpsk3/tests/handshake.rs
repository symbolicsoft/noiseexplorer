#![allow(non_snake_case, non_upper_case_globals, unused_assignments, unused_imports)]
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

use noiseexplorer_xxpsk3_wasm::{
	consts::{DHLEN, MAC_LENGTH},
	error::NoiseError,
	noisesession::NoiseSession,
	types::{Keypair, PrivateKey, PublicKey, Psk},
};
use std::str::FromStr;

fn decode_str(s: &str) -> Vec<u8> {
 	hex::decode(s).unwrap()
 }

#[wasm_bindgen_test]
fn noiseexplorer_test_xxpsk3() {

	let mut prologue: Vec<u8> = Vec::new();
	let mut messageA: Vec<u8> = Vec::new();	
	let mut messageB: Vec<u8> = Vec::new();
	let mut messageC: Vec<u8> = Vec::new();
	let mut messageD: Vec<u8> = Vec::new();	
	let mut messageE: Vec<u8> = Vec::new();
	let mut messageF: Vec<u8> = Vec::new();

	prologue = decode_str("4a6f686e2047616c74");
	let initiator_static_private = PrivateKey::from_str("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
	let responder_static_private = PrivateKey::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
	let initiator_static_kp = Keypair::from_private_key(initiator_static_private).unwrap();
	let responder_static_kp = Keypair::from_private_key(responder_static_private).unwrap();
	let psk = Psk::from_str("54686973206973206d7920417573747269616e20706572737065637469766521").unwrap();
	
	let mut initiator_session: NoiseSession = NoiseSession::init_session(true, &prologue[..], initiator_static_kp, psk.clone());
	let mut responder_session: NoiseSession = NoiseSession::init_session(false, &prologue[..], responder_static_kp, psk);
	let initiator_ephemeral_private = PrivateKey::from_str("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
	let initiator_ephemeral_kp = Keypair::from_private_key(initiator_ephemeral_private).unwrap();
	initiator_session.set_ephemeral_keypair(initiator_ephemeral_kp);
	let responder_ephemeral_private = PrivateKey::from_str("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").unwrap();
	let responder_ephemeral_kp = Keypair::from_private_key(responder_ephemeral_private).unwrap();
	responder_session.set_ephemeral_keypair(responder_ephemeral_kp);
	messageA.extend_from_slice(&[0u8; DHLEN][..]);
	let payloadA: Vec<u8> = decode_str("4c756477696720766f6e204d69736573");
	messageA.extend_from_slice(&payloadA[..]);
	messageA.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tA: Vec<u8> = decode_str("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944325ea71699951ece20f284b6ad9604a029eb335bf84564c308b6ade90ae45078");
	// messageA length is 48 + payload length,
	// payload starts at index 32
	initiator_session.send_message(&mut messageA[..]).unwrap();
	let mut recvA = messageA.clone();
	responder_session.recv_message(&mut recvA[..]).unwrap();
	assert_eq!(&recvA[32..32 + payloadA.len()], &payloadA[..]);
	assert_eq!(&recvA[recvA.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	messageB.extend_from_slice(&[0u8; DHLEN][..]);
	messageB.extend_from_slice(&[0u8; DHLEN + MAC_LENGTH][..]);
	let payloadB: Vec<u8> = decode_str("4d757272617920526f746862617264");
	messageB.extend_from_slice(&payloadB[..]);
	messageB.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tB: Vec<u8> = decode_str("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088432645535233ffe1432564d66a85227b677ced6fc2730ae0998ff49aa1dc56b8186e31b16e416f5d9c03c71f6c34fd37ec013105020070a8b00c000ce7ed56629c119795f96463274bc05519d5c24dc1");
	// messageB length is 96 + payload length,
	// payload starts at index 80
	responder_session.send_message(&mut messageB[..]).unwrap();
	let mut recvB = messageB.clone();
	initiator_session.recv_message(&mut recvB[..]).unwrap();
	assert_eq!(&recvB[80..80 + payloadB.len()], &payloadB[..]);
	assert_eq!(&recvB[recvB.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	messageC.extend_from_slice(&[0u8; DHLEN + MAC_LENGTH][..]);
	let payloadC: Vec<u8> = decode_str("462e20412e20486179656b");
	messageC.extend_from_slice(&payloadC[..]);
	messageC.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tC: Vec<u8> = decode_str("adf16c5375ec4172576783fd59f2bfa5c7a320d0a13b759592e1a2ddf5524cce59ccbb92ff5d321fced3bdb2840596df562c0e68aad41b090abd285f6d300130072e06964a6ba494e58d47");
	// messageC length is 64 + payload length,
	// payload starts at index 48
	initiator_session.send_message(&mut messageC[..]).unwrap();
	let mut recvC = messageC.clone();
	responder_session.recv_message(&mut recvC[..]).unwrap();
	assert_eq!(&recvC[48..48 + payloadC.len()], &payloadC[..]);
	assert_eq!(&recvC[recvC.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	assert!(initiator_session.is_transport());
	assert!(responder_session.is_transport());
	assert_eq!(initiator_session.get_handshake_hash().unwrap().to_vec(), decode_str("fc0819f08aebc23de9a783653d8d7d6395b7d243d9deec12f5d6fe2f4c206673"));
	assert_eq!(responder_session.get_handshake_hash().unwrap().to_vec(), decode_str("fc0819f08aebc23de9a783653d8d7d6395b7d243d9deec12f5d6fe2f4c206673"));
	let payloadD: Vec<u8> = decode_str("4361726c204d656e676572");
	messageD.extend_from_slice(&payloadD[..]);
	messageD.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tD: Vec<u8> = decode_str("dcdc045c8e9ec36c8ea4078552e5849f87cb9bdfbd2a4eee3baaf6");
	// messageD length is 16 + payload length,
	// payload starts at index 0
	responder_session.send_message(&mut messageD[..]).unwrap();
	let mut recvD = messageD.clone();
	initiator_session.recv_message(&mut recvD[..]).unwrap();
	assert_eq!(&recvD[..payloadD.len()], &payloadD[..]);
	assert_eq!(&recvD[recvD.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	let payloadE: Vec<u8> = decode_str("4a65616e2d426170746973746520536179");
	messageE.extend_from_slice(&payloadE[..]);
	messageE.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tE: Vec<u8> = decode_str("4d11ed1f242e199dbcbc9773495834a95e8a6109e2b555aeb50780e69b152821e4");
	// messageE length is 16 + payload length,
	// payload starts at index 0
	initiator_session.send_message(&mut messageE[..]).unwrap();
	let mut recvE = messageE.clone();
	responder_session.recv_message(&mut recvE[..]).unwrap();
	assert_eq!(&recvE[..payloadE.len()], &payloadE[..]);
	assert_eq!(&recvE[recvE.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	let payloadF: Vec<u8> = decode_str("457567656e2042f6686d20766f6e2042617765726b");
	messageF.extend_from_slice(&payloadF[..]);
	messageF.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tF: Vec<u8> = decode_str("4d1e6873ffcc88490be6914928590f63253c2db434f1f206f083f89ca559a3e60a8dcc4f12");
	// messageF length is 16 + payload length,
	// payload starts at index 0
	responder_session.send_message(&mut messageF[..]).unwrap();
	let mut recvF = messageF.clone();
	initiator_session.recv_message(&mut recvF[..]).unwrap();
	assert_eq!(&recvF[..payloadF.len()], &payloadF[..]);
	assert_eq!(&recvF[recvF.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	assert!(tA == messageA, "\n\n\nTest A: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tA, messageA);
	assert!(tB == messageB, "\n\n\nTest B: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tB, messageB);
	assert!(tC == messageC, "\n\n\nTest C: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tC, messageC);
	assert!(tD == messageD, "\n\n\nTest D: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tD, messageD);
	assert!(tE == messageE, "\n\n\nTest E: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tE, messageE);
	assert!(tF == messageF, "\n\n\nTest F: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tF, messageF);
}
