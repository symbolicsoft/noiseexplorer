#![allow(non_snake_case, non_upper_case_globals, unused_assignments, unused_imports)]
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

use noiseexplorer_n_wasm::{
	consts::{DHLEN, MAC_LENGTH},
	error::NoiseError,
	noisesession::NoiseSession,
	types::{Keypair, PrivateKey, PublicKey},
};
use std::str::FromStr;

fn decode_str(s: &str) -> Vec<u8> {
 	hex::decode(s).unwrap()
 }

#[wasm_bindgen_test]
fn noiseexplorer_test_n() {

	let mut prologue: Vec<u8> = Vec::new();
	let mut messageA: Vec<u8> = Vec::new();	
	let mut messageB: Vec<u8> = Vec::new();
	let mut messageC: Vec<u8> = Vec::new();
	let mut messageD: Vec<u8> = Vec::new();	
	let mut messageE: Vec<u8> = Vec::new();
	let mut messageF: Vec<u8> = Vec::new();

	prologue = decode_str("4a6f686e2047616c74");
	let initiator_static_private = PrivateKey::from_str("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
	let responder_static_private = PrivateKey::from_str("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
	let responder_static_public = responder_static_private.generate_public_key().unwrap();
	let initiator_static_kp = Keypair::from_private_key(initiator_static_private).unwrap();
	let responder_static_kp = Keypair::from_private_key(responder_static_private).unwrap();
	
	let mut initiator_session: NoiseSession = NoiseSession::init_session(true, &prologue[..], initiator_static_kp, Some(responder_static_public));
	let mut responder_session: NoiseSession = NoiseSession::init_session(false, &prologue[..], responder_static_kp, None);
	let initiator_ephemeral_private = PrivateKey::from_str("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
	let initiator_ephemeral_kp = Keypair::from_private_key(initiator_ephemeral_private).unwrap();
	initiator_session.set_ephemeral_keypair(initiator_ephemeral_kp);
	messageA.extend_from_slice(&[0u8; DHLEN][..]);
	let payloadA: Vec<u8> = decode_str("4c756477696720766f6e204d69736573");
	messageA.extend_from_slice(&payloadA[..]);
	messageA.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tA: Vec<u8> = decode_str("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79441b168ed8bbe8220b52bbbde6593d109d78c299b567f6e69276efcf2659c39073");
	// messageA length is 48 + payload length,
	// payload starts at index 32
	initiator_session.send_message(&mut messageA[..]).unwrap();
	let mut recvA = messageA.clone();
	responder_session.recv_message(&mut recvA[..]).unwrap();
	assert_eq!(&recvA[32..32 + payloadA.len()], &payloadA[..]);
	assert_eq!(&recvA[recvA.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	assert!(initiator_session.is_transport());
	assert!(responder_session.is_transport());
	assert_eq!(initiator_session.get_handshake_hash().unwrap().to_vec(), decode_str("39a2ce8290b63e1e7c94fb9244cea84c645161c0dced1b3f5d0672cf4c6ee4e8"));
	assert_eq!(responder_session.get_handshake_hash().unwrap().to_vec(), decode_str("39a2ce8290b63e1e7c94fb9244cea84c645161c0dced1b3f5d0672cf4c6ee4e8"));
	let payloadB: Vec<u8> = decode_str("4d757272617920526f746862617264");
	messageB.extend_from_slice(&payloadB[..]);
	messageB.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tB: Vec<u8> = decode_str("a7b5d1962001e9c4d965ea5f133941e9e6989094bcde637a582c34b954f34a");
	// messageB length is 16 + payload length,
	// payload starts at index 0
	initiator_session.send_message(&mut messageB[..]).unwrap();
	let mut recvB = messageB.clone();
	responder_session.recv_message(&mut recvB[..]).unwrap();
	assert_eq!(&recvB[..payloadB.len()], &payloadB[..]);
	assert_eq!(&recvB[recvB.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	let payloadC: Vec<u8> = decode_str("462e20412e20486179656b");
	messageC.extend_from_slice(&payloadC[..]);
	messageC.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tC: Vec<u8> = decode_str("16ff2557d5d671abe58c88d2a31b58e3a494ab3a6498124be0ea3f");
	// messageC length is 16 + payload length,
	// payload starts at index 0
	initiator_session.send_message(&mut messageC[..]).unwrap();
	let mut recvC = messageC.clone();
	responder_session.recv_message(&mut recvC[..]).unwrap();
	assert_eq!(&recvC[..payloadC.len()], &payloadC[..]);
	assert_eq!(&recvC[recvC.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	let payloadD: Vec<u8> = decode_str("4361726c204d656e676572");
	messageD.extend_from_slice(&payloadD[..]);
	messageD.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tD: Vec<u8> = decode_str("1a6e85b0ef71c38db2c2bf3ebef1d41dc93e26bea6899187d5633d");
	// messageD length is 16 + payload length,
	// payload starts at index 0
	initiator_session.send_message(&mut messageD[..]).unwrap();
	let mut recvD = messageD.clone();
	responder_session.recv_message(&mut recvD[..]).unwrap();
	assert_eq!(&recvD[..payloadD.len()], &payloadD[..]);
	assert_eq!(&recvD[recvD.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	let payloadE: Vec<u8> = decode_str("4a65616e2d426170746973746520536179");
	messageE.extend_from_slice(&payloadE[..]);
	messageE.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tE: Vec<u8> = decode_str("00ad2b7d0a03a748d0aefd3accee7bbbcc0bb0ed64d685b2ee8af78997a0245e3f");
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
	let tF: Vec<u8> = decode_str("5631105c749b9550b27d7926dec0c5b83d4bf207688deccd51b50dd7fc9d5e337bba9c3177");
	// messageF length is 16 + payload length,
	// payload starts at index 0
	initiator_session.send_message(&mut messageF[..]).unwrap();
	let mut recvF = messageF.clone();
	responder_session.recv_message(&mut recvF[..]).unwrap();
	assert_eq!(&recvF[..payloadF.len()], &payloadF[..]);
	assert_eq!(&recvF[recvF.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	assert!(tA == messageA, "\n\n\nTest A: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tA, messageA);
	assert!(tB == messageB, "\n\n\nTest B: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tB, messageB);
	assert!(tC == messageC, "\n\n\nTest C: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tC, messageC);
	assert!(tD == messageD, "\n\n\nTest D: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tD, messageD);
	assert!(tE == messageE, "\n\n\nTest E: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tE, messageE);
	assert!(tF == messageF, "\n\n\nTest F: FAIL\n\nExpected:\n{:X?}\n\nActual:\n{:X?}", tF, messageF);
}
