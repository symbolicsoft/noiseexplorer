#![allow(non_snake_case, non_upper_case_globals, unused_assignments, unused_imports)]
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

use noiseexplorer_xx1_wasm::{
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
fn noiseexplorer_test_xx1() {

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
	
	let mut initiator_session: NoiseSession = NoiseSession::init_session(true, &prologue[..], initiator_static_kp);
	let mut responder_session: NoiseSession = NoiseSession::init_session(false, &prologue[..], responder_static_kp);
	let initiator_ephemeral_private = PrivateKey::from_str("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
	let initiator_ephemeral_kp = Keypair::from_private_key(initiator_ephemeral_private).unwrap();
	initiator_session.set_ephemeral_keypair(initiator_ephemeral_kp);
	let responder_ephemeral_private = PrivateKey::from_str("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").unwrap();
	let responder_ephemeral_kp = Keypair::from_private_key(responder_ephemeral_private).unwrap();
	responder_session.set_ephemeral_keypair(responder_ephemeral_kp);
	messageA.extend_from_slice(&[0u8; DHLEN][..]);
	let payloadA: Vec<u8> = decode_str("4c756477696720766f6e204d69736573");
	messageA.extend_from_slice(&payloadA[..]);
	let tA: Vec<u8> = decode_str("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573");
	// messageA length is 32 + payload length,
	// payload starts at index 32
	initiator_session.send_message(&mut messageA[..]).unwrap();
	let mut recvA = messageA.clone();
	responder_session.recv_message(&mut recvA[..]).unwrap();
	assert_eq!(&recvA[32..32 + payloadA.len()], &payloadA[..]);
	messageB.extend_from_slice(&[0u8; DHLEN][..]);
	messageB.extend_from_slice(&[0u8; DHLEN + MAC_LENGTH][..]);
	let payloadB: Vec<u8> = decode_str("4d757272617920526f746862617264");
	messageB.extend_from_slice(&payloadB[..]);
	messageB.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tB: Vec<u8> = decode_str("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f14480884373d1c5a9389d6a8d35579fe7112c30fb423f3b5da71f5c67bb190b851f6f5bc591c2728100c6ff0db16545e65f50dd9e371a26bd79ea28a49a864ee447bdf113d87af5a7bed47e93bcee70ef0848d9");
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
	let tC: Vec<u8> = decode_str("fcae5f666c5116e56502bfe5ea91033c30dc308f9217759bf8d747850a71a8626e31195731630b0c68008ffd0abfbd5b9fea67ca6288e52179519d0885da03114692a9c6bdd6471914449d");
	// messageC length is 64 + payload length,
	// payload starts at index 48
	initiator_session.send_message(&mut messageC[..]).unwrap();
	let mut recvC = messageC.clone();
	responder_session.recv_message(&mut recvC[..]).unwrap();
	assert_eq!(&recvC[48..48 + payloadC.len()], &payloadC[..]);
	assert_eq!(&recvC[recvC.len() - MAC_LENGTH..], &[0u8; MAC_LENGTH][..]);
	assert!(initiator_session.is_transport());
	assert!(responder_session.is_transport());
	assert_eq!(initiator_session.get_handshake_hash().unwrap().to_vec(), decode_str("7c417274afd2837c0a391a9825f2e7c273fa7c9ec10dd6a921471179bce259f8"));
	assert_eq!(responder_session.get_handshake_hash().unwrap().to_vec(), decode_str("7c417274afd2837c0a391a9825f2e7c273fa7c9ec10dd6a921471179bce259f8"));
	let payloadD: Vec<u8> = decode_str("4361726c204d656e676572");
	messageD.extend_from_slice(&payloadD[..]);
	messageD.extend_from_slice(&[0u8; MAC_LENGTH][..]);
	let tD: Vec<u8> = decode_str("e058b2c390a59d82fba9c6b991fcbe4a87fd2db9defd2c9da49f1c");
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
	let tE: Vec<u8> = decode_str("1da6d42bb4a31a5fb55a65777d10f71fd7e67e006e3b3b74c8c39de35ff9d7ce2a");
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
	let tF: Vec<u8> = decode_str("932850996ce3072b2251ae08eed2d1ffc6c98206ba91f15f470b914af3cd53a9b9a7a061ce");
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
