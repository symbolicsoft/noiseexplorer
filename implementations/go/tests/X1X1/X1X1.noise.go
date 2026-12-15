/*
X1X1:
  -> e
  <- e, ee, s
  -> es, s
  <- se
  ->
  <-
*/

// Implementation Version: 1.0.8

/* ---------------------------------------------------------------- *
 * PARAMETERS                                                       *
 * ---------------------------------------------------------------- */

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"hash"
	"io"
	"math"
	"os"
)

/* ---------------------------------------------------------------- *
 * TYPES                                                            *
 * ---------------------------------------------------------------- */

type keypair struct {
	public_key  [32]byte
	private_key [32]byte
}

type messagebuffer struct {
	ne         [32]byte
	ns         []byte
	ciphertext []byte
}

type cipherstate struct {
	k [32]byte
	n uint64
}

type symmetricstate struct {
	cs cipherstate
	ck [32]byte
	h  [32]byte
}

type handshakestate struct {
	ss  symmetricstate
	s   keypair
	e   keypair
	rs  [32]byte
	re  [32]byte
	psk [32]byte
}

type noisesession struct {
	hs  handshakestate
	h   [32]byte
	cs1 cipherstate
	cs2 cipherstate
	mc  uint64
	i   bool
}

/* ---------------------------------------------------------------- *
 * CONSTANTS                                                        *
 * ---------------------------------------------------------------- */

var emptyKey = [32]byte{
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
}

var minNonce = uint64(0)
var maxMessage = 65535

/* ---------------------------------------------------------------- *
 * UTILITY FUNCTIONS                                                *
 * ---------------------------------------------------------------- */

func getPublicKey(kp *keypair) [32]byte {
	return kp.public_key
}

func isEmptyKey(k [32]byte) bool {
	return subtle.ConstantTimeCompare(k[:], emptyKey[:]) == 1
}

func validatePublicKey(k []byte) bool {
	if len(k) != 32 {
		return false
	}
	forbiddenCurveValues := [12][32]byte{
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{224, 235, 122, 124, 59, 65, 184, 174, 22, 86, 227, 250, 241, 159, 196, 106, 218, 9, 141, 235, 156, 50, 177, 253, 134, 98, 5, 22, 95, 73, 184, 0},
		{95, 156, 149, 188, 163, 80, 140, 36, 177, 208, 177, 85, 156, 131, 239, 91, 4, 68, 92, 196, 88, 28, 142, 134, 216, 34, 78, 221, 208, 159, 17, 87},
		{236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127},
		{237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127},
		{238, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127},
		{205, 235, 122, 124, 59, 65, 184, 174, 22, 86, 227, 250, 241, 159, 196, 106, 218, 9, 141, 235, 156, 50, 177, 253, 134, 98, 5, 22, 95, 73, 184, 128},
		{76, 156, 149, 188, 163, 80, 140, 36, 177, 208, 177, 85, 156, 131, 239, 91, 4, 68, 92, 196, 88, 28, 142, 134, 216, 34, 78, 221, 208, 159, 17, 215},
		{217, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255},
		{218, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255},
		{219, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255},
	}

	var masked [32]byte
	copy(masked[:], k)
	masked[31] &= 0x7f

	invalid := 0
	for i, testValue := range forbiddenCurveValues {
		invalid |= subtle.ConstantTimeCompare(k, testValue[:])
		if i < 7 {
			invalid |= subtle.ConstantTimeCompare(masked[:], testValue[:])
		}
	}
	return invalid == 0
}

func zeroizeKey(k *[32]byte) {
	for i := range k {
		k[i] = 0
	}
}

/* ---------------------------------------------------------------- *
 * PRIMITIVES                                                       *
 * ---------------------------------------------------------------- */

func incrementNonce(n uint64) uint64 {
	return n + 1
}

func dh(private_key [32]byte, public_key [32]byte) [32]byte {
	var ss [32]byte
	out, err := curve25519.X25519(private_key[:], public_key[:])
	if err == nil {
		copy(ss[:], out)
	}
	return ss
}

func generateKeypair() keypair {
	var public_key [32]byte
	var private_key [32]byte
	for {
		if _, err := rand.Read(private_key[:]); err != nil {
			panic(err)
		}
		public_key = generatePublicKey(private_key)
		if !isEmptyKey(public_key) && validatePublicKey(public_key[:]) {
			return keypair{public_key, private_key}
		}
	}
}

func generatePublicKey(private_key [32]byte) [32]byte {
	var public_key [32]byte
	out, err := curve25519.X25519(private_key[:], curve25519.Basepoint)
	if err == nil {
		copy(public_key[:], out)
	}
	return public_key
}

func encrypt(k [32]byte, n uint64, ad []byte, plaintext []byte) []byte {
	var nonce [12]byte
	enc, _ := chacha20poly1305.New(k[:])
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return enc.Seal(nil, nonce[:], plaintext, ad)
}

func decrypt(k [32]byte, n uint64, ad []byte, ciphertext []byte) (bool, []byte, []byte) {
	var nonce [12]byte
	enc, err := chacha20poly1305.New(k[:])
	if err != nil {
		return false, ad, nil
	}
	binary.LittleEndian.PutUint64(nonce[4:], n)
	plaintext, err := enc.Open(nil, nonce[:], ciphertext, ad)
	return (err == nil), ad, plaintext
}

func getHash(a []byte, b []byte) [32]byte {
	h, _ := blake2s.New256(nil)
	h.Write(a)
	h.Write(b)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hashProtocolName(protocolName []byte) [32]byte {
	var h [32]byte
	if len(protocolName) <= 32 {
		copy(h[:], protocolName)
	} else {
		h = getHash(protocolName, []byte{})
	}
	return h
}

func blake2HkdfInterface() hash.Hash {
	h, _ := blake2s.New256([]byte{})
	return h
}

func getHkdf(ck [32]byte, ikm []byte) ([32]byte, [32]byte, [32]byte) {
	var k1 [32]byte
	var k2 [32]byte
	var k3 [32]byte
	output := hkdf.New(blake2HkdfInterface, ikm[:], ck[:], []byte{})
	_, _ = io.ReadFull(output, k1[:])
	_, _ = io.ReadFull(output, k2[:])
	_, _ = io.ReadFull(output, k3[:])
	return k1, k2, k3
}

/* ---------------------------------------------------------------- *
 * STATE MANAGEMENT                                                 *
 * ---------------------------------------------------------------- */

/* CipherState */
func initializeKey(k [32]byte) cipherstate {
	return cipherstate{k, minNonce}
}

func hasKey(cs *cipherstate) bool {
	return !isEmptyKey(cs.k)
}

func setNonce(cs *cipherstate, newNonce uint64) *cipherstate {
	cs.n = newNonce
	return cs
}

func encryptWithAd(cs *cipherstate, ad []byte, plaintext []byte) (*cipherstate, []byte, error) {
	if !hasKey(cs) {
		return cs, []byte{}, errors.New("encryptWithAd: empty key")
	}
	if cs.n == math.MaxUint64 {
		return cs, []byte{}, errors.New("encryptWithAd: maximum nonce size reached")
	}
	e := encrypt(cs.k, cs.n, ad, plaintext)
	cs = setNonce(cs, incrementNonce(cs.n))
	return cs, e, nil
}

func decryptWithAd(cs *cipherstate, ad []byte, ciphertext []byte) (*cipherstate, []byte, bool, error) {
	if !hasKey(cs) {
		return cs, []byte{}, false, errors.New("decryptWithAd: empty key")
	}
	if cs.n == math.MaxUint64 {
		return cs, []byte{}, false, errors.New("decryptWithAd: maximum nonce size reached")
	}
	valid, _, plaintext := decrypt(cs.k, cs.n, ad, ciphertext)
	if !valid {
		return cs, []byte{}, false, errors.New("decryptWithAd: authentication failed")
	}
	cs = setNonce(cs, incrementNonce(cs.n))
	return cs, plaintext, true, nil
}

func reKey(cs *cipherstate) *cipherstate {
	if !hasKey(cs) {
		return cs
	}
	e := encrypt(cs.k, math.MaxUint64, []byte{}, emptyKey[:])
	copy(cs.k[:], e)
	for i := range e {
		e[i] = 0
	}
	return cs
}

/* SymmetricState */

func initializeSymmetric(protocolName []byte) symmetricstate {
	h := hashProtocolName(protocolName)
	ck := h
	cs := initializeKey(emptyKey)
	return symmetricstate{cs, ck, h}
}

func mixKey(ss *symmetricstate, ikm [32]byte) *symmetricstate {
	ck, tempK, _ := getHkdf(ss.ck, ikm[:])
	ss.cs = initializeKey(tempK)
	ss.ck = ck
	zeroizeKey(&tempK)
	zeroizeKey(&ck)
	return ss
}

func mixHash(ss *symmetricstate, data []byte) *symmetricstate {
	ss.h = getHash(ss.h[:], data)
	return ss
}

func mixKeyAndHash(ss *symmetricstate, ikm [32]byte) *symmetricstate {
	ck, tempH, tempK := getHkdf(ss.ck, ikm[:])
	ss.ck = ck
	ss = mixHash(ss, tempH[:])
	ss.cs = initializeKey(tempK)
	zeroizeKey(&ck)
	zeroizeKey(&tempH)
	zeroizeKey(&tempK)
	return ss
}

func getHandshakeHash(ss *symmetricstate) [32]byte {
	return ss.h
}

func encryptAndHash(ss *symmetricstate, plaintext []byte) (*symmetricstate, []byte, error) {
	var ciphertext []byte
	var err error
	if hasKey(&ss.cs) {
		_, ciphertext, err = encryptWithAd(&ss.cs, ss.h[:], plaintext)
		if err != nil {
			return ss, []byte{}, err
		}
	} else {
		ciphertext = plaintext
	}
	ss = mixHash(ss, ciphertext)
	return ss, ciphertext, err
}

func decryptAndHash(ss *symmetricstate, ciphertext []byte) (*symmetricstate, []byte, bool, error) {
	var plaintext []byte
	var valid bool
	var err error
	if hasKey(&ss.cs) {
		_, plaintext, valid, err = decryptWithAd(&ss.cs, ss.h[:], ciphertext)
		if err != nil || !valid {
			return ss, []byte{}, false, err
		}
	} else {
		plaintext, valid = ciphertext, true
	}
	ss = mixHash(ss, ciphertext)
	return ss, plaintext, valid, err
}

func split(ss *symmetricstate) (cipherstate, cipherstate) {
	tempK1, tempK2, _ := getHkdf(ss.ck, []byte{})
	cs1 := initializeKey(tempK1)
	cs2 := initializeKey(tempK2)
	zeroizeKey(&tempK1)
	zeroizeKey(&tempK2)
	return cs1, cs2
}

/* HandshakeState */

func initializeInitiator(prologue []byte, s keypair, rs [32]byte, psk [32]byte) handshakestate {
	var ss symmetricstate
	var e keypair
	var re [32]byte
	name := []byte("Noise_X1X1_25519_ChaChaPoly_BLAKE2s")
	ss = initializeSymmetric(name)
	mixHash(&ss, prologue)
	return handshakestate{ss, s, e, rs, re, psk}
}

func initializeResponder(prologue []byte, s keypair, rs [32]byte, psk [32]byte) handshakestate {
	var ss symmetricstate
	var e keypair
	var re [32]byte
	name := []byte("Noise_X1X1_25519_ChaChaPoly_BLAKE2s")
	ss = initializeSymmetric(name)
	mixHash(&ss, prologue)
	return handshakestate{ss, s, e, rs, re, psk}
}

func writeMessageA(hs *handshakestate, payload []byte) (*handshakestate, messagebuffer, error) {
	var err error
	var messageBuffer messagebuffer
	ne, ns, ciphertext := emptyKey, []byte{}, []byte{}
	if len(payload) > maxMessage - 32 {
		err = errors.New("unsupported message length")
		return hs, messageBuffer, err
	}
	esk, _ := hex.DecodeString("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a")
	copy(hs.e.private_key[:], esk[:])
	hs.e.public_key = generatePublicKey(hs.e.private_key)
	ne = hs.e.public_key
	mixHash(&hs.ss, ne[:])
	/* No PSK, so skipping mixKey */
	_, ciphertext, err = encryptAndHash(&hs.ss, payload)
	if err != nil {
		return hs, messageBuffer, err
	}
	messageBuffer = messagebuffer{ne, ns, ciphertext}
	return hs, messageBuffer, err
}

func writeMessageB(hs *handshakestate, payload []byte) (*handshakestate, messagebuffer, error) {
	var err error
	var messageBuffer messagebuffer
	ne, ns, ciphertext := emptyKey, []byte{}, []byte{}
	if len(payload) > maxMessage - 96 {
		err = errors.New("unsupported message length")
		return hs, messageBuffer, err
	}
	esk, _ := hex.DecodeString("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b")
	copy(hs.e.private_key[:], esk[:])
	hs.e.public_key = generatePublicKey(hs.e.private_key)
	ne = hs.e.public_key
	mixHash(&hs.ss, ne[:])
	/* No PSK, so skipping mixKey */
	mixKey(&hs.ss, dh(hs.e.private_key, hs.re))
	spk := make([]byte, len(hs.s.public_key))
	copy(spk[:], hs.s.public_key[:])
	_, ns, err = encryptAndHash(&hs.ss, spk)
	if err != nil {
		return hs, messageBuffer, err
	}
	_, ciphertext, err = encryptAndHash(&hs.ss, payload)
	if err != nil {
		return hs, messageBuffer, err
	}
	messageBuffer = messagebuffer{ne, ns, ciphertext}
	return hs, messageBuffer, err
}

func writeMessageC(hs *handshakestate, payload []byte) (*handshakestate, messagebuffer, error) {
	var err error
	var messageBuffer messagebuffer
	ne, ns, ciphertext := emptyKey, []byte{}, []byte{}
	if len(payload) > maxMessage - 64 {
		err = errors.New("unsupported message length")
		return hs, messageBuffer, err
	}
	mixKey(&hs.ss, dh(hs.e.private_key, hs.rs))
	spk := make([]byte, len(hs.s.public_key))
	copy(spk[:], hs.s.public_key[:])
	_, ns, err = encryptAndHash(&hs.ss, spk)
	if err != nil {
		return hs, messageBuffer, err
	}
	_, ciphertext, err = encryptAndHash(&hs.ss, payload)
	if err != nil {
		return hs, messageBuffer, err
	}
	messageBuffer = messagebuffer{ne, ns, ciphertext}
	return hs, messageBuffer, err
}

func writeMessageD(hs *handshakestate, payload []byte) ([32]byte, messagebuffer, cipherstate, cipherstate, error) {
	var err error
	var messageBuffer messagebuffer
	ne, ns, ciphertext := emptyKey, []byte{}, []byte{}
	if len(payload) > maxMessage - 16 {
		err = errors.New("unsupported message length")
		return emptyKey, messageBuffer, cipherstate{}, cipherstate{}, err
	}
	mixKey(&hs.ss, dh(hs.e.private_key, hs.rs))
	_, ciphertext, err = encryptAndHash(&hs.ss, payload)
	if err != nil {
		return emptyKey, messageBuffer, cipherstate{}, cipherstate{}, err
	}
	messageBuffer = messagebuffer{ne, ns, ciphertext}
	cs1, cs2 := split(&hs.ss)
	return hs.ss.h, messageBuffer, cs1, cs2, err
}

func writeMessageRegular(cs *cipherstate, payload []byte) (*cipherstate, messagebuffer, error) {
	var err error
	var messageBuffer messagebuffer
	ne, ns, ciphertext := emptyKey, []byte{}, []byte{}
	if len(payload) > maxMessage - 16 {
		err = errors.New("unsupported message length")
		return cs, messageBuffer, err
	}
	cs, ciphertext, err = encryptWithAd(cs, []byte{}, payload)
	if err != nil {
		return cs, messageBuffer, err
	}
	messageBuffer = messagebuffer{ne, ns, ciphertext}
	return cs, messageBuffer, err
}

func readMessageA(hs *handshakestate, message *messagebuffer) (*handshakestate, []byte, bool, error) {
	var err error
	var plaintext []byte
	var valid2 bool = false
	var valid1 bool = true
	if 32 + len(message.ns) + len(message.ciphertext) > maxMessage {
		err = errors.New("unsupported message length")
		return hs, []byte{}, false, err
	}
	state := *hs
	if !validatePublicKey(message.ne[:]) {
		err = errors.New("invalid public key")
		return hs, []byte{}, false, err
	}
	state.re = message.ne
	mixHash(&state.ss, state.re[:])
	/* No PSK, so skipping mixKey */
	_, plaintext, valid2, err = decryptAndHash(&state.ss, message.ciphertext)
	if err != nil || !(valid1 && valid2) {
		return hs, []byte{}, false, err
	}
	*hs = state
	return hs, plaintext, true, nil
}

func readMessageB(hs *handshakestate, message *messagebuffer) (*handshakestate, []byte, bool, error) {
	var err error
	var plaintext []byte
	var valid2 bool = false
	var valid1 bool = true
	if 32 + len(message.ns) + len(message.ciphertext) > maxMessage {
		err = errors.New("unsupported message length")
		return hs, []byte{}, false, err
	}
	state := *hs
	if !validatePublicKey(message.ne[:]) {
		err = errors.New("invalid public key")
		return hs, []byte{}, false, err
	}
	state.re = message.ne
	mixHash(&state.ss, state.re[:])
	/* No PSK, so skipping mixKey */
	mixKey(&state.ss, dh(state.e.private_key, state.re))
	_, ns, valid1, err := decryptAndHash(&state.ss, message.ns)
	if err != nil || !valid1 {
		return hs, []byte{}, false, err
	}
	if len(ns) != 32 || !validatePublicKey(ns) {
		err = errors.New("invalid public key")
		return hs, []byte{}, false, err
	}
	copy(state.rs[:], ns)
	_, plaintext, valid2, err = decryptAndHash(&state.ss, message.ciphertext)
	if err != nil || !(valid1 && valid2) {
		return hs, []byte{}, false, err
	}
	*hs = state
	return hs, plaintext, true, nil
}

func readMessageC(hs *handshakestate, message *messagebuffer) (*handshakestate, []byte, bool, error) {
	var err error
	var plaintext []byte
	var valid2 bool = false
	var valid1 bool = true
	if len(message.ns) + len(message.ciphertext) > maxMessage {
		err = errors.New("unsupported message length")
		return hs, []byte{}, false, err
	}
	state := *hs
	mixKey(&state.ss, dh(state.s.private_key, state.re))
	_, ns, valid1, err := decryptAndHash(&state.ss, message.ns)
	if err != nil || !valid1 {
		return hs, []byte{}, false, err
	}
	if len(ns) != 32 || !validatePublicKey(ns) {
		err = errors.New("invalid public key")
		return hs, []byte{}, false, err
	}
	copy(state.rs[:], ns)
	_, plaintext, valid2, err = decryptAndHash(&state.ss, message.ciphertext)
	if err != nil || !(valid1 && valid2) {
		return hs, []byte{}, false, err
	}
	*hs = state
	return hs, plaintext, true, nil
}

func readMessageD(hs *handshakestate, message *messagebuffer) ([32]byte, []byte, bool, cipherstate, cipherstate, error) {
	var err error
	var plaintext []byte
	var valid2 bool = false
	var valid1 bool = true
	if len(message.ns) + len(message.ciphertext) > maxMessage {
		err = errors.New("unsupported message length")
		return emptyKey, []byte{}, false, cipherstate{}, cipherstate{}, err
	}
	state := *hs
	mixKey(&state.ss, dh(state.s.private_key, state.re))
	_, plaintext, valid2, err = decryptAndHash(&state.ss, message.ciphertext)
	if err != nil || !(valid1 && valid2) {
		return emptyKey, []byte{}, false, cipherstate{}, cipherstate{}, err
	}
	*hs = state
	cs1, cs2 := split(&hs.ss)
	return hs.ss.h, plaintext, true, cs1, cs2, nil
}

func readMessageRegular(cs *cipherstate, message *messagebuffer) (*cipherstate, []byte, bool, error) {
	var err error
	var plaintext []byte
	var valid2 bool = false
	/* No encrypted keys */
	_, plaintext, valid2, err = decryptWithAd(cs, []byte{}, message.ciphertext)
	return cs, plaintext, valid2, err
}

/* ---------------------------------------------------------------- *
 * PROCESSES                                                        *
 * ---------------------------------------------------------------- */

func InitSession(initiator bool, prologue []byte, s keypair, rs [32]byte) noisesession {
	var session noisesession
	psk := emptyKey
	if initiator {
		session.hs = initializeInitiator(prologue, s, rs, psk)
	} else {
		session.hs = initializeResponder(prologue, s, rs, psk)
	}
	session.i = initiator
	session.mc = 0
	return session
}

func SendMessage(session *noisesession, message []byte) (*noisesession, messagebuffer, error) {
	var err error
	var messageBuffer messagebuffer
	if len(message) > maxMessage {
		return session, messageBuffer, errors.New("unsupported message length")
	}
	if session.mc == 0 {
		if !session.i {
			return session, messageBuffer, errors.New("invalid handshake turn")
		}
		_, messageBuffer, err = writeMessageA(&session.hs, message)
	} else if session.mc == 1 {
		if session.i {
			return session, messageBuffer, errors.New("invalid handshake turn")
		}
		_, messageBuffer, err = writeMessageB(&session.hs, message)
	} else if session.mc == 2 {
		if !session.i {
			return session, messageBuffer, errors.New("invalid handshake turn")
		}
		_, messageBuffer, err = writeMessageC(&session.hs, message)
	} else if session.mc == 3 {
		if session.i {
			return session, messageBuffer, errors.New("invalid handshake turn")
		}
		var h [32]byte
		var cs1, cs2 cipherstate
		h, messageBuffer, cs1, cs2, err = writeMessageD(&session.hs, message)
		if err != nil {
			return session, messageBuffer, err
		}
		session.h = h
		session.cs1 = cs1
		session.cs2 = cs2
		zeroizeKey(&session.hs.ss.cs.k)
		zeroizeKey(&session.hs.ss.ck)
		zeroizeKey(&session.hs.s.private_key)
		zeroizeKey(&session.hs.e.private_key)
		zeroizeKey(&session.hs.psk)
		session.hs = handshakestate{}
	} else {
		if session.i {
			_, messageBuffer, err = writeMessageRegular(&session.cs1, message)
		} else {
			_, messageBuffer, err = writeMessageRegular(&session.cs2, message)
		}
	}
	if err == nil {
		session.mc = session.mc + 1
	}
	return session, messageBuffer, err
}

func RecvMessage(session *noisesession, message *messagebuffer) (*noisesession, []byte, bool, error) {
	var err error
	var plaintext []byte
	var valid bool
	if len(message.ns)+len(message.ciphertext) > maxMessage {
		return session, plaintext, false, errors.New("unsupported message length")
	}
	if session.mc == 0 {
		if session.i {
			return session, plaintext, false, errors.New("invalid handshake turn")
		}
		_, plaintext, valid, err = readMessageA(&session.hs, message)
	} else if session.mc == 1 {
		if !session.i {
			return session, plaintext, false, errors.New("invalid handshake turn")
		}
		_, plaintext, valid, err = readMessageB(&session.hs, message)
	} else if session.mc == 2 {
		if session.i {
			return session, plaintext, false, errors.New("invalid handshake turn")
		}
		_, plaintext, valid, err = readMessageC(&session.hs, message)
	} else if session.mc == 3 {
		if !session.i {
			return session, plaintext, false, errors.New("invalid handshake turn")
		}
		var h [32]byte
		var cs1, cs2 cipherstate
		h, plaintext, valid, cs1, cs2, err = readMessageD(&session.hs, message)
		if err != nil || !valid {
			return session, plaintext, valid, err
		}
		session.h = h
		session.cs1 = cs1
		session.cs2 = cs2
		zeroizeKey(&session.hs.ss.cs.k)
		zeroizeKey(&session.hs.ss.ck)
		zeroizeKey(&session.hs.s.private_key)
		zeroizeKey(&session.hs.e.private_key)
		zeroizeKey(&session.hs.psk)
		session.hs = handshakestate{}
	} else {
		if session.i {
			_, plaintext, valid, err = readMessageRegular(&session.cs2, message)
		} else {
			_, plaintext, valid, err = readMessageRegular(&session.cs1, message)
		}
	}
	if err == nil && valid {
		session.mc = session.mc + 1
	}
	return session, plaintext, valid, err
}

func main() {
	failed := false
	prologue, _ := hex.DecodeString("4a6f686e2047616c74")
	var initStatic keypair
	initStaticSk, _ := hex.DecodeString("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1")
	copy(initStatic.private_key[:], initStaticSk[:])
	initStatic.public_key = generatePublicKey(initStatic.private_key)
	var respStatic keypair
	respStaticSk, _ := hex.DecodeString("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")
	copy(respStatic.private_key[:], respStaticSk[:])
	respStatic.public_key = generatePublicKey(respStatic.private_key)
	initiatorSession := InitSession(true, prologue, initStatic, emptyKey)
	responderSession := InitSession(false, prologue, respStatic, emptyKey)
	payloadA, _ := hex.DecodeString("4c756477696720766f6e204d69736573")
	_, messageA, sendErrA := SendMessage(&initiatorSession, payloadA)
	_, plainA, validA, recvErrA := RecvMessage(&responderSession, &messageA)
	if sendErrA != nil || recvErrA != nil || !validA || hex.EncodeToString(plainA) != "4c756477696720766f6e204d69736573" {
		println("Sanity check FAIL on message A for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	tA := "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573"
	payloadB, _ := hex.DecodeString("4d757272617920526f746862617264")
	_, messageB, sendErrB := SendMessage(&responderSession, payloadB)
	_, plainB, validB, recvErrB := RecvMessage(&initiatorSession, &messageB)
	if sendErrB != nil || recvErrB != nil || !validB || hex.EncodeToString(plainB) != "4d757272617920526f746862617264" {
		println("Sanity check FAIL on message B for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	tB := "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088435d6cf9082524088d7215adc1500b2508aa2a39da2c1b3bcae3ff68589e4d3b9ed239546fee7f896b715b5ae638825683cd78d4e704392dc4ed1be5c2ae6bc00d44a485dbad0221ed339fd3528e5d57"
	payloadC, _ := hex.DecodeString("462e20412e20486179656b")
	_, messageC, sendErrC := SendMessage(&initiatorSession, payloadC)
	_, plainC, validC, recvErrC := RecvMessage(&responderSession, &messageC)
	if sendErrC != nil || recvErrC != nil || !validC || hex.EncodeToString(plainC) != "462e20412e20486179656b" {
		println("Sanity check FAIL on message C for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	tC := "7a53650f3808ce5122a4960beae9d6a24c09bd5190d1b724becf25b170372cfa08894568c72132ee7bcb08fdd79b7ff1bec209ad0143251911893316cc4546c35195f33fb710ad765ecc5c"
	payloadD, _ := hex.DecodeString("4361726c204d656e676572")
	_, messageD, sendErrD := SendMessage(&responderSession, payloadD)
	_, plainD, validD, recvErrD := RecvMessage(&initiatorSession, &messageD)
	if sendErrD != nil || recvErrD != nil || !validD || hex.EncodeToString(plainD) != "4361726c204d656e676572" {
		println("Sanity check FAIL on message D for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	tD := "10294767f231b3f6d407a20f3870079c4f8e432350760a0b5f8ff7"
	payloadE, _ := hex.DecodeString("4a65616e2d426170746973746520536179")
	_, messageE, sendErrE := SendMessage(&initiatorSession, payloadE)
	_, plainE, validE, recvErrE := RecvMessage(&responderSession, &messageE)
	if sendErrE != nil || recvErrE != nil || !validE || hex.EncodeToString(plainE) != "4a65616e2d426170746973746520536179" {
		println("Sanity check FAIL on message E for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	tE := "db9ab12b97aa415672ffd410cd2b7a2c9592fafd65e78b2a66624cde05c78f76e3"
	payloadF, _ := hex.DecodeString("457567656e2042f6686d20766f6e2042617765726b")
	_, messageF, sendErrF := SendMessage(&responderSession, payloadF)
	_, plainF, validF, recvErrF := RecvMessage(&initiatorSession, &messageF)
	if sendErrF != nil || recvErrF != nil || !validF || hex.EncodeToString(plainF) != "457567656e2042f6686d20766f6e2042617765726b" {
		println("Sanity check FAIL on message F for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	tF := "2eece2d0a634c0a010ead5f9a950b0b7b86031794e0778bb0b1fffbc27740a35337594ed57"
	if hex.EncodeToString(initiatorSession.h[:]) != "6482672a09c058e32a4fb462927b2201e09172a7241e977c421b907ffcf76138" || hex.EncodeToString(responderSession.h[:]) != "6482672a09c058e32a4fb462927b2201e09172a7241e977c421b907ffcf76138" {
		println("Handshake hash FAIL for X1X1_25519_ChaChaPoly_BLAKE2s.")
		failed = true
	}
	if !failed {
		println("Sanity check PASS for X1X1_25519_ChaChaPoly_BLAKE2s.")
	}
	cA := hex.EncodeToString(messageA.ne[:]) + hex.EncodeToString(messageA.ns) + hex.EncodeToString(messageA.ciphertext)
	cB := hex.EncodeToString(messageB.ne[:]) + hex.EncodeToString(messageB.ns) + hex.EncodeToString(messageB.ciphertext)
	cC := hex.EncodeToString(messageC.ns) + hex.EncodeToString(messageC.ciphertext)
	cD := hex.EncodeToString(messageD.ns) + hex.EncodeToString(messageD.ciphertext)
	cE := hex.EncodeToString(messageE.ns) + hex.EncodeToString(messageE.ciphertext)
	cF := hex.EncodeToString(messageF.ns) + hex.EncodeToString(messageF.ciphertext)
	if tA == cA {
		println("Test A: PASS")
	} else {
		println("Test A: FAIL")
		println("Expected: ", tA)
		println("Actual:   ", cA)
		failed = true
	}
	if tB == cB {
		println("Test B: PASS")
	} else {
		println("Test B: FAIL")
		println("Expected: ", tB)
		println("Actual:   ", cB)
		failed = true
	}
	if tC == cC {
		println("Test C: PASS")
	} else {
		println("Test C: FAIL")
		println("Expected: ", tC)
		println("Actual:   ", cC)
		failed = true
	}
	if tD == cD {
		println("Test D: PASS")
	} else {
		println("Test D: FAIL")
		println("Expected: ", tD)
		println("Actual:   ", cD)
		failed = true
	}
	if tE == cE {
		println("Test E: PASS")
	} else {
		println("Test E: FAIL")
		println("Expected: ", tE)
		println("Actual:   ", cE)
		failed = true
	}
	if tF == cF {
		println("Test F: PASS")
	} else {
		println("Test F: FAIL")
		println("Expected: ", tF)
		println("Actual:   ", cF)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}