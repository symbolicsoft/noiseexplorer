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
