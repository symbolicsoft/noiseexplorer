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

/* $NOISE2GO_I$ */

/* $NOISE2GO_W$ */

/* $NOISE2GO_R$ */
