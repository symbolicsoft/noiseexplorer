const NOISE2GO = {
	parse: () => {}
};

(() => {

	const params = {
		attacker: 'passive'
	};

	const util = {
		emptyKey: 'emptyKey',
		emptyKeyPair: 'keypair{emptyKey, emptyKey}',
		abc: ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I'],
	};

	const preMessagesSendStatic = (pattern) => {
		let r = false;
		pattern.preMessages.forEach((preMessage) => {
			if (
				(preMessage.dir === 'send') &&
				(/s/.test(preMessage.tokens))
			) {
				r = true;
			}
		});
		return r;
	};

	const preMessagesSendEphemeral = (pattern) => {
		let r = false;
		pattern.preMessages.forEach((preMessage) => {
			if (
				(preMessage.dir === 'send') &&
				(/e/.test(preMessage.tokens))
			) {
				r = true;
			}
		});
		return r;
	};

	const preMessagesRecvStatic = (pattern) => {
		let r = false;
		pattern.preMessages.forEach((preMessage) => {
			if (
				(preMessage.dir === 'recv') &&
				(/s/.test(preMessage.tokens))
			) {
				r = true;
			}
		});
		return r;
	};

	const preMessagesRecvEphemeral = (pattern) => {
		let r = false;
		pattern.preMessages.forEach((preMessage) => {
			if (
				(preMessage.dir === 'recv') &&
				(/e/.test(preMessage.tokens))
			) {
				r = true;
			}
		});
		return r;
	};

	const messagesPsk = (pattern) => {
		let r = -1;
		pattern.messages.forEach((message, i) => {
			if (message.tokens.indexOf('psk') >= 0) {
				r = i;
			}
		});
		return r;
	};

	const finalKeyExchangeMessage = (pattern) => {
		let r = 0;
		for (let i = 0; i < pattern.messages.length; i++) {
			let b = (
				(i < 1) ||
				(pattern.messages[i - 1].tokens.length)
			);
			let a = (
				(i === (pattern.messages.length - 1)) ||
				(!pattern.messages[i + 1].tokens.length)
			);
			let c = (pattern.messages[i].tokens.length > 0);
			if (a && b && c) {
				r = i;
				break;
			}
		}
		return r;
	};

	const typeFuns = () => {
		return [''];
	};

	const initializeFun = (pattern, initiator, suffix) => {
		let hasPreE = preMessagesSendEphemeral(pattern) || preMessagesRecvEphemeral(pattern);
		let hasPsk = messagesPsk(pattern) >= 0;
		let preMessageTokenParsers = {
			send: {
				e: hasPsk ?
					`mixHash(&ss, e.public_key[:])\n\tmixKey(&ss, e.public_key)` :
					`mixHash(&ss, e.public_key[:])`,
				s: `mixHash(&ss, s.public_key[:])`,
				'e, s': hasPsk ?
					`mixHash(&ss, e.public_key[:])\n\tmixKey(&ss, e.public_key)\n\tmixHash(&ss, s.public_key[:])` :
					`mixHash(&ss, e.public_key[:])\n\tmixHash(&ss, s.public_key[:])`
			},
			recv: {
				e: hasPsk ?
					`mixHash(&ss, re[:])\n\tmixKey(&ss, re)` :
					`mixHash(&ss, re[:])`,
				s: `mixHash(&ss, rs[:])`,
				'e, s': hasPsk ?
					`mixHash(&ss, re[:])\n\tmixKey(&ss, re)\n\tmixHash(&ss, rs[:])` :
					`mixHash(&ss, re[:])\n\tmixHash(&ss, rs[:])`
			}
		};
		let extraParams = hasPreE ? ', e keypair, re [32]byte' : '';
		let initFun = [
			`func initialize${suffix}(prologue []byte, s keypair, rs [32]byte, psk [32]byte${extraParams}) handshakestate {`,
			`var ss symmetricstate`
		];
		if (!hasPreE) {
			initFun.push(`var e keypair`);
			initFun.push(`var re [32]byte`);
		}
		initFun = initFun.concat([
			`name := []byte("Noise_${pattern.name}_25519_ChaChaPoly_BLAKE2s")`,
			`ss = initializeSymmetric(name)`,
			`mixHash(&ss, prologue)`
		]);
		pattern.preMessages.forEach((preMessage) => {
			let dir = preMessage.dir;
			if (!initiator) {
				dir = (dir === 'send') ? 'recv' : 'send';
			}
			initFun.push(preMessageTokenParsers[dir][preMessage.tokens]);
		});
		initFun.push(`return handshakestate{ss, s, e, rs, re, psk}`);
		return `${initFun.join('\n\t')}\n}`;
	};

	const initializeFuns = (pattern) => {
		return [
			initializeFun(pattern, true, 'Initiator'),
			initializeFun(pattern, false, 'Responder')
		];
	};

	const computeMessageOverhead = (message, hasPsk, hasKeyBefore) => {
		let hasKey = hasKeyBefore;
		let overhead = 0;
		message.tokens.forEach((token) => {
			if (token === 'e') {
				overhead += 32;
				if (hasPsk) {
					hasKey = true;
				}
			} else if (token === 's') {
				overhead += hasKey ? 48 : 32;
			} else if (token === 'ee' || token === 'es' || token === 'se' || token === 'ss' || token === 'psk') {
				hasKey = true;
			}
		});
		if (hasKey) {
			overhead += 16;
		}
		return { overhead, hasKeyAfter: hasKey };
	};

	const writeMessageFun = (message, hasPsk, initiator, isFinal, overhead, suffix) => {
		let ePskFill = hasPsk ?
			`mixKey(&hs.ss, hs.e.public_key)` : `/* No PSK, so skipping mixKey */`;
		let esInitiatorFill = initiator ?
			`mixKey(&hs.ss, dh(hs.e.private_key, hs.rs))` : `mixKey(&hs.ss, dh(hs.s.private_key, hs.re))`;
		let seInitiatorFill = initiator ?
			`mixKey(&hs.ss, dh(hs.s.private_key, hs.re))` : `mixKey(&hs.ss, dh(hs.e.private_key, hs.rs))`;
		let errorReturn = isFinal ?
			`return emptyKey, messageBuffer, cipherstate{}, cipherstate{}, err` :
			`return hs, messageBuffer, err`;
		let finalFill = isFinal ? [
			`cs1, cs2 := split(&hs.ss)`,
			`return hs.ss.h, messageBuffer, cs1, cs2, err`
		] : [
			`return hs, messageBuffer, err`
		];
		let isBeyondFinal = (message.tokens.length === 0);
		let maxPayload = isBeyondFinal ? 'maxMessage - 16' : `maxMessage - ${overhead}`;
		let writeFunDeclaration = isBeyondFinal ?
			`func writeMessageRegular(cs *cipherstate, payload []byte) (*cipherstate, messagebuffer, error) {` :
			`func writeMessage${suffix}(hs *handshakestate, payload []byte) (${isFinal? `[32]byte, messagebuffer, cipherstate, cipherstate, error` : `*handshakestate, messagebuffer, error`}) {`;
		let messageTokenParsers = {
			e: [
				`hs.e = generateKeypair()`,
				`ne = hs.e.public_key`,
				`mixHash(&hs.ss, ne[:])`,
				ePskFill
			].join(`\n\t`),
			s: [
				`spk := make([]byte, len(hs.s.public_key))`,
				`copy(spk[:], hs.s.public_key[:])`,
				`_, ns, err = encryptAndHash(&hs.ss, spk)`,
				`if err != nil {`,
				`\t${isBeyondFinal ? `return cs, messageBuffer, err` : errorReturn}`,
				`}`
			].join(`\n\t`),
			ee: [
				`mixKey(&hs.ss, dh(hs.e.private_key, hs.re))`
			].join(`\n\t`),
			es: [
				esInitiatorFill
			].join(`\n\t`),
			se: [
				seInitiatorFill
			].join(`\n\t`),
			ss: [
				`mixKey(&hs.ss, dh(hs.s.private_key, hs.rs))`
			].join(`\n\t`),
			psk: [
				`mixKeyAndHash(&hs.ss, hs.psk)`
			].join(`\n\t`),
		};
		let writeFun = [
			writeFunDeclaration,
			`var err error`,
			`var messageBuffer messagebuffer`,
			`ne, ns, ciphertext := emptyKey, []byte{}, []byte{}`,
			`if len(payload) > ${maxPayload} {`,
			`\terr = errors.New("unsupported message length")`,
			`\t${isBeyondFinal ? `return cs, messageBuffer, err` : errorReturn}`,
			`}`
		];
		message.tokens.forEach((token) => {
			writeFun.push(messageTokenParsers[token]);
		});
		writeFun = writeFun.concat(isBeyondFinal ? [
			`cs, ciphertext, err = encryptWithAd(cs, []byte{}, payload)`,
			`if err != nil {`,
			`\treturn cs, messageBuffer, err`,
			`}`,
			`messageBuffer = messagebuffer{ne, ns, ciphertext}`
		] : [
			`_, ciphertext, err = encryptAndHash(&hs.ss, payload)`,
			`if err != nil {`,
			`\t${errorReturn}`,
			`}`,
			`messageBuffer = messagebuffer{ne, ns, ciphertext}`,
		]);
		writeFun = writeFun.concat(isBeyondFinal ? `return cs, messageBuffer, err` : finalFill);
		return `${writeFun.join('\n\t')}\n}`;
	};

	const writeMessageFuns = (pattern) => {
		let writeFuns = [];
		let finalKex = finalKeyExchangeMessage(pattern);
		let hasPsk = messagesPsk(pattern) >= 0;
		let hasKey = hasPsk && (preMessagesSendEphemeral(pattern) || preMessagesRecvEphemeral(pattern));
		for (let i = 0; i < pattern.messages.length; i++) {
			let message = pattern.messages[i];
			let initiator = (message.dir === 'send');
			let isFinal = (i === finalKex);
			let { overhead, hasKeyAfter } = computeMessageOverhead(message, hasPsk, hasKey);
			hasKey = hasKeyAfter;
			writeFuns.push(
				writeMessageFun(message, hasPsk, initiator, isFinal, overhead, util.abc[i])
			);
			if (i > finalKex) {
				break;
			}
		}
		return writeFuns;
	};

	const readMessageFun = (message, hasPsk, initiator, isFinal, suffix) => {
		let ePskFill = hasPsk ?
			`mixKey(&state.ss, state.re)` : `/* No PSK, so skipping mixKey */`;
		let esInitiatorFill = initiator ?
			`mixKey(&state.ss, dh(state.e.private_key, state.rs))` : `mixKey(&state.ss, dh(state.s.private_key, state.re))`;
		let seInitiatorFill = initiator ?
			`mixKey(&state.ss, dh(state.s.private_key, state.re))` : `mixKey(&state.ss, dh(state.e.private_key, state.rs))`;
		let errorReturn = isFinal ?
			`return emptyKey, []byte{}, false, cipherstate{}, cipherstate{}, err` :
			`return hs, []byte{}, false, err`;
		let finalFill = isFinal ? [
			`*hs = state`,
			`cs1, cs2 := split(&hs.ss)`,
			`return hs.ss.h, plaintext, true, cs1, cs2, nil`
		] : [
			`*hs = state`,
			`return hs, plaintext, true, nil`
		];
		let isBeyondFinal = (message.tokens.length === 0);
		let hasE = message.tokens.indexOf('e') >= 0;
		let readFunDeclaration = isBeyondFinal ?
			`func readMessageRegular(cs *cipherstate, message *messagebuffer) (*cipherstate, []byte, bool, error) {` :
			`func readMessage${suffix}(hs *handshakestate, message *messagebuffer) (${isFinal? `[32]byte, []byte, bool, cipherstate, cipherstate, error` : `*handshakestate, []byte, bool, error`}) {`;
		let messageTokenParsers = {
			e: [
				`if !validatePublicKey(message.ne[:]) {`,
				`\terr = errors.New("invalid public key")`,
				`\t${errorReturn}`,
				`}`,
				`state.re = message.ne`,
				`mixHash(&state.ss, state.re[:])`,
				ePskFill
			].join(`\n\t`),
			s: [
				`_, ns, valid1, err := decryptAndHash(&state.ss, message.ns)`,
				`if err != nil || !valid1 {`,
				`\t${errorReturn}`,
				`}`,
				`if len(ns) != 32 || !validatePublicKey(ns) {`,
				`\terr = errors.New("invalid public key")`,
				`\t${errorReturn}`,
				`}`,
				`copy(state.rs[:], ns)`,
			].join(`\n\t`),
			ee: [
				`mixKey(&state.ss, dh(state.e.private_key, state.re))`
			].join(`\n\t`),
			es: [
				esInitiatorFill
			].join(`\n\t`),
			se: [
				seInitiatorFill
			].join(`\n\t`),
			ss: [
				`mixKey(&state.ss, dh(state.s.private_key, state.rs))`
			].join(`\n\t`),
			psk: [
				`mixKeyAndHash(&state.ss, state.psk)`
			].join(`\n\t`)
		};
		let readFun = [
			readFunDeclaration,
			`var err error`,
			`var plaintext []byte`,
			`var valid2 bool = false`,
			isBeyondFinal ? `/* No encrypted keys */` : `var valid1 bool = true`
		];
		if (!isBeyondFinal) {
			readFun.push(`if ${hasE ? '32 + ' : ''}len(message.ns) + len(message.ciphertext) > maxMessage {`);
			readFun.push(`\terr = errors.New("unsupported message length")`);
			readFun.push(`\t${errorReturn}`);
			readFun.push(`}`);
			readFun.push(`state := *hs`);
		}
		message.tokens.forEach((token) => {
			readFun.push(messageTokenParsers[token]);
		});
		readFun = readFun.concat(isBeyondFinal ? [
			`_, plaintext, valid2, err = decryptWithAd(cs, []byte{}, message.ciphertext)`,
			`return cs, plaintext, valid2, err`
		] : [
			`_, plaintext, valid2, err = decryptAndHash(&state.ss, message.ciphertext)`,
			`if err != nil || !(valid1 && valid2) {`,
			`\t${errorReturn}`,
			`}`,
			`${finalFill.join('\n\t')}`
		]);
		return `${readFun.join('\n\t')}\n}`;
	};

	const readMessageFuns = (pattern) => {
		let readFuns = [];
		let finalKex = finalKeyExchangeMessage(pattern);
		let hasPsk = messagesPsk(pattern) >= 0;
		for (let i = 0; i < pattern.messages.length; i++) {
			let message = pattern.messages[i];
			let initiator = (message.dir === 'recv');
			let isFinal = (i === finalKex);
			readFuns.push(
				readMessageFun(message, hasPsk, initiator, isFinal, util.abc[i])
			);
			if (i > finalKex) {
				break;
			}
		}
		return readFuns;
	};

	const events = () => {
		return [];
	};

	const queries = () => {
		return [];
	};

	const globals = () => {
		return [];
	};

	const initiatorFun = () => {
		return [];
	};

	const responderFun = () => {
		return [];
	};

	const repeatingKeysQueryFun = () => {
		return [];
	};

	const processFuns = (pattern, isOneWayPattern) => {
		let hasPsk = messagesPsk(pattern) >= 0;
		let hasPreE = preMessagesSendEphemeral(pattern) || preMessagesRecvEphemeral(pattern);
		let finalKex = finalKeyExchangeMessage(pattern);
		let extraParamDecl = hasPreE ? ', e keypair, re [32]byte' : '';
		let extraParamPass = hasPreE ? ', e, re' : '';
		let initSession = [
			`func InitSession(initiator bool, prologue []byte, s keypair, rs [32]byte${hasPsk? ', psk [32]byte' : ''}${extraParamDecl}) noisesession {`,
			`\tvar session noisesession`,
			`\t${hasPsk? '/* PSK defined by user */' : 'psk := emptyKey'}`,
			`\tif initiator {`,
			`\t\tsession.hs = initializeInitiator(prologue, s, rs, psk${extraParamPass})`,
			`\t} else {`,
			`\t\tsession.hs = initializeResponder(prologue, s, rs, psk${extraParamPass})`,
			`\t}`,
			`\tsession.i = initiator`,
			`\tsession.mc = 0`,
			`\treturn session`,
			`}`
		];
		let sendMessage = [
			`\nfunc SendMessage(session *noisesession, message []byte) (*noisesession, messagebuffer, error) {`,
			`\tvar err error`,
			`\tvar messageBuffer messagebuffer`,
			`\tif len(message) > maxMessage {`,
			`\t\treturn session, messageBuffer, errors.New("unsupported message length")`,
			`\t}`
		];
		let recvMessage = [
			`\nfunc RecvMessage(session *noisesession, message *messagebuffer) (*noisesession, []byte, bool, error) {`,
			`\tvar err error`,
			`\tvar plaintext []byte`,
			`\tvar valid bool`,
			`\tif len(message.ns)+len(message.ciphertext) > maxMessage {`,
			`\t\treturn session, plaintext, false, errors.New("unsupported message length")`,
			`\t}`
		];
		for (let i = 0; i <= finalKex; i++) {
			let msgDirSend = (pattern.messages[i].dir === 'send');
			let sendTurnCond = msgDirSend ? '!session.i' : 'session.i';
			let recvTurnCond = msgDirSend ? 'session.i' : '!session.i';
			let elsePrefix = (i > 0) ? '} else ' : '';
			if (i < finalKex) {
				sendMessage = sendMessage.concat([
					`\t${elsePrefix}if session.mc == ${i} {`,
					`\t\tif ${sendTurnCond} {`,
					`\t\t\treturn session, messageBuffer, errors.New("invalid handshake turn")`,
					`\t\t}`,
					`\t\t_, messageBuffer, err = writeMessage${util.abc[i]}(&session.hs, message)`
				]);
				recvMessage = recvMessage.concat([
					`\t${elsePrefix}if session.mc == ${i} {`,
					`\t\tif ${recvTurnCond} {`,
					`\t\t\treturn session, plaintext, false, errors.New("invalid handshake turn")`,
					`\t\t}`,
					`\t\t_, plaintext, valid, err = readMessage${util.abc[i]}(&session.hs, message)`
				]);
			} else if (i === finalKex) {
				sendMessage = sendMessage.concat([
					`\t${elsePrefix}if session.mc == ${i} {`,
					`\t\tif ${sendTurnCond} {`,
					`\t\t\treturn session, messageBuffer, errors.New("invalid handshake turn")`,
					`\t\t}`,
					`\t\tvar h [32]byte`,
					`\t\tvar cs1, cs2 cipherstate`,
					`\t\th, messageBuffer, cs1, cs2, err = writeMessage${util.abc[i]}(&session.hs, message)`,
					`\t\tif err != nil {`,
					`\t\t\treturn session, messageBuffer, err`,
					`\t\t}`,
					`\t\tsession.h = h`,
					`\t\tsession.cs1 = cs1`,
					`\t\t${isOneWayPattern ? 'zeroizeKey(&cs2.k)' : 'session.cs2 = cs2'}`,
					`\t\tzeroizeKey(&session.hs.ss.cs.k)`,
					`\t\tzeroizeKey(&session.hs.ss.ck)`,
					`\t\tzeroizeKey(&session.hs.s.private_key)`,
					`\t\tzeroizeKey(&session.hs.e.private_key)`,
					`\t\tzeroizeKey(&session.hs.psk)`,
					`\t\tsession.hs = handshakestate{}`,
					`\t} else {`,
					`\t\tif session.i {`,
					`\t\t\t_, messageBuffer, err = writeMessageRegular(&session.cs1, message)`,
					`\t\t} else {`,
					isOneWayPattern ?
						`\t\t\treturn session, messageBuffer, errors.New("one-way pattern: responder cannot send messages")` :
						`\t\t\t_, messageBuffer, err = writeMessageRegular(&session.cs2, message)`,
					`\t\t}`,
					`\t}`
				]);
				recvMessage = recvMessage.concat([
					`\t${elsePrefix}if session.mc == ${i} {`,
					`\t\tif ${recvTurnCond} {`,
					`\t\t\treturn session, plaintext, false, errors.New("invalid handshake turn")`,
					`\t\t}`,
					`\t\tvar h [32]byte`,
					`\t\tvar cs1, cs2 cipherstate`,
					`\t\th, plaintext, valid, cs1, cs2, err = readMessage${util.abc[i]}(&session.hs, message)`,
					`\t\tif err != nil || !valid {`,
					`\t\t\treturn session, plaintext, valid, err`,
					`\t\t}`,
					`\t\tsession.h = h`,
					`\t\tsession.cs1 = cs1`,
					`\t\t${isOneWayPattern ? 'zeroizeKey(&cs2.k)' : 'session.cs2 = cs2'}`,
					`\t\tzeroizeKey(&session.hs.ss.cs.k)`,
					`\t\tzeroizeKey(&session.hs.ss.ck)`,
					`\t\tzeroizeKey(&session.hs.s.private_key)`,
					`\t\tzeroizeKey(&session.hs.e.private_key)`,
					`\t\tzeroizeKey(&session.hs.psk)`,
					`\t\tsession.hs = handshakestate{}`,
					`\t} else {`,
					`\t\tif session.i {`,
					isOneWayPattern ?
						`\t\t\treturn session, plaintext, false, errors.New("one-way pattern: initiator cannot receive messages")` :
						`\t\t\t_, plaintext, valid, err = readMessageRegular(&session.cs2, message)`,
					`\t\t} else {`,
					`\t\t\t_, plaintext, valid, err = readMessageRegular(&session.cs1, message)`,
					`\t\t}`,
					`\t}`
				]);
			}
		}
		sendMessage = sendMessage.concat([
			`\tif err == nil {`,
			`\t\tsession.mc = session.mc + 1`,
			`\t}`,
			`\treturn session, messageBuffer, err`,
			`}`
		]);
		recvMessage = recvMessage.concat([
			`\tif err == nil && valid {`,
			`\t\tsession.mc = session.mc + 1`,
			`\t}`,
			`\treturn session, plaintext, valid, err`,
			`}`
		]);
		return initSession.concat(sendMessage).concat(recvMessage);
	};

	const parse = (pattern) => {
		let isOneWayPattern = (pattern.messages.length === 1);
		let workingPattern = {
			name: pattern.name,
			preMessages: pattern.preMessages.slice(),
			messages: pattern.messages.slice()
		};
		if (isOneWayPattern) {
			workingPattern.messages.push({
				type: 'Message',
				dir: 'send',
				tokens: []
			});
		}
		let t = JSON.stringify(params);
		let s = typeFuns(workingPattern).join('\n');
		let i = initializeFuns(workingPattern).join('\n\n');
		let w = writeMessageFuns(workingPattern).join('\n\n');
		let r = readMessageFuns(workingPattern).join('\n\n');
		let e = events(workingPattern).join('\n');
		let g = globals(workingPattern).join('\n');
		let a = initiatorFun(workingPattern).join('\n\t');
		let b = responderFun(workingPattern).join('\n\t');
		let k = repeatingKeysQueryFun(workingPattern).join('\n\t');
		let p = processFuns(workingPattern, isOneWayPattern).join('\n');
		let q = queries(workingPattern).join('\n');
		let parsed = {
			t,
			s,
			i,
			w,
			r,
			e,
			q,
			g,
			a,
			b,
			k,
			p
		};
		return parsed;
	};

	if (typeof(module) !== 'undefined') {
		// Node
		module.exports = {
			parse: parse
		};
	} else {
		// Web
		NOISE2GO.parse = parse;
	}

})();
