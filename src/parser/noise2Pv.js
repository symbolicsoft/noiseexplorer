const NOISE2PV = {
	parse: () => {}
};

(() => {

	const util = {
		emptyKey: 'bit2key(empty)',
		emptyKeyPair: 'keypairpack(bit2key(empty), bit2key(empty))',
		abc: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'],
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

	const messagesSendStatic = (pattern) => {
		let r = -1;
		pattern.messages.forEach((message, i) => {
			if (
				(message.dir === 'send') &&
				(message.tokens.indexOf('s') >= 0)
			) {
				r = i;
			}
		});
		return r;
	};

	const messagesRecvStatic = (pattern) => {
		let r = -1;
		pattern.messages.forEach((message, i) => {
			if (
				(message.dir === 'recv') &&
				((message.tokens.indexOf('s') >= 0))
			) {
				r = i;
			}
		});
		return r;
	};

	const messagesSendStaticDh = (pattern) => {
		for (let i = 0; i < pattern.messages.length; i++) {
			if (
				(pattern.messages[i].tokens.indexOf('se') >= 0) ||
				(pattern.messages[i].tokens.indexOf('ss') >= 0)
			) {
				return i;
			}
		}
		return -1;
	};

	const messagesRecvStaticDh = (pattern) => {
		for (let i = 0; i < pattern.messages.length; i++) {
			if (
				(pattern.messages[i].tokens.indexOf('es') >= 0) ||
				(pattern.messages[i].tokens.indexOf('ss') >= 0)
			) {
				return i;
			}
		}
		return -1;
	};

	const messagesPsk = (pattern) => {
		let r = -1;
		for (let i = 0; i < pattern.messages.length; i++) {
			if (pattern.messages[i].tokens.indexOf('psk') >= 0) {
				r = i;
				break;
			}
		}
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
		};
		return r;
	};

	const typeFuns = (pattern) => {
		let stage = [];
		let state = [];
		let msg = [];
		pattern.messages.forEach((message, i) => {
			let abc = util.abc[i];
			stage.push(`fun stagepack_${abc}(sessionid):stage [data].`);
			if (message.tokens.length) {
				state.push(`fun statepack_${abc}(handshakestate):state [data].`);
			} else {
				state.push(`fun statepack_${abc}(handshakestate, cipherstate, cipherstate):state [data].`);
			}
			msg.push(`fun msg_${abc}(principal, principal, sessionid):bitstring [private].`);
		});
		stage.push('');
		state.push('');
		return stage.concat(state.concat(msg.concat()));
	};

	const initializeFun = (pattern, initiator, suffix) => {
		let hasPsk = messagesPsk(pattern) >= 0;
		let ssIdx = 0;
		let nextSs = () => {
			ssIdx += 1;
			return `ss${ssIdx}`;
		};
		let curSs = 'ss';
		let initFun = [
			`letfun initialize_${suffix}(prologue:bitstring, s:keypair, e:keypair, rs:key, re:key, psk:key) =`,
			`let ss = mixHash(initializeSymmetric(somename), prologue) in`
		];
		pattern.preMessages.forEach((preMessage) => {
			let dir = preMessage.dir;
			if (!initiator) {
				dir = (dir === 'send') ? 'recv' : 'send';
			}
			let tokens = preMessage.tokens.split(',').map((t) => t.trim());
			tokens.forEach((token) => {
				let keyExpr;
				if (dir === 'send') {
					keyExpr = (token === 'e') ? 'getpublickey(e)' : 'getpublickey(s)';
				} else {
					keyExpr = (token === 'e') ? 're' : 'rs';
				}
				let nss = nextSs();
				initFun.push(`let ${nss} = mixHash(${curSs}, key2bit(${keyExpr})) in`);
				curSs = nss;
				if ((token === 'e') && hasPsk) {
					let nssPsk = nextSs();
					initFun.push(`let ${nssPsk} = mixKey(${curSs}, ${keyExpr}) in`);
					curSs = nssPsk;
				}
			});
		});
		initFun.push(`handshakestatepack(${curSs}, s, e, rs, re, psk, ${initiator}).`);
		return initFun.join('\n\t');
	};

	const initializeFuns = (pattern) => {
		return [
			initializeFun(pattern, true, 'initiator'),
			initializeFun(pattern, false, 'responder')
		];
	};

	const writeMessageFun = (message, hasPsk, initiator, isFinal, suffix) => {
		if (!message.tokens.length) {
			let writeFun = [
				`letfun writeMessage_${suffix}(me:principal, them:principal, hs:handshakestate, payload:bitstring, sid:sessionid) =`,
				`let (ss:symmetricstate, s:keypair, e:keypair, rs:key, re:key, psk:key, initiator:bool) = handshakestateunpack(hs) in`,
				`let (cs:cipherstate, ck:key, h:bitstring) = symmetricstateunpack(ss) in`,
				`let (cs1:cipherstate, ciphertext:bitstring) = encryptWithAd(cs, empty, payload) in`,
				`let ss1 = symmetricstatepack(cs1, ck, h) in`,
				`let hs1 = handshakestatepack(ss1, s, e, rs, re, psk, initiator) in`,
				`let message_buffer = concat3(empty, empty, ciphertext) in`,
				`(hs1, message_buffer).`
			];
			return writeFun.join('\n\t');
		}
		let ssIdx = 0;
		let nextSs = () => {
			ssIdx += 1;
			return `ss${ssIdx}`;
		};
		let curSs = 'ss';
		let curE = 'e';
		let curS = 's';
		let neExpr = 'empty';
		let nsExpr = 'empty';
		let writeFun = [
			`letfun writeMessage_${suffix}(me:principal, them:principal, hs:handshakestate, payload:bitstring, sid:sessionid) =`,
			`let (ss:symmetricstate, s:keypair, e:keypair, rs:key, re:key, psk:key, initiator:bool) = handshakestateunpack(hs) in`
		];
		message.tokens.forEach((token) => {
			if (token === 'e') {
				curE = 'e1';
				neExpr = 'ne';
				let nss = nextSs();
				writeFun.push(`let e1 = generate_keypair(key_e(me, them, sid)) in`);
				writeFun.push(`let ne = key2bit(getpublickey(e1)) in`);
				writeFun.push(`let ${nss} = mixHash(${curSs}, ne) in`);
				curSs = nss;
				if (hasPsk) {
					let nssPsk = nextSs();
					writeFun.push(`let ${nssPsk} = mixKey(${curSs}, getpublickey(e1)) in`);
					curSs = nssPsk;
				} else {
					writeFun.push(`(* No PSK, so skipping mixKey *)`);
				}
			} else if (token === 's') {
				curS = 's1';
				nsExpr = 'ns';
				let nss = nextSs();
				writeFun.push(`let s1 = generate_keypair(key_s(me)) in`);
				writeFun.push(`let (${nss}:symmetricstate, ns:bitstring) = encryptAndHash(${curSs}, key2bit(getpublickey(s1))) in`);
				curSs = nss;
			} else if (token === 'ee') {
				let nss = nextSs();
				writeFun.push(`let ${nss} = mixKey(${curSs}, dh(${curE}, re)) in`);
				curSs = nss;
			} else if (token === 'es') {
				let nss = nextSs();
				let dhExpr = initiator ? `dh(${curE}, rs)` : `dh(${curS}, re)`;
				writeFun.push(`let ${nss} = mixKey(${curSs}, ${dhExpr}) in`);
				curSs = nss;
			} else if (token === 'se') {
				let nss = nextSs();
				let dhExpr = initiator ? `dh(${curS}, re)` : `dh(${curE}, rs)`;
				writeFun.push(`let ${nss} = mixKey(${curSs}, ${dhExpr}) in`);
				curSs = nss;
			} else if (token === 'ss') {
				let nss = nextSs();
				writeFun.push(`let ${nss} = mixKey(${curSs}, dh(${curS}, rs)) in`);
				curSs = nss;
			} else if (token === 'psk') {
				let nss = nextSs();
				writeFun.push(`let ${nss} = mixKeyAndHash(${curSs}, psk) in`);
				curSs = nss;
			}
		});
		let ssFinal = nextSs();
		writeFun.push(`let (${ssFinal}:symmetricstate, ciphertext:bitstring) = encryptAndHash(${curSs}, payload) in`);
		writeFun.push(`let hs1 = handshakestatepack(${ssFinal}, ${curS}, ${curE}, rs, re, psk, initiator) in`);
		writeFun.push(`let message_buffer = concat3(${neExpr}, ${nsExpr}, ciphertext) in`);
		if (isFinal) {
			writeFun.push(`let (ssi:symmetricstate, cs1:cipherstate, cs2:cipherstate) = split(${ssFinal}) in`);
			writeFun.push(`(hs1, message_buffer, cs1, cs2).`);
		} else {
			writeFun.push(`(hs1, message_buffer).`);
		}
		return writeFun.join('\n\t');
	};

	const writeMessageFuns = (pattern) => {
		let writeFuns = [];
		let finalKex = finalKeyExchangeMessage(pattern);
		pattern.messages.forEach((message, i) => {
			let hasPsk = messagesPsk(pattern) >= 0;
			let initiator = (message.dir === 'send');
			let isFinal = (i === finalKex);
			writeFuns.push(
				writeMessageFun(message, hasPsk, initiator, isFinal, util.abc[i])
			);
		});
		return writeFuns;
	};

	const readMessageFun = (message, hasPsk, initiator, isFinal, suffix) => {
		if (!message.tokens.length) {
			let readFun = [
				`letfun readMessage_${suffix}(me:principal, them:principal, hs:handshakestate, message:bitstring, sid:sessionid) =`,
				`let (ss:symmetricstate, s:keypair, e:keypair, rs:key, re:key, psk:key, initiator:bool) = handshakestateunpack(hs) in`,
				`let (ne:bitstring, ns:bitstring, ciphertext:bitstring) = deconcat3(message) in`,
				`let (cs:cipherstate, ck:key, h:bitstring) = symmetricstateunpack(ss) in`,
				`let (cs1:cipherstate, plaintext:bitstring, valid:bool) = decryptWithAd(cs, empty, ciphertext) in`,
				`if (valid) then (`,
				`\tlet ss1 = symmetricstatepack(cs1, ck, h) in`,
				`\tlet hs1 = handshakestatepack(ss1, s, e, rs, re, psk, initiator) in`,
				`\t(hs1, plaintext, true)`,
				`).`
			];
			return readFun.join('\n\t');
		}
		let ssIdx = 0;
		let nextSs = () => {
			ssIdx += 1;
			return `ss${ssIdx}`;
		};
		let curSs = 'ss';
		let curRe = 're';
		let curRs = 'rs';
		let hasS = message.tokens.indexOf('s') >= 0;
		let readFun = [
			`letfun readMessage_${suffix}(me:principal, them:principal, hs:handshakestate, message:bitstring, sid:sessionid) =`,
			`let (ss:symmetricstate, s:keypair, e:keypair, rs:key, re:key, psk:key, initiator:bool) = handshakestateunpack(hs) in`,
			`let (ne:bitstring, ns:bitstring, ciphertext:bitstring) = deconcat3(message) in`
		];
		message.tokens.forEach((token) => {
			if (token === 'e') {
				curRe = 're1';
				let nss = nextSs();
				readFun.push(`let re1 = bit2key(ne) in`);
				readFun.push(`let ${nss} = mixHash(${curSs}, key2bit(re1)) in`);
				curSs = nss;
				if (hasPsk) {
					let nssPsk = nextSs();
					readFun.push(`let ${nssPsk} = mixKey(${curSs}, re1) in`);
					curSs = nssPsk;
				} else {
					readFun.push(`(* No PSK, so skipping mixKey *)`);
				}
			} else if (token === 's') {
				curRs = 'rs1';
				let nss = nextSs();
				readFun.push(`let (${nss}:symmetricstate, ns_plain:bitstring, valid1:bool) = decryptAndHash(${curSs}, ns) in`);
				readFun.push(`let rs1 = bit2key(ns_plain) in`);
				curSs = nss;
			} else if (token === 'ee') {
				let nss = nextSs();
				readFun.push(`let ${nss} = mixKey(${curSs}, dh(e, ${curRe})) in`);
				curSs = nss;
			} else if (token === 'es') {
				let nss = nextSs();
				let dhExpr = initiator ? `dh(e, ${curRs})` : `dh(s, ${curRe})`;
				readFun.push(`let ${nss} = mixKey(${curSs}, ${dhExpr}) in`);
				curSs = nss;
			} else if (token === 'se') {
				let nss = nextSs();
				let dhExpr = initiator ? `dh(s, ${curRe})` : `dh(e, ${curRs})`;
				readFun.push(`let ${nss} = mixKey(${curSs}, ${dhExpr}) in`);
				curSs = nss;
			} else if (token === 'ss') {
				let nss = nextSs();
				readFun.push(`let ${nss} = mixKey(${curSs}, dh(s, ${curRs})) in`);
				curSs = nss;
			} else if (token === 'psk') {
				let nss = nextSs();
				readFun.push(`let ${nss} = mixKeyAndHash(${curSs}, psk) in`);
				curSs = nss;
			}
		});
		let ssFinal = nextSs();
		let validCond = hasS ?
			`(valid1 && valid2) && (${curRs} = getpublickey(generate_keypair(key_s(them))))` :
			`valid2`;
		let finalFill = isFinal ? [
			`\tlet (ssi:symmetricstate, cs1:cipherstate, cs2:cipherstate) = split(${ssFinal}) in`,
			`\t(hs1, plaintext, true, cs1, cs2)`
		] : [
			`\t(hs1, plaintext, true)`
		];
		readFun = readFun.concat([
			`let (${ssFinal}:symmetricstate, plaintext:bitstring, valid2:bool) = decryptAndHash(${curSs}, ciphertext) in`,
			`if (${validCond}) then (`,
			`\tlet hs1 = handshakestatepack(${ssFinal}, s, e, ${curRs}, ${curRe}, psk, initiator) in`,
			`${finalFill.join('\n\t')}`,
			`).`
		]);
		return readFun.join('\n\t');
	};

	const readMessageFuns = (pattern) => {
		let readFuns = [];
		let finalKex = finalKeyExchangeMessage(pattern);
		pattern.messages.forEach((message, i) => {
			let hasPsk = messagesPsk(pattern) >= 0;
			let initiator = (message.dir === 'recv');
			let isFinal = (i === finalKex);
			readFuns.push(
				readMessageFun(message, hasPsk, initiator, isFinal, util.abc[i])
			);
		});
		return readFuns;
	};

	const events = (pattern) => {
		let ev = [
			'event RecvEnd(bool).',
			'event SendMsg(principal, principal, stage, bitstring).',
			'event RecvMsg(principal, principal, stage, bitstring).',
			'event LeakS(phasen, principal).',
			'event LeakPsk(phasen, principal, principal).'
		];
		pattern.messages.forEach((message, i) => {
			ev.push(`event RepeatingKey_${util.abc[i]}(principal).`);
		});
		return ev;
	};

	const queries = (pattern, attacker) => {
		let quer = [
			`query c:principal, m:bitstring, sid_a:sessionid, sid_b:sessionid, px:phasen, py:phasen, pz:phasen;`,
		];
		let sendsDh = messagesSendStaticDh(pattern);
		let recvsDh = messagesRecvStaticDh(pattern);
		let psk = messagesPsk(pattern);
		pattern.messages.forEach((message, i) => {
			let send = (message.dir === 'send') ? 'alice' : 'bob';
			let recv = (message.dir === 'send') ? 'bob' : 'alice';
			let sendsid = `sid_${send[0]}`;
			let recvsid = `sid_${recv[0]}`;
			let abc = util.abc[i];
			let confQuery21 = (attacker === 'active') ? '2' : '1';
			let confQuery43 = (attacker === 'active') ? '4' : '3';
			let leakS = (px, py, isSend, includePsk) => {
				let x = isSend ? send : recv;
				let y = (x === 'alice') ? sendsDh : recvsDh;
				let s = ((y >= 0) && (y <= i)) ? `(event(LeakS(${px}, ${x})))` : '';
				let p = (includePsk && (psk >= 0) && (psk <= i)) ? `(event(LeakPsk(${py}, alice, bob)))` : '';
				let a = (s.length && p.length) ? ` && ` : '';
				return `${s}${a}${p}`;
			};
			let conf21 = () => {
				return leakS('px', 'py', false, true) || 'false';
			};
			let conf43 = () => {
				let s = leakS('phase0', 'phase0', false, true);
				let p = leakS('px', 'py', false, true);
				let b = leakS('pz', 'pz', true, false);
				if (!s.length) {
					return 'false';
				}
				if (!b.length) {
					return `(${s})`;
				}
				return `(${s}) || (${p} && ${b})`;
			};
			let conf5 = () => {
				return leakS('phase0', 'phase0', false, true) || 'false';
			};
			quer = quer.concat([
				`(* Message ${abc}: Authentication sanity *)`,
				`\tevent(RecvMsg(${recv}, ${send}, stagepack_${abc}(${recvsid}), m)) ==> (event(SendMsg(${send}, ${recv}, stagepack_${abc}(${sendsid}), m)));`,
				`(* Message ${abc}: Authentication 1 *)`,
				`\tevent(RecvMsg(${recv}, ${send}, stagepack_${abc}(${recvsid}), m)) ==> (event(SendMsg(${send}, c, stagepack_${abc}(${sendsid}), m))) || (${leakS('phase0', 'phase0', true, true) || 'false'}) || (${leakS('phase0', 'phase0', false, true) || 'false'});`,
				`(* Message ${abc}: Authentication 2 *)`,
				`\tevent(RecvMsg(${recv}, ${send}, stagepack_${abc}(${recvsid}), m)) ==> (event(SendMsg(${send}, c, stagepack_${abc}(${sendsid}), m))) || (${leakS('phase0', 'phase0', true, true) || 'false'});`,
				`(* Message ${abc}: Authentication 3 *)`,
				`\tevent(RecvMsg(${recv}, ${send}, stagepack_${abc}(${recvsid}), m)) ==> (event(SendMsg(${send}, ${recv}, stagepack_${abc}(${sendsid}), m))) || (${leakS('phase0', 'phase0', true, true) || 'false'}) || (${leakS('phase0', 'phase0', false, true) || 'false'});`,
				`(* Message ${abc}: Authentication 4 *)`,
				`\tevent(RecvMsg(${recv}, ${send}, stagepack_${abc}(${recvsid}), m)) ==> (event(SendMsg(${send}, ${recv}, stagepack_${abc}(${sendsid}), m))) || (${leakS('phase0', 'phase0', true, true) || 'false'});`
			]);
			quer = quer.concat([
				`(* Message ${abc}: Confidentiality sanity *)`,
				`\tattacker(msg_${abc}(${send}, ${recv}, ${sendsid}));`,
				`(* Message ${abc}: Confidentiality ${confQuery21} *)`,
				`\tattacker(msg_${abc}(${send}, ${recv}, ${sendsid})) ==> ${conf21()};`,
				`(* Message ${abc}: Confidentiality ${confQuery43} *)`,
				`\tattacker(msg_${abc}(${send}, ${recv}, ${sendsid})) ==> ${conf43()};`,
				`(* Message ${abc}: Confidentiality 5 *)`,
				`\tattacker(msg_${abc}(${send}, ${recv}, ${sendsid})) ==> (${conf5()});`
			]);
		});
		pattern.messages.forEach((message, i) => {
			quer = quer.concat([
				`(* Repeating keys *)`,
				`\t(* event(RepeatingKey_${util.abc[i]}(alice)); event(RepeatingKey_${util.abc[i]}(bob)); *)`
			]);
		});
		quer = quer.concat([
			`(* Protocol termination sanity *)`,
			`\tevent(RecvEnd(true)).`
		]);
		return quer;
	};

	const globals = (pattern) => {
		return [];
	};

	const initiatorFun = (pattern) => {
		let sends = preMessagesSendStatic(pattern) ? 0 : messagesSendStatic(pattern);
		let recvs = preMessagesRecvStatic(pattern) ? 0 : messagesRecvStatic(pattern);
		let hasPsk = messagesPsk(pattern) >= 0;
		let init = {
			s: preMessagesSendStatic(pattern) ?
				`generate_keypair(key_s(me))` : util.emptyKeyPair,
			e: preMessagesSendEphemeral(pattern) ?
				`generate_keypair(key_e(me, them, sid))` : `${util.emptyKeyPair}`,
			rs: preMessagesRecvStatic(pattern) ?
				`getpublickey(generate_keypair(key_s(them)))` : util.emptyKey,
			re: preMessagesRecvEphemeral(pattern) ?
				'in(pub, re:key);' : `let re = ${util.emptyKey} in`,
			psk: hasPsk ?
				'key_psk(me, them)' : util.emptyKey
		};
		let outStatic = preMessagesSendStatic(pattern) ?
			`out(pub, getpublickey(s));` : `(* No pre-message static key *)`;
		let phase0End = (pattern.messages[pattern.messages.length - 1].dir === 'recv') ?
			`event RecvEnd(valid)` : `(* Not last recipient *)`;
		let initiator = [
			`let initiator(me:principal, them:principal, sid:sessionid) =`,
			`let s = ${init.s} in`,
			outStatic,
			`((`,
			`\tlet e = ${init.e} in`
		];
		let finalKex = finalKeyExchangeMessage(pattern);
		if (preMessagesSendEphemeral(pattern)) {
			initiator.push(`\tout(pub, getpublickey(e));`);
		}
		initiator = initiator.concat([
			`\tlet rs = ${init.rs} in`,
			`\t${init.re}`,
			`\tlet hs:handshakestate = initialize_initiator(empty, s, e, rs, re, ${init.psk}) in`,
			`\tinsert statestore(me, them, sid, statepack_${util.abc[0]}(hs))`,
			`) | (`,
		]);
		pattern.messages.forEach((message, i) => {
			let msgDirSend = (message.dir === 'send');
			let abc = util.abc[i];
			let abcn = util.abc[i + 1];
			let isFinal = (i === finalKex);
			let nextMessage = pattern.messages[i + 1] ?
				(pattern.messages[i + 1].tokens.length ? ' | (' : ' | !(') : ' | (';
			let splitCipherState = isFinal ?
				`, cs1:cipherstate, cs2:cipherstate` : ``;
			let hsIn = (i <= finalKex) ? 'hs' : 'hs1';
			let hsOut = (i <= finalKex) ? 'hs1' : 'hs2';
			let statePack = (i <= finalKex) ? `get statestore(=me, =them, =sid, statepack_${abc}(hs)) in` : [
				`get statestore(=me, =them, =sid, statepack_${abc}(hs, cs1, cs2)) in`,
				`let hs1 = handshakestatesetcs(hs, ${msgDirSend ? 'cs1' : 'cs2'}) in`
			].join('\n\t\t');
			let statePackNext = (i < finalKex) ?
				`statepack_${abcn}(${hsOut})` :
				`statepack_${abcn}(${hsOut}, ${isFinal ? 'cs1, cs2' :
					(msgDirSend ? `handshakestategetcs(${hsOut}), cs2` : `cs1, handshakestategetcs(${hsOut})`)})`;
			let stateStore = (i < (pattern.messages.length - 1)) ?
				`insert statestore(me, them, sid, ${statePackNext});` :
				`(* Final message, do not pack state *)`;
			if (msgDirSend) {
				initiator = initiator.concat([
					`\t${statePack}`,
					`\tlet (${hsOut}:handshakestate, message_${abc}:bitstring${splitCipherState}) = writeMessage_${abc}(me, them, ${hsIn}, msg_${abc}(me, them, sid), sid) in`,
					`\tevent SendMsg(me, them, stagepack_${abc}(sid), msg_${abc}(me, them, sid));`,
					`\t${stateStore}`,
					`\tout(pub, message_${abc})`,
					`)${nextMessage}`
				]);
			} else {
				initiator = initiator.concat([
					`\t${statePack}`,
					`\tin(pub, message_${abc}:bitstring);`,
					`\tlet (${hsOut}:handshakestate, plaintext_${abc}:bitstring, valid:bool${splitCipherState}) = readMessage_${abc}(me, them, ${hsIn}, message_${abc}, sid) in`,
					`\tevent RecvMsg(me, them, stagepack_${abc}(sid), plaintext_${abc});`,
					`\t${stateStore}`,
					(i === (pattern.messages.length - 1)) ? `\t${phase0End}` : `\t0`,
					`)${nextMessage}`
				]);
			}
		});
		if (hasPsk) {
			initiator = initiator.concat([
				`\tevent LeakPsk(phase0, me, them);`,
				`\tout(pub, key_psk(me, them))`,
				`) | (`,
				`\tphase 1;`,
				`\tevent LeakPsk(phase1, me, them);`,
				`\tout(pub, key_psk(me, them))`,
				`) | (`
			]);
		}
		if (sends >= 0) {
			initiator = initiator.concat([
				`\tevent LeakS(phase0, me);`,
				`\tout(pub, key_s(me))`,
				`) | (`,
				`\tphase 1;`,
				`\tevent LeakS(phase1, me);`,
				`\tout(pub, key_s(me))`,
				`)).`
			]);
		} else {
			initiator.push('0)).');
		}
		return initiator;
	};

	const responderFun = (pattern) => {
		let sends = preMessagesSendStatic(pattern) ? 0 : messagesSendStatic(pattern);
		let recvs = preMessagesRecvStatic(pattern) ? 0 : messagesRecvStatic(pattern);
		let hasPsk = messagesPsk(pattern) >= 0;
		let init = {
			s: preMessagesRecvStatic(pattern) ?
				`generate_keypair(key_s(me))` : util.emptyKeyPair,
			e: preMessagesRecvEphemeral(pattern) ?
				`generate_keypair(key_e(me, them, sid))` : `${util.emptyKeyPair}`,
			rs: preMessagesSendStatic(pattern) ?
				`getpublickey(generate_keypair(key_s(them)))` : util.emptyKey,
			re: preMessagesSendEphemeral(pattern) ?
				'in(pub, re:key);' : `let re = ${util.emptyKey} in`,
			psk: hasPsk ?
				'key_psk(them, me)' : util.emptyKey
		};
		let outStatic = preMessagesRecvStatic(pattern) ?
			`out(pub, getpublickey(s));` : `(* No pre-message static key *)`;
		let phase0End = (pattern.messages[pattern.messages.length - 1].dir === 'send') ?
			`event RecvEnd(valid)` : `(* Not last recipient *)`;
		let responder = [
			`let responder(me:principal, them:principal, sid:sessionid) =`,
			`let s = ${init.s} in`,
			outStatic,
			`((`,
			`\tlet e = ${init.e} in`
		];
		let finalKex = finalKeyExchangeMessage(pattern);
		if (preMessagesRecvEphemeral(pattern)) {
			responder.push(`\tout(pub, getpublickey(e));`);
		}
		responder = responder.concat([
			`\tlet rs = ${init.rs} in`,
			`\t${init.re}`,
			`\tlet hs:handshakestate = initialize_responder(empty, s, e, rs, re, ${init.psk}) in`,
			`\tinsert statestore(me, them, sid, statepack_${util.abc[0]}(hs))`,
			`) | (`,
		]);
		pattern.messages.forEach((message, i) => {
			let msgDirSend = (message.dir === 'send');
			let abc = util.abc[i];
			let abcn = util.abc[i + 1];
			let isFinal = (i === finalKex);
			let nextMessage = pattern.messages[i + 1] ?
				(pattern.messages[i + 1].tokens.length ? ' | (' : ' | !(') : ' | (';
			let splitCipherState = isFinal ?
				`, cs1:cipherstate, cs2:cipherstate` : ``;
			let hsIn = (i <= finalKex) ? 'hs' : 'hs1';
			let hsOut = (i <= finalKex) ? 'hs1' : 'hs2';
			let statePack = (i <= finalKex) ? `get statestore(=me, =them, =sid, statepack_${abc}(hs)) in` : [
				`get statestore(=me, =them, =sid, statepack_${abc}(hs, cs1, cs2)) in`,
				`let hs1 = handshakestatesetcs(hs, ${msgDirSend ? 'cs1' : 'cs2'}) in`
			].join('\n\t\t');
			let statePackNext = (i < finalKex) ?
				`statepack_${abcn}(${hsOut})` :
				`statepack_${abcn}(${hsOut}, ${isFinal ? 'cs1, cs2' :
					(msgDirSend ? `handshakestategetcs(${hsOut}), cs2` : `cs1, handshakestategetcs(${hsOut})`)})`;
			let stateStore = (i < (pattern.messages.length - 1)) ?
				`insert statestore(me, them, sid, ${statePackNext});` :
				`(* Final message, do not pack state *)`;
			if (msgDirSend) {
				responder = responder.concat([
					`\t${statePack}`,
					`\tin(pub, message_${abc}:bitstring);`,
					`\tlet (${hsOut}:handshakestate, plaintext_${abc}:bitstring, valid:bool${splitCipherState}) = readMessage_${abc}(me, them, ${hsIn}, message_${abc}, sid) in`,
					`\tevent RecvMsg(me, them, stagepack_${abc}(sid), plaintext_${abc});`,
					`\t${stateStore}`,
					(i === (pattern.messages.length - 1)) ? `\t${phase0End}` : `\t0`,
					`)${nextMessage}`
				]);
			} else {
				responder = responder.concat([
					`\t${statePack}`,
					`\tlet (${hsOut}:handshakestate, message_${abc}:bitstring${splitCipherState}) = writeMessage_${abc}(me, them, ${hsIn}, msg_${abc}(me, them, sid), sid) in`,
					`\tevent SendMsg(me, them, stagepack_${abc}(sid), msg_${abc}(me, them, sid));`,
					`\t${stateStore}`,
					`\tout(pub, message_${abc})`,
					`)${nextMessage}`
				]);
			}
		});
		if (hasPsk) {
			responder = responder.concat([
				`\tevent LeakPsk(phase0, them, me);`,
				`\tout(pub, key_psk(them, me))`,
				`) | (`,
				`\tphase 1;`,
				`\tevent LeakPsk(phase1, them, me);`,
				`\tout(pub, key_psk(them, me))`,
				`) | (`
			]);
		}
		if (recvs >= 0) {
			responder = responder.concat([
				`\tevent LeakS(phase0, me);`,
				`\tout(pub, key_s(me))`,
				`) | (`,
				`\tphase 1;`,
				`\tevent LeakS(phase1, me);`,
				`\tout(pub, key_s(me))`,
				`)).`
			]);
		} else {
			responder.push('0)).');
		}
		return responder;
	};

	let repeatingKeysQueryFun = (pattern) => {
		let repeatingKeysQuery = [
			`let repeatingKeysQuery() =`,
			`(`
		];
		pattern.messages.forEach((message, i) => {
			if (message.tokens.length) {
				repeatingKeysQuery = repeatingKeysQuery.concat([
					`\tget statestore(a, b, sid_x, statepack_${util.abc[i]}(hs_x)) in`,
					`\tget statestore(c, d, sid_y, statepack_${util.abc[i]}(hs_y)) in`,
					`\tlet cs_x = handshakestategetcs(hs_x) in`,
					`\tlet cs_y = handshakestategetcs(hs_y) in`,
					`\tlet (k_x:key, n_x:nonce) = cipherstateunpack(cs_x) in`,
					`\tlet (k_y:key, n_y:nonce) = cipherstateunpack(cs_y) in`,
					`\tif ((k_x <> bit2key(empty)) && (k_x = k_y) && ((b <> c) || (a <> d)) && ((a <> c) || (b <> d) || (sid_x <> sid_y))) then (`,
					`\t\tevent RepeatingKey_${util.abc[i]}(a)`,
					`\t)`
				]);
			} else {
				let csn = (message.dir === 'send') ? '1' : '2';
				repeatingKeysQuery = repeatingKeysQuery.concat([
					`\tget statestore(a, b, sid_x, statepack_${util.abc[i]}(hs_x, cs1_x, cs2_x)) in`,
					`\tget statestore(c, d, sid_y, statepack_${util.abc[i]}(hs_y, cs1_y, cs2_y)) in`,
					`\tlet (k${csn}_x:key, n${csn}_x:nonce) = cipherstateunpack(cs${csn}_x) in`,
					`\tlet (k${csn}_y:key, n${csn}_y:nonce) = cipherstateunpack(cs${csn}_y) in`,
					`\tif ((k${csn}_x <> bit2key(empty)) && (k${csn}_x = k${csn}_y) && ((b <> c) || (a <> d)) && ((a <> c) || (b <> d) || (sid_x <> sid_y))) then (`,
					`\t\tevent RepeatingKey_${util.abc[i]}(a)`,
					`\t)`
				]);
			}
			if (i < (pattern.messages.length - 1)) {
				repeatingKeysQuery.push(') | (');
			} else {
				repeatingKeysQuery.push(').');
			}
		});
		return repeatingKeysQuery;
	};

	const processFuns = (pattern) => {
		let proc = [
			`out(pub, key_s(charlie));`,
			`!(`,
			`\tnew s_id:sessionid;`,
			`\tinitiator(alice, bob, s_id) | initiator(alice, charlie, s_id) |`,
			`\tresponder(bob, alice, s_id) | responder(bob, charlie, s_id)`,
			`\t(* | !repeatingKeysQuery() *)`
		];
		proc = proc.concat([')']);
		return proc;
	};

	const parse = (pattern, passive) => {
		let attacker = passive ? 'passive' : 'active';
		let t = passive ? 'set attacker = passive.' : 'set attacker = active.';
		let s = typeFuns(pattern).join('\n');
		let i = initializeFuns(pattern).join('\n\n');
		let w = writeMessageFuns(pattern).join('\n\n');
		let r = readMessageFuns(pattern).join('\n\n');
		let e = events(pattern).join('\n');
		let g = globals(pattern).join('\n');
		let a = initiatorFun(pattern).join('\n\t');
		let b = responderFun(pattern).join('\n\t');
		let k = repeatingKeysQueryFun(pattern).join('\n\t');
		let p = processFuns(pattern).join('\n\t');
		let q = queries(pattern, attacker).join('\n');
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
		NOISE2PV.parse = parse;
	}

})();