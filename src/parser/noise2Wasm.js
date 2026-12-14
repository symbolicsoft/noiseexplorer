const NOISE2WASM = {
	parse: () => {}
};

(() => {

	const params = {
		attacker: 'passive'
	};

	const util = {
		emptyKey: 'EMPTY_KEY',
		emptyKeyPair: 'Keypair::new_empty()',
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

	const initializeFun = (pattern, initiator, suffix, hasRs, hasE, hasRe) => {
		let hasPsk = messagesPsk(pattern) >= 0;
		let preMessageTokenParsers = {
			send: {
				e: hasPsk ?
					`ss.mix_hash(&e.get_public_key().as_bytes()[..]);\n\t\tss.mix_key(&e.get_public_key().as_bytes());` :
					`ss.mix_hash(&e.get_public_key().as_bytes()[..]);`,
				s: `ss.mix_hash(&s.get_public_key().as_bytes()[..]);`,
				'e, s': hasPsk ?
					`ss.mix_hash(&e.get_public_key().as_bytes()[..]);\n\t\tss.mix_key(&e.get_public_key().as_bytes());\n\t\tss.mix_hash(&s.get_public_key().as_bytes()[..]);` :
					`ss.mix_hash(&e.get_public_key().as_bytes()[..]);\n\t\tss.mix_hash(&s.get_public_key().as_bytes()[..]);`
			},
			recv: {
				e: hasPsk ?
					`ss.mix_hash(&re.as_bytes()[..DHLEN]);\n\t\tss.mix_key(&re.as_bytes());` :
					`ss.mix_hash(&re.as_bytes()[..DHLEN]);`,
				s: `ss.mix_hash(&rs.as_bytes()[..]);`,
				'e, s': hasPsk ?
					`ss.mix_hash(&re.as_bytes()[..DHLEN]);\n\t\tss.mix_key(&re.as_bytes());\n\t\tss.mix_hash(&rs.as_bytes()[..]);` :
					`ss.mix_hash(&re.as_bytes()[..DHLEN]);\n\t\tss.mix_hash(&rs.as_bytes()[..]);`
			}
		};
		let paramsList = `prologue: &[u8], s: Keypair${hasRs ? ', rs: PublicKey' : ''}${hasE ? ', e: Keypair' : ''}${hasRe ? ', re: PublicKey' : ''}, psk: Psk`;
		let initFun = [
			`\tpub(crate) fn initialize_${suffix}(${paramsList}) -> HandshakeState {`,
			`let protocol_name = b"Noise_${pattern.name}_25519_ChaChaPoly_BLAKE2s";`,
			`let mut ss: SymmetricState = SymmetricState::initialize_symmetric(&protocol_name[..]);`,
			`ss.mix_hash(prologue);`
		];
		if (!hasRs) {
			initFun.push(`let rs = PublicKey::empty();`);
		}
		if (!hasE) {
			initFun.push(`let e = ${util.emptyKeyPair};`);
		}
		if (!hasRe) {
			initFun.push(`let re = PublicKey::empty();`);
		}
		pattern.preMessages.forEach((preMessage) => {
			let dir = preMessage.dir;
			if (!initiator) {
				dir = (dir === 'send') ? 'recv' : 'send';
			}
			initFun.push(preMessageTokenParsers[dir][preMessage.tokens]);
		});
		initFun.push(`HandshakeState { ss, s, e, rs, re, psk }`);
		return `${initFun.join('\n\t\t')}\n\t}`;
	};

	const initializeFuns = (pattern) => {
		let sendS = preMessagesSendStatic(pattern);
		let recvS = preMessagesRecvStatic(pattern);
		let sendE = preMessagesSendEphemeral(pattern);
		let recvE = preMessagesRecvEphemeral(pattern);
		return [
			initializeFun(pattern, true, 'initiator', recvS, sendE, recvE),
			initializeFun(pattern, false, 'responder', sendS, recvE, sendE)
		];
	};

	const writeMessageFun = (message, hasPsk, initiator, hasKeyBefore, isFinal, suffix) => {
		let isBeyondFinal = (message.tokens.length === 0);
		if (isBeyondFinal) {
			return { code: '', hasKeyAfter: hasKeyBefore };
		}
		let hasKey = hasKeyBefore;
		let ePskFill = hasPsk ?
			`ss.mix_key(&self.e.get_public_key().as_bytes());` : `/* No PSK, so skipping mixKey */`;
		let esInitiatorFill = initiator ?
			`ss.mix_key(&self.e.dh(&self.rs.as_bytes()));` : `ss.mix_key(&self.s.dh(&self.re.as_bytes()));`;
		let seInitiatorFill = initiator ?
			`ss.mix_key(&self.s.dh(&self.re.as_bytes()));` : `ss.mix_key(&self.e.dh(&self.rs.as_bytes()));`;
		let finalFill = isFinal ? [
			`let h: Hash = Hash::from_bytes(from_slice_hashlen(&ss.h.as_bytes()));`,
			`let (cs1, cs2) = ss.split();`,
			`ss.clear();`,
			`self.ss = ss;`,
			`Ok((h, cs1, cs2))`
		] : [
			`self.ss = ss;`,
			`Ok(())`
		];
		let writeFunDeclaration = `\tpub(crate) fn write_message_${suffix}(&mut self, in_out: &mut [u8]) -> ${isFinal ? `Result<(Hash, CipherState, CipherState), NoiseError>` : `Result<(), NoiseError>`} {`;
		let writeFun = [
			writeFunDeclaration,
			`let mut ss = self.ss.clone();`
		];
		message.tokens.forEach((token) => {
			if (token === 'e') {
				writeFun.push([
					`if in_out.len() < DHLEN {`,
					`\treturn Err(NoiseError::MissingneError);`,
					`}`,
					`if self.e.is_empty() {`,
					`\tself.e = Keypair::default();`,
					`}`,
					`let (ne, in_out) = in_out.split_at_mut(DHLEN);`,
					`ne.copy_from_slice(&self.e.get_public_key().as_bytes()[..]);`,
					`ss.mix_hash(ne);`,
					ePskFill
				].join(`\n\t\t`));
				if (hasPsk) {
					hasKey = true;
				}
			} else if (token === 's') {
				let nsLength = hasKey ? 'DHLEN + MAC_LENGTH' : 'DHLEN';
				writeFun.push([
					`if in_out.len() < ${nsLength} {`,
					`\treturn Err(NoiseError::MissingnsError);`,
					`}`,
					`let (ns, in_out) = in_out.split_at_mut(${nsLength});`,
					`ns[..DHLEN].copy_from_slice(&self.s.get_public_key().as_bytes()[..]);`,
					`${hasKey ? 'ss.encrypt_and_hash(ns)?;' : 'ss.mix_hash(ns);'}`
				].join(`\n\t\t`));
			} else if (token === 'ee') {
				writeFun.push(`ss.mix_key(&self.e.dh(&self.re.as_bytes()));`);
				hasKey = true;
			} else if (token === 'es') {
				writeFun.push(esInitiatorFill);
				hasKey = true;
			} else if (token === 'se') {
				writeFun.push(seInitiatorFill);
				hasKey = true;
			} else if (token === 'ss') {
				writeFun.push(`ss.mix_key(&self.s.dh(&self.rs.as_bytes())[..]);`);
				hasKey = true;
			} else if (token === 'psk') {
				writeFun.push(`ss.mix_key_and_hash(&self.psk.as_bytes());`);
				hasKey = true;
			}
		});
		writeFun.push(hasKey ? `ss.encrypt_and_hash(in_out)?;` : `ss.mix_hash(in_out);`);
		writeFun = writeFun.concat(finalFill);
		return { code: `${writeFun.join('\n\t\t')}\n\t}`, hasKeyAfter: hasKey };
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
			let res = writeMessageFun(message, hasPsk, initiator, hasKey, isFinal, util.abc[i]);
			hasKey = res.hasKeyAfter;
			writeFuns.push(res.code);
			if (i > finalKex) {
				break;
			}
		}
		return writeFuns;
	};

	const readMessageFun = (message, hasPsk, initiator, hasKeyBefore, isFinal, suffix) => {
		let isBeyondFinal = (message.tokens.length === 0);
		if (isBeyondFinal) {
			return { code: '', hasKeyAfter: hasKeyBefore };
		}
		let hasKey = hasKeyBefore;
		let hasE = message.tokens.indexOf('e') >= 0;
		let hasS = message.tokens.indexOf('s') >= 0;
		let reRef = hasE ? 're' : 'self.re';
		let rsRef = hasS ? 'rs' : 'self.rs';
		let ePskFill = hasPsk ?
			`ss.mix_key(&${reRef}.as_bytes());` : `/* No PSK, so skipping mixKey */`;
		let esInitiatorFill = initiator ?
			`ss.mix_key(&self.e.dh(&${rsRef}.as_bytes()));` : `ss.mix_key(&self.s.dh(&${reRef}.as_bytes()));`;
		let seInitiatorFill = initiator ?
			`ss.mix_key(&self.s.dh(&${reRef}.as_bytes()));` : `ss.mix_key(&self.e.dh(&${rsRef}.as_bytes()));`;
		let commitState = [
			`self.ss = ss;`
		];
		if (hasE) {
			commitState.push(`self.re = re;`);
		}
		if (hasS) {
			commitState.push(`self.rs = rs;`);
		}
		let finalFill = isFinal ? [
			`let h: Hash = Hash::from_bytes(from_slice_hashlen(&ss.h.as_bytes()));`,
			`let (cs1, cs2) = ss.split();`,
			`ss.clear();`,
			...commitState,
			`Ok((h, cs1, cs2))`
		] : [
			...commitState,
			`Ok(())`
		];
		let readFunDeclaration = `\tpub(crate) fn read_message_${suffix}(&mut self, in_out: &mut [u8]) -> ${isFinal ? `Result<(Hash, CipherState, CipherState), NoiseError>` : `Result<(), NoiseError>`} {`;
		let readFun = [
			readFunDeclaration,
			`let mut ss = self.ss.clone();`
		];
		message.tokens.forEach((token) => {
			if (token === 'e') {
				readFun.push([
					`if in_out.len() < DHLEN {`,
					`\treturn Err(NoiseError::MissingreError);`,
					`}`,
					`let (re_bytes, in_out) = in_out.split_at_mut(DHLEN);`,
					`let re = PublicKey::from_bytes(from_slice_hashlen(re_bytes))?;`,
					`ss.mix_hash(&re.as_bytes()[..DHLEN]);`,
					ePskFill
				].join(`\n\t\t`));
				if (hasPsk) {
					hasKey = true;
				}
			} else if (token === 's') {
				let nsLength = hasKey ? 'MAC_LENGTH + DHLEN' : 'DHLEN';
				readFun.push([
					`if in_out.len() < ${nsLength} {`,
					`\treturn Err(NoiseError::MissingrsError);`,
					`}`,
					`let (rs_bytes, in_out) = in_out.split_at_mut(${nsLength});`,
					`${hasKey ? 'ss.decrypt_and_hash(rs_bytes)?;' : 'ss.mix_hash(rs_bytes);'}`,
					`let rs = PublicKey::from_bytes(from_slice_hashlen(rs_bytes))?;`
				].join(`\n\t\t`));
			} else if (token === 'ee') {
				readFun.push(`ss.mix_key(&self.e.dh(&${reRef}.as_bytes()));`);
				hasKey = true;
			} else if (token === 'es') {
				readFun.push(esInitiatorFill);
				hasKey = true;
			} else if (token === 'se') {
				readFun.push(seInitiatorFill);
				hasKey = true;
			} else if (token === 'ss') {
				readFun.push(`ss.mix_key(&self.s.dh(&${rsRef}.as_bytes()));`);
				hasKey = true;
			} else if (token === 'psk') {
				readFun.push(`ss.mix_key_and_hash(&self.psk.as_bytes());`);
				hasKey = true;
			}
		});
		readFun.push(hasKey ? `ss.decrypt_and_hash(in_out)?;` : `ss.mix_hash(in_out);`);
		readFun = readFun.concat(finalFill);
		return { code: `${readFun.join('\n\t\t')}\n\t}`, hasKeyAfter: hasKey };
	};

	const readMessageFuns = (pattern) => {
		let readFuns = [];
		let finalKex = finalKeyExchangeMessage(pattern);
		let hasPsk = messagesPsk(pattern) >= 0;
		let hasKey = hasPsk && (preMessagesSendEphemeral(pattern) || preMessagesRecvEphemeral(pattern));
		for (let i = 0; i < pattern.messages.length; i++) {
			let message = pattern.messages[i];
			let initiator = (message.dir === 'recv');
			let isFinal = (i === finalKex);
			let res = readMessageFun(message, hasPsk, initiator, hasKey, isFinal, util.abc[i]);
			hasKey = res.hasKeyAfter;
			readFuns.push(res.code);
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
		let sendRs = preMessagesSendStatic(pattern);
		let recvRs = preMessagesRecvStatic(pattern);
		let sendE = preMessagesSendEphemeral(pattern);
		let recvE = preMessagesRecvEphemeral(pattern);
		let hasPreE = sendE || recvE;
		let finalKex = finalKeyExchangeMessage(pattern);
		let initSession = [
			`\n\t/// Instantiates a \`NoiseSession\` object. Takes the following as parameters:`,
			`/// - \`initiator\`: \`bool\` variable. To be set as \`true\` when initiating a handshake with a remote party, or \`false\` otherwise.`,
			`/// - \`prologue\`: \`&[u8]\` slice. Could optionally contain the name of the protocol to be used.`,
			`/// - \`s\`: \`Keypair\` object. Contains local party's static keypair.`
		];
		if (sendRs || recvRs) {
			initSession.push(`/// - \`rs\`: \`Option<PublicKey>\`. Contains the remote party's static public key. Tip: use \`Some(rs_value)\` in case a remote static key exists and \`None\` otherwise.`);
		}
		if (hasPreE) {
			initSession.push(`/// - \`e\`: \`Option<Keypair>\`. Contains local party's pre-message ephemeral keypair.`);
			initSession.push(`/// - \`re\`: \`Option<PublicKey>\`. Contains remote party's pre-message ephemeral public key.`);
		}
		if (hasPsk) {
			initSession.push(`/// - \`psk\`: \`Psk\` object. Contains the pre-shared key.`);
		}
		initSession = initSession.concat([
			`pub fn init_session(initiator: bool, prologue: &[u8], s: Keypair${sendRs || recvRs ? ', rs: Option<PublicKey>' : ''}${hasPreE ? ', e: Option<Keypair>, re: Option<PublicKey>' : ''}${hasPsk ? ', psk: Psk' : ''}) -> NoiseSession {`,
			`\tif initiator {`,
			`\t\tNoiseSession {`,
			`\t\t\ths: HandshakeState::initialize_initiator(prologue, s${recvRs ? ', rs.unwrap_or_else(PublicKey::empty)' : ''}${sendE ? ', e.unwrap_or_else(Keypair::new_empty)' : ''}${recvE ? ', re.unwrap_or_else(PublicKey::empty)' : ''}, ${hasPsk ? 'psk' : 'Psk::default()'}),`,
			`\t\t\tmc: 0,`,
			`\t\t\ti: initiator,`,
			`\t\t\tcs1: CipherState::new(),`,
			`\t\t\tcs2: CipherState::new(),`,
			`\t\t\th: Hash::new(),`,
			`\t\t\tis_transport: false,`,
			`\t\t}`,
			`\t} else {`,
			`\t\tNoiseSession {`,
			`\t\t\ths: HandshakeState::initialize_responder(prologue, s${sendRs ? ', rs.unwrap_or_else(PublicKey::empty)' : ''}${recvE ? ', e.unwrap_or_else(Keypair::new_empty)' : ''}${sendE ? ', re.unwrap_or_else(PublicKey::empty)' : ''}, ${hasPsk ? 'psk' : 'Psk::default()'}),`,
			`\t\t\tmc: 0,`,
			`\t\t\ti: initiator,`,
			`\t\t\tcs1: CipherState::new(),`,
			`\t\t\tcs2: CipherState::new(),`,
			`\t\t\th: Hash::new(),`,
			`\t\t\tis_transport: false,`,
			`\t\t}`,
			`\t}`,
			`}`,
			``
		]);
		let sendMessage = [
			`/// Takes a \`&mut [u8]\` containing plaintext as a parameter.`,
			`/// This method returns \`Ok(())\` upon successful encryption, and \`Err(NoiseError)\` otherwise.`,
			`/// _Note that for security reasons and for better performance, \`send_message\` overwrites the bytes containing the plaintext with the ciphertext. For this reason and to account for the fact that ciphertext and handshake messages encapsulate important values, a pattern specific padding of zero bytes must be added to the following messages._`,
			`/// For transport messages:`,
			`/// All messages must be appended with 16 empty bytes that act as a placeholder for the MAC (Message Authentication Code). These 16 bytes will be overwritten by \`send_message\`.`,
			`/// For handshake messages:`,
			`/// Kindly use the message lengths listed in the test file under \`../tests/handshake.rs\`, where examples and notes are also provided.`,
			`/// _Also note that while \`is_transport\` is false the ciphertext will be included as a payload for handshake messages and thus will not offer the same guarantees offered by post-handshake messages._`,
			`pub fn send_message(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {`,
			`\tif in_out.len() < MAC_LENGTH || in_out.len() > MAX_MESSAGE {`,
			`\t\treturn Err(NoiseError::UnsupportedMessageLengthError);`,
			`\t}`,
		];
		let recvMessage = [
			`/// Takes a \`&mut [u8]\` received from the remote party as a parameter.`,
			`/// This method returns \`Ok(())\` upon successful decryption, and \`Err(NoiseError)\` otherwise.`,
			`/// _Note that for security reasons and for better performance, \`recv_message\` overwrites the bytes containing the ciphertext with the plaintext and clears the MAC from the last 16 bytes of the message, and other keys that might be encapsulated while performing a handshake._`,
			`/// For transport messages:`,
			`/// You should expect to find the plaintext in the same array you passed a reference of as a parameter. The last 16 bytes of this array will be zero bytes and can be safely ignored.`,
			`/// For handshake messages:`,
			`/// Kindly use the message lengths listed in the test file under \`../tests/handshake.rs\`, where examples and notes are also provided.`,
			`///`,
			`/// _Note that while \`is_transport\` is false the ciphertext will be included as a payload for handshake messages and thus will not offer the same guarantees offered by post-handshake messages._`,
			`pub fn recv_message(&mut self, in_out: &mut [u8]) -> Result<(), NoiseError> {`,
			`\tif in_out.len() < MAC_LENGTH || in_out.len() > MAX_MESSAGE {`,
			`\t\treturn Err(NoiseError::UnsupportedMessageLengthError);`,
			`\t}`,
		];
		for (let i = 0; i <= finalKex; i++) {
			let msgDirSend = (pattern.messages[i].dir === 'send');
			let sendTurnGuard = msgDirSend ? 'if !self.i { return Err(NoiseError::InvalidInputError); }' : 'if self.i { return Err(NoiseError::InvalidInputError); }';
			let recvTurnGuard = msgDirSend ? 'if self.i { return Err(NoiseError::InvalidInputError); }' : 'if !self.i { return Err(NoiseError::InvalidInputError); }';
			if (i < finalKex) {
				sendMessage = sendMessage.concat([
					`\t${i > 0 ? 'else ' : ''}if self.mc == ${i} {`,
					`\t\t${sendTurnGuard}`,
					`\t\tself.hs.write_message_${util.abc[i]}(in_out)?;`,
					`\t}`
				]);
				recvMessage = recvMessage.concat([
					`\t${i > 0 ? 'else ' : ''}if self.mc == ${i} {`,
					`\t\t${recvTurnGuard}`,
					`\t\tself.hs.read_message_${util.abc[i]}(in_out)?;`,
					`\t}`
				]);
			} else if (i === finalKex) {
				sendMessage = sendMessage.concat([
					`\t${i > 0 ? 'else ' : ''}if self.mc == ${i} {`,
					`\t\t${sendTurnGuard}`,
					`\t\tlet temp = self.hs.write_message_${util.abc[i]}(in_out)?;`,
					`\t\tself.h = temp.0;`,
					`\t\tself.is_transport = true;`,
					`\t\tself.cs1 = temp.1;`,
					`\t\tself.cs2 = ${isOneWayPattern ? 'CipherState::new()' : 'temp.2'};`,
					`\t\tself.hs.clear();`,
					`\t} else if self.i {`,
					`\t\tself.cs1.write_message_regular(in_out)?;`,
					`\t} else {`,
					`\t\tself.cs2.write_message_regular(in_out)?;`,
					`\t}`,
					`\tself.mc += 1;`,
					`\tOk(())`
				]);
				recvMessage = recvMessage.concat([
					`\t${i > 0 ? 'else ' : ''}if self.mc == ${i} {`,
					`\t\t${recvTurnGuard}`,
					`\t\tlet temp = self.hs.read_message_${util.abc[i]}(in_out)?;`,
					`\t\tself.h = temp.0;`,
					`\t\tself.is_transport = true;`,
					`\t\tself.cs1 = temp.1;`,
					`\t\tself.cs2 = ${isOneWayPattern ? 'CipherState::new()' : 'temp.2'};`,
					`\t\tself.hs.clear();`,
					`\t} else if self.i {`,
					`\t\tself.cs2.read_message_regular(in_out)?;`,
					`\t} else {`,
					`\t\tself.cs1.read_message_regular(in_out)?;`,
					`\t}`,
					`\tself.mc += 1;`,
					`\tOk(())`
				]);
			}
		}
		sendMessage = sendMessage.concat([
			`}`,
			``
		]);
		recvMessage = recvMessage.concat([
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
		let p = processFuns(workingPattern, isOneWayPattern).join('\n\t');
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
		NOISE2WASM.parse = parse;
	}
})();
