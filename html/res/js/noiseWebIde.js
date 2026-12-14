let genReady = {
	pv: {
		active: false,
		passive: false
	},
	go: false,
	rs: false,
	wasm: false
};

let blobUrls = {
	pvActiveLink: null,
	pvPassiveLink: null,
	goLink: null,
	rsLink: null,
	wasmLink: null
};

let $ = (id) => { return document.getElementById(id); };

let setBlobHref = (aId, blob) => {
	if (blobUrls[aId]) {
		window.URL.revokeObjectURL(blobUrls[aId]);
	}
	let url = window.URL.createObjectURL(blob);
	blobUrls[aId] = url;
	$(aId).href = url;
};

let clearBlobHref = (aId) => {
	if (blobUrls[aId]) {
		window.URL.revokeObjectURL(blobUrls[aId]);
		blobUrls[aId] = null;
	}
	$(aId).href = '#';
};

let getArrows = (parsedPattern) => {
	return NOISEREADER.render(
		parsedPattern, [], [], [], []
	);
};

let pvRender = (patternInput, parsedPattern, passive, pv, cb) => {
	let parsedPv = NOISE2PV.parse(parsedPattern, passive);
	pv[0] = pv[0].replace('(* $NOISE2PV_T$ *)', parsedPv.t);
	pv[1] = pv[1].replace('(* $NOISE2PV_S$ *)', parsedPv.s);
	pv[5] = pv[5].replace('(* $NOISE2PV_I$ *)', parsedPv.i);
	pv[5] = pv[5].replace('(* $NOISE2PV_W$ *)', parsedPv.w);
	pv[5] = pv[5].replace('(* $NOISE2PV_R$ *)', parsedPv.r);
	pv[7] = pv[7].replace('(* $NOISE2PV_E$ *)', parsedPv.e);
	pv[7] = pv[7].replace('(* $NOISE2PV_Q$ *)', parsedPv.q);
	pv[8] = pv[8].replace('(* $NOISE2PV_N$ *)', `(*\n${patternInput}\n*)`);
	pv[8] = pv[8].replace('(* $NOISE2PV_G$ *)', parsedPv.g);
	pv[8] = pv[8].replace('(* $NOISE2PV_A$ *)', parsedPv.a);
	pv[8] = pv[8].replace('(* $NOISE2PV_B$ *)', parsedPv.b);
	pv[8] = pv[8].replace('(* $NOISE2PV_K$ *)', parsedPv.k);
	pv[8] = pv[8].replace('(* $NOISE2PV_P$ *)', parsedPv.p);
	cb(pv.join('\n'));
};

let RES_BASE = (() => {
	let scripts = document.getElementsByTagName('script');
	for (let i = scripts.length - 1; i >= 0; i--) {
		let src = scripts[i].getAttribute('src') || '';
		let idx = src.indexOf('js/noiseWebIde.js');
		if (idx >= 0) {
			return src.slice(0, idx).replace(/\/$/, '');
		}
	}
	return '/res';
})();

let handleFetchError = (err) => {
	console.error('[NoiseExplorer]', err);
	let status = $('patternInputParseStatus');
	if (status) {
		status.innerText = 'could not load template files. please try again.';
		status.classList.add('parseInvalid');
	}
};

let goRender = (patternInput, parsedPattern, go, cb) => {
	let parsedGo = NOISE2GO.parse(parsedPattern);
	fetch(`${RES_BASE}/js/versions.json`).then((response) => {
		if (!response.ok) {
			throw new Error('HTTP error ' + response.status);
		}
		return response.json();
	}).then((json) => {
		go[0] = go[0].replace('/* $NOISE2GO_N$ */', `/*\n${patternInput}\n*/`);
		go[0] = go[0].replace('/* $NOISE2GO_V$ */', `${json.major_go}.${json.minor_go}.${json.patch_go}`);
		go[5] = go[5].replace('/* $NOISE2GO_I$ */', parsedGo.i);
		go[5] = go[5].replace('/* $NOISE2GO_W$ */', parsedGo.w);
		go[5] = go[5].replace('/* $NOISE2GO_R$ */', parsedGo.r);
		go[6] = go[6].replace('/* $NOISE2GO_P$ */', parsedGo.p);
		cb(go);
	}).catch(handleFetchError);
};

let rsRender = (patternInput, parsedPattern, rs, cb) => {
	let parsedRs = NOISE2RS.parse(parsedPattern);
	fetch(`${RES_BASE}/js/versions.json`).then((response) => {
		if (!response.ok) {
			throw new Error('HTTP error ' + response.status);
		}
		return response.json();
	}).then((json) => {
		let lowerName = parsedPattern.name.toLowerCase();
		rs[0] = rs[0].replace('/* $NOISE2RS_N$ */', `/*\n${patternInput}\n*/`);
		rs[1] = rs[1].replace(/\$NOISE2RS_N\$/g, lowerName);
		rs[5] = rs[5].replace('/* $NOISE2RS_I$ */', parsedRs.i);
		rs[5] = rs[5].replace('/* $NOISE2RS_W$ */', parsedRs.w);
		rs[5] = rs[5].replace('/* $NOISE2RS_R$ */', parsedRs.r);
		rs[6] = rs[6].replace('/* $NOISE2RS_P$ */', parsedRs.p);
		rs[9] = rs[9].replace(/\$NOISE2RS_N\$/g, lowerName);
		rs[9] = rs[9].replace(/\$NOISE2RS_V\$/g, `${json.major_rust}.${json.minor_rust}.${json.patch_rust}`);
		cb(rs);
	}).catch(handleFetchError);
};

let wasmRender = (patternInput, parsedPattern, wasm, cb) => {
	let parsedWasm = NOISE2WASM.parse(parsedPattern);
	fetch(`${RES_BASE}/js/versions.json`).then((response) => {
		if (!response.ok) {
			throw new Error('HTTP error ' + response.status);
		}
		return response.json();
	}).then((json) => {
		let lowerName = parsedPattern.name.toLowerCase();
		wasm[0] = wasm[0].replace('/* $NOISE2WASM_N$ */', `/*\n${patternInput}\n*/`);
		wasm[1] = wasm[1].replace(/\$NOISE2WASM_N\$/g, lowerName);
		wasm[5] = wasm[5].replace('/* $NOISE2WASM_I$ */', parsedWasm.i);
		wasm[5] = wasm[5].replace('/* $NOISE2WASM_W$ */', parsedWasm.w);
		wasm[5] = wasm[5].replace('/* $NOISE2WASM_R$ */', parsedWasm.r);
		wasm[6] = wasm[6].replace('/* $NOISE2WASM_P$ */', parsedWasm.p);
		wasm[9] = wasm[9].replace(/\$NOISE2WASM_N\$/g, lowerName);
		wasm[9] = wasm[9].replace(/\$NOISE2WASM_V\$/g, `${json.major_wasm}.${json.minor_wasm}.${json.patch_wasm}`);
		wasm[10] = wasm[10].replace(/\$NOISE2WASM_N\$/g, lowerName);
		wasm[11] = wasm[11].replace(/\$NOISE2WASM_N\$/g, lowerName);
		wasm[11] = wasm[11].replace(/\$NOISE2WASM_V\$/g, `${json.major_wasm}.${json.minor_wasm}.${json.patch_wasm}`);
		cb(wasm);
	}).catch(handleFetchError);
};

let fetchTemplates = (urls, cb) => {
	Promise.all(
		urls.map((url) => fetch(url).then((response) => {
			if (!response.ok) {
				throw new Error('HTTP error ' + response.status + ' for ' + url);
			}
			return response.text();
		}))
	).then(cb).catch(handleFetchError);
};

let getPv = (patternInput, parsedPattern, passive, cb) => {
	let pvTemplates = [
		'0params',
		'1types',
		'2consts',
		'3utils',
		'4prims',
		'5state',
		'6channels',
		'7queries',
		'8processes'
	];
	fetchTemplates(
		pvTemplates.map((t) => `${RES_BASE}/pv/${t}.pv`),
		(pv) => pvRender(patternInput, parsedPattern, passive, pv, cb)
	);
};

let getGo = (patternInput, parsedPattern, cb) => {
	let goTemplates = [
		'0params',
		'1types',
		'2consts',
		'3utils',
		'4prims',
		'5state',
		'6processes'
	];
	fetchTemplates(
		goTemplates.map((t) => `${RES_BASE}/go/${t}.go`),
		(go) => goRender(patternInput, parsedPattern, go, cb)
	);
};

let getRs = (patternInput, parsedPattern, cb) => {
	let rsTemplates = [
		'0params.rs',
		'1types.rs',
		'2consts.rs',
		'3utils.rs',
		'4prims.rs',
		'5state.rs',
		'6processes.rs',
		'7error.rs',
		'8macros.rs',
		'9Cargo.toml'
	];
	fetchTemplates(
		rsTemplates.map((t) => `${RES_BASE}/rs/${t}`),
		(rs) => rsRender(patternInput, parsedPattern, rs, cb)
	);
};

let getWasm = (patternInput, parsedPattern, cb) => {
	let wasmTemplates = [
		'0params.rs',
		'1types.rs',
		'2consts.rs',
		'3utils.rs',
		'4prims.rs',
		'5state.rs',
		'6processes.rs',
		'7error.rs',
		'8macros.rs',
		'9Cargo.toml',
		'10Makefile.m',
		'11README.md'
	];
	fetchTemplates(
		wasmTemplates.map((t) => `${RES_BASE}/wasm/${t}`),
		(wasm) => wasmRender(patternInput, parsedPattern, wasm, cb)
	);
};

let processPatternInput = (patternInput) => {
	let parsedPattern = {};
	genReady.pv.active = false;
	genReady.pv.passive = false;
	genReady.go = false;
	genReady.rs = false;
	genReady.wasm = false;
	clearBlobHref('pvActiveLink');
	clearBlobHref('pvPassiveLink');
	clearBlobHref('goLink');
	clearBlobHref('rsLink');
	clearBlobHref('wasmLink');
	try {
		parsedPattern = NOISEPARSER.parse(patternInput);
	} catch (e) {
		$('patternInputParseStatus').innerText = e.toString().toLowerCase();
		$('patternInput').classList.add('parseInvalid');
		$('patternInputParseStatus').classList.add('parseInvalid');
		$('pvActiveLink').classList.add('parseInvalid');
		$('pvPassiveLink').classList.add('parseInvalid');
		$('goLink').classList.add('parseInvalid');
		$('rsLink').classList.add('parseInvalid');
		$('wasmLink').classList.add('parseInvalid');
		return false;
	}
	let renderData = getArrows(parsedPattern);
	$('patternInputParseStatus').innerText = 'parsing completed successfully.';
	$('patternInput').classList.remove('parseInvalid');
	$('patternInputParseStatus').classList.remove('parseInvalid');
	$('pvActiveLink').classList.remove('parseInvalid');
	$('pvPassiveLink').classList.remove('parseInvalid');
	$('goLink').classList.remove('parseInvalid');
	$('rsLink').classList.remove('parseInvalid');
	$('wasmLink').classList.remove('parseInvalid');
	$('patternName').innerText = parsedPattern.name;
	$('patternArrows').setAttribute('viewBox', `0 0 252 ${renderData.svgHeight}`);
	$('patternArrows').innerHTML = renderData.arrowSvg;
	return true;
};

let processPatternKeyUp = (key) => {
	if (key === 'Enter') {
		let el = $('patternInput');
		let start = el.selectionStart;
		let end = el.selectionEnd;
		el.value = el.value.slice(0, start) + '  ' + el.value.slice(end);
		el.selectionStart = el.selectionEnd = start + 2;
		processPatternInput(el.value);
	}
};

let pvGen = (patternInput, attacker, aId, autoClick) => {
	let parsedPattern = {};
	let passive = /^passive$/.test(attacker);
	if (genReady.pv[attacker]) {
		return true;
	}
	try {
		parsedPattern = NOISEPARSER.parse(patternInput);
	} catch (e) {
		alert('Please first ensure that your Noise pattern is valid.');
		return false;
	}
	getPv(patternInput, parsedPattern, passive, (pv) => {
		genReady.pv[attacker] = true;
		setBlobHref(aId, new Blob([pv], { type: 'text/plain' }));
		$(aId).download = `${parsedPattern.name}.noise.${attacker}.pv`;
		if (autoClick) {
			$(aId).click();
		}
	});
	return false;
};

let goGen = (patternInput, aId, autoClick) => {
	let parsedPattern = {};
	if (genReady.go) {
		return true;
	}
	try {
		parsedPattern = NOISEPARSER.parse(patternInput);
	} catch (e) {
		alert('Please first ensure that your Noise pattern is valid.');
		return false;
	}
	getGo(patternInput, parsedPattern, (go) => {
		genReady.go = true;
		setBlobHref(aId, new Blob([go.join('\n')], { type: 'text/plain' }));
		$(aId).download = `${parsedPattern.name}.noise.go`;
		if (autoClick) {
			$(aId).click();
		}
	});
	return false;
};

let rsGen = (patternInput, aId, autoClick) => {
	let parsedPattern = {};
	if (genReady.rs) {
		return true;
	}
	try {
		parsedPattern = NOISEPARSER.parse(patternInput);
	} catch (e) {
		alert('Please first ensure that your Noise pattern is valid.');
		return false;
	}
	getRs(patternInput, parsedPattern, (rs) => {
		let zip = new JSZip();
		let src = zip.folder('src');
		src.file('lib.rs', rs[0]);
		src.file('types.rs', rs[1]);
		src.file('consts.rs', rs[2]);
		src.file('utils.rs', rs[3]);
		src.file('prims.rs', rs[4]);
		src.file('state.rs', rs[5]);
		src.file('noisesession.rs', rs[6]);
		src.file('error.rs', rs[7]);
		src.file('macros.rs', rs[8]);
		zip.file('Cargo.toml', rs[9]);
		zip.generateAsync({
			type: 'blob'
		}).then((blob) => {
			genReady.rs = true;
			setBlobHref(aId, blob);
			$(aId).download = `${parsedPattern.name}.noise.rs.zip`;
			if (autoClick) {
				$(aId).click();
			}
		});
	});
	return false;
};

let wasmGen = (patternInput, aId, autoClick) => {
	let parsedPattern = {};
	if (genReady.wasm) {
		return true;
	}
	try {
		parsedPattern = NOISEPARSER.parse(patternInput);
	} catch (e) {
		alert('Please first ensure that your Noise pattern is valid.');
		return false;
	}
	getWasm(patternInput, parsedPattern, (wasm) => {
		let zip = new JSZip();
		let src = zip.folder('src');
		src.file('lib.rs', wasm[0]);
		src.file('types.rs', wasm[1]);
		src.file('consts.rs', wasm[2]);
		src.file('utils.rs', wasm[3]);
		src.file('prims.rs', wasm[4]);
		src.file('state.rs', wasm[5]);
		src.file('noisesession.rs', wasm[6]);
		src.file('error.rs', wasm[7]);
		src.file('macros.rs', wasm[8]);
		zip.file('Cargo.toml', wasm[9]);
		zip.file('Makefile', wasm[10]);
		zip.file('README.md', wasm[11]);
		zip.generateAsync({
			type: 'blob'
		}).then((blob) => {
			genReady.wasm = true;
			setBlobHref(aId, blob);
			$(aId).download = `${parsedPattern.name}.noise.wasm.zip`;
			if (autoClick) {
				$(aId).click();
			}
		});
	});
	return false;
};
