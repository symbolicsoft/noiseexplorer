const FS = require('fs');
const PATH = require('path');
const ARGV = require('minimist')(process.argv.slice(2));
const NOISEPARSER = require('./parser/noiseParser.js');
const NOISE2PV = require('./parser/noise2Pv.js');
const NOISE2GO = require('./parser/noise2Go.js');
const NOISE2RS = require('./parser/noise2Rs.js');
const NOISE2WASM = require('./parser/noise2Wasm.js');
const NOISE2GOTESTGEN = require('./testgen/noise2GoTestGen.js');
const NOISE2RSTESTGEN = require('./testgen/noise2RsTestGen.js');
const NOISE2WASMTESTGEN = require('./testgen/noise2WasmTestGen.js');
const NOISEREADER = require('./parser/noiseReader.js');
const VER = require('./versions.json');

const UTIL = {
	abc: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i']
};

const HELPTEXT = [
	`Noise Explorer version ${VER.major_engine}.${VER.minor_engine}.${VER.patch_engine} (specification revision 34)`,
	'Noise Explorer has three individual modes: generation, rendering and web interface.',
	'',
	'Generation:',
	'--generate=(json|pv|go|rs|wasm): Specify output format.',
	'--pattern=[file]: Specify input pattern file (required).',
	'--attacker=(active|passive): Specify ProVerif attacker type (default: active).',
	'',
	'Rendering:',
	'--render: Render results from ProVerif output files into HTML.',
	'--pattern=[file]: Specify input pattern file (required).',
	'--activeModel=[file]: Specify ProVerif active attacker model (required).',
	'--activeResults=[file]: Specify active results file for --render (required).',
	'--passiveResults=[file]: Specify passive results file for --render (required).',
	'',
	'Web interface:',
	'--web=(port): Make Noise Explorer\'s web interface available at http://localhost:(port) (default: 8000).',
	'',
	'Help:',
	'--help: View this help text.'
].join('\n');

if (ARGV.hasOwnProperty('help')) {
	console.log(HELPTEXT);
	process.exit(0);
}

if (
	(!ARGV.hasOwnProperty('generate') &&
		!ARGV.hasOwnProperty('render') &&
		!ARGV.hasOwnProperty('web')
	) ||
	(ARGV.hasOwnProperty('generate') && (
		ARGV.hasOwnProperty('render') ||
		ARGV.hasOwnProperty('web') ||
		typeof ARGV.pattern !== 'string' ||
		ARGV.hasOwnProperty('activeResults') ||
		ARGV.hasOwnProperty('passiveResults') ||
		ARGV.hasOwnProperty('activeModel') ||
		((/^(go|rs|wasm|json)$/).test(ARGV.generate) &&
			ARGV.hasOwnProperty('attacker')
		)
	)) ||
	(ARGV.hasOwnProperty('render') && (
		ARGV.hasOwnProperty('generate') ||
		ARGV.hasOwnProperty('web') ||
		typeof ARGV.pattern !== 'string' ||
		ARGV.hasOwnProperty('attacker') ||
		typeof ARGV.activeModel !== 'string' ||
		typeof ARGV.activeResults !== 'string' ||
		typeof ARGV.passiveResults !== 'string'
	)) ||
	(ARGV.hasOwnProperty('web') && (
		ARGV.hasOwnProperty('generate') ||
		ARGV.hasOwnProperty('render') ||
		ARGV.hasOwnProperty('pattern') ||
		ARGV.hasOwnProperty('attacker') ||
		ARGV.hasOwnProperty('activeModel') ||
		ARGV.hasOwnProperty('activeResults') ||
		ARGV.hasOwnProperty('passiveResults')
	))
) {
	console.log(HELPTEXT);
	process.exit(1);
}

const SRC_PATH = (...segments) => PATH.join(__dirname, ...segments);
const REPO_PATH = (...segments) => PATH.join(__dirname, '..', ...segments);

const READFILE = (path) => {
	let result = '';
	try {
		result += FS.readFileSync(path, 'utf8');
	} catch (err) {
		throw new Error(`[NoiseExplorer] Error: Could not read from input file ${path}.`);
	}
	return result;
};

const WRITEFILE = (path, data) => {
	try {
		FS.mkdirSync(PATH.dirname(path), { recursive: true });
		FS.writeFileSync(path, data);
		console.log(`[NoiseExplorer] Output written to ${path}.`);
	} catch (err) {
		throw new Error(`[NoiseExplorer] Error: Could not write to output file ${path}.`);
	}
	return true;
};

const PVRENDER = (pattern, parsedPv) => {
	let pv = [
		READFILE(SRC_PATH('pv', '0params.pv')),
		READFILE(SRC_PATH('pv', '1types.pv')),
		READFILE(SRC_PATH('pv', '2consts.pv')),
		READFILE(SRC_PATH('pv', '3utils.pv')),
		READFILE(SRC_PATH('pv', '4prims.pv')),
		READFILE(SRC_PATH('pv', '5state.pv')),
		READFILE(SRC_PATH('pv', '6channels.pv')),
		READFILE(SRC_PATH('pv', '7queries.pv')),
		READFILE(SRC_PATH('pv', '8processes.pv'))
	];
	pv[0] = pv[0].replace('(* $NOISE2PV_T$ *)', parsedPv.t);
	pv[1] = pv[1].replace('(* $NOISE2PV_S$ *)', parsedPv.s);
	pv[5] = pv[5].replace('(* $NOISE2PV_I$ *)', parsedPv.i);
	pv[5] = pv[5].replace('(* $NOISE2PV_W$ *)', parsedPv.w);
	pv[5] = pv[5].replace('(* $NOISE2PV_R$ *)', parsedPv.r);
	pv[7] = pv[7].replace('(* $NOISE2PV_E$ *)', parsedPv.e);
	pv[7] = pv[7].replace('(* $NOISE2PV_Q$ *)', parsedPv.q);
	pv[8] = pv[8].replace('(* $NOISE2PV_N$ *)', `(*\n${pattern}\n*)`);
	pv[8] = pv[8].replace('(* $NOISE2PV_G$ *)', parsedPv.g);
	pv[8] = pv[8].replace('(* $NOISE2PV_A$ *)', parsedPv.a);
	pv[8] = pv[8].replace('(* $NOISE2PV_B$ *)', parsedPv.b);
	pv[8] = pv[8].replace('(* $NOISE2PV_K$ *)', parsedPv.k);
	pv[8] = pv[8].replace('(* $NOISE2PV_P$ *)', parsedPv.p);
	return pv;
};

const GORENDER = (pattern, parsedGo) => {
	let go = [
		READFILE(SRC_PATH('go', '0params.go')),
		READFILE(SRC_PATH('go', '1types.go')),
		READFILE(SRC_PATH('go', '2consts.go')),
		READFILE(SRC_PATH('go', '3utils.go')),
		READFILE(SRC_PATH('go', '4prims.go')),
		READFILE(SRC_PATH('go', '5state.go')),
		READFILE(SRC_PATH('go', '6processes.go'))
	];
	go[0] = go[0].replace('/* $NOISE2GO_N$ */', `/*\n${pattern}\n*/`);
	go[0] = go[0].replace('/* $NOISE2GO_V$ */', `${VER.major_go}.${VER.minor_go}.${VER.patch_go}`);
	go[5] = go[5].replace('/* $NOISE2GO_I$ */', parsedGo.i);
	go[5] = go[5].replace('/* $NOISE2GO_W$ */', parsedGo.w);
	go[5] = go[5].replace('/* $NOISE2GO_R$ */', parsedGo.r);
	go[6] = go[6].replace('/* $NOISE2GO_P$ */', parsedGo.p);
	return go;
};

const RSRENDER = (pattern, json, parsedRs) => {
	let lowerName = json.name.toLowerCase();
	let rs = [
		READFILE(SRC_PATH('rs', '0params.rs')),
		READFILE(SRC_PATH('rs', '1types.rs')),
		READFILE(SRC_PATH('rs', '2consts.rs')),
		READFILE(SRC_PATH('rs', '3utils.rs')),
		READFILE(SRC_PATH('rs', '4prims.rs')),
		READFILE(SRC_PATH('rs', '5state.rs')),
		READFILE(SRC_PATH('rs', '6processes.rs')),
		READFILE(SRC_PATH('rs', '7error.rs')),
		READFILE(SRC_PATH('rs', '8macros.rs')),
		READFILE(SRC_PATH('rs', '9Cargo.toml'))
	];
	rs[0] = rs[0].replace('/* $NOISE2RS_N$ */', `/*\n${pattern}\n*/`);
	rs[1] = rs[1].replace(/\$NOISE2RS_N\$/g, lowerName);
	rs[5] = rs[5].replace('/* $NOISE2RS_I$ */', parsedRs.i);
	rs[5] = rs[5].replace('/* $NOISE2RS_W$ */', parsedRs.w);
	rs[5] = rs[5].replace('/* $NOISE2RS_R$ */', parsedRs.r);
	rs[6] = rs[6].replace('/* $NOISE2RS_P$ */', parsedRs.p);
	rs[9] = rs[9].replace(/\$NOISE2RS_N\$/g, lowerName);
	rs[9] = rs[9].replace(/\$NOISE2RS_V\$/g, `${VER.major_rust}.${VER.minor_rust}.${VER.patch_rust}`);
	return rs;
};

const WASMRENDER = (pattern, json, parsedWasm) => {
	let lowerName = json.name.toLowerCase();
	let wasm = [
		READFILE(SRC_PATH('wasm', '0params.rs')),
		READFILE(SRC_PATH('wasm', '1types.rs')),
		READFILE(SRC_PATH('wasm', '2consts.rs')),
		READFILE(SRC_PATH('wasm', '3utils.rs')),
		READFILE(SRC_PATH('wasm', '4prims.rs')),
		READFILE(SRC_PATH('wasm', '5state.rs')),
		READFILE(SRC_PATH('wasm', '6processes.rs')),
		READFILE(SRC_PATH('wasm', '7error.rs')),
		READFILE(SRC_PATH('wasm', '8macros.rs')),
		READFILE(SRC_PATH('wasm', '9Cargo.toml')),
		READFILE(SRC_PATH('wasm', '10Makefile.m')),
		READFILE(SRC_PATH('wasm', '11README.md'))
	];
	wasm[0] = wasm[0].replace('/* $NOISE2WASM_N$ */', `/*\n${pattern}\n*/`);
	wasm[1] = wasm[1].replace(/\$NOISE2WASM_N\$/g, lowerName);
	wasm[5] = wasm[5].replace('/* $NOISE2WASM_I$ */', parsedWasm.i);
	wasm[5] = wasm[5].replace('/* $NOISE2WASM_W$ */', parsedWasm.w);
	wasm[5] = wasm[5].replace('/* $NOISE2WASM_R$ */', parsedWasm.r);
	wasm[6] = wasm[6].replace('/* $NOISE2WASM_P$ */', parsedWasm.p);
	wasm[9] = wasm[9].replace(/\$NOISE2WASM_N\$/g, lowerName);
	wasm[9] = wasm[9].replace(/\$NOISE2WASM_V\$/g, `${VER.major_wasm}.${VER.minor_wasm}.${VER.patch_wasm}`);
	wasm[10] = wasm[10].replace(/\$NOISE2WASM_N\$/g, lowerName);
	wasm[11] = wasm[11].replace(/\$NOISE2WASM_N\$/g, lowerName);
	wasm[11] = wasm[11].replace(/\$NOISE2WASM_V\$/g, `${VER.major_wasm}.${VER.minor_wasm}.${VER.patch_wasm}`);
	return wasm;
};

if (ARGV.hasOwnProperty('generate')) {
	if (typeof ARGV.generate !== 'string' || !(/^(json|pv|go|rs|wasm)$/).test(ARGV.generate)) {
		throw new Error('[NoiseExplorer] Error: You must specify a valid generation output format.');
	}
	if (!ARGV.hasOwnProperty('attacker')) {
		ARGV.attacker = 'active';
	}
	if (typeof ARGV.attacker !== 'string' || !(/^(active|passive)$/).test(ARGV.attacker)) {
		throw new Error('[NoiseExplorer] Error: You must specify a valid attacker type.');
	}
}

if (
	ARGV.hasOwnProperty('generate') &&
	(ARGV.generate === 'json')
) {
	let pattern = READFILE(ARGV.pattern);
	let json = NOISEPARSER.parse(pattern);
	let output = JSON.stringify(json, null, 2);
	console.log(output);
	process.exit(0);
}

if (
	ARGV.hasOwnProperty('generate') &&
	(ARGV.generate === 'pv')
) {
	let passive = (ARGV.attacker === 'passive');
	let pattern = READFILE(ARGV.pattern);
	let json = NOISEPARSER.parse(pattern);
	let parsedPv = NOISE2PV.parse(json, passive);
	let output = PVRENDER(pattern, parsedPv);
	WRITEFILE(REPO_PATH('models', `${json.name}.noise.${passive? 'passive' : 'active'}.pv`), output.join('\n'));
	process.exit(0);
}

if (
	ARGV.hasOwnProperty('generate') &&
	(ARGV.generate === 'go')
) {
	let pattern = READFILE(ARGV.pattern);
	let json = NOISEPARSER.parse(pattern);
	let parsedGo = NOISE2GO.parse(json);
	let output = GORENDER(pattern, parsedGo);
	let testGen = NOISE2GOTESTGEN.generate(json, output.join('\n'));
	if (testGen) {
		WRITEFILE(REPO_PATH('implementations', 'go', 'tests', json.name, `${json.name}.noise.go`), testGen);
	} else {
		console.log(`[NoiseExplorer] Note: No Cacophony test vector found for ${json.name}; skipping Go test generation.`);
	}
	WRITEFILE(REPO_PATH('implementations', 'go', `${json.name}.noise.go`), output.join('\n'));
	process.exit(0);
}

if (
	ARGV.hasOwnProperty('generate') &&
	(ARGV.generate === 'rs')
) {
	let pattern = READFILE(ARGV.pattern);
	let json = NOISEPARSER.parse(pattern);
	let psk = '';
	json.messages.forEach((message) => {
		if (message.tokens.indexOf('psk') >= 0) {
			psk = ', Psk';
		}
	});
	let parsedRs = NOISE2RS.parse(json);
	let output = RSRENDER(pattern, json, parsedRs);
	let outDir = REPO_PATH('implementations', 'rs', json.name);

	WRITEFILE(PATH.join(outDir, 'src', 'lib.rs'), output[0]);
	WRITEFILE(PATH.join(outDir, 'src', 'types.rs'), output[1]);
	WRITEFILE(PATH.join(outDir, 'src', 'consts.rs'), output[2]);
	WRITEFILE(PATH.join(outDir, 'src', 'utils.rs'), output[3]);
	WRITEFILE(PATH.join(outDir, 'src', 'prims.rs'), output[4]);
	WRITEFILE(PATH.join(outDir, 'src', 'state.rs'), output[5]);
	WRITEFILE(PATH.join(outDir, 'src', 'noisesession.rs'), output[6]);
	WRITEFILE(PATH.join(outDir, 'src', 'error.rs'), output[7]);
	WRITEFILE(PATH.join(outDir, 'src', 'macros.rs'), output[8]);
	WRITEFILE(PATH.join(outDir, 'Cargo.toml'), output[9]);

	let testGen = NOISE2RSTESTGEN.generate(json, pattern);
	if (testGen) {
		let test = READFILE(SRC_PATH('rs', 'test.rs'))
			.replace('$NOISE2RS_S$', psk)
			.replace('$NOISE2RS_T$', testGen)
			.replace(/\$NOISE2RS_N\$/g, json.name.toLowerCase());
		WRITEFILE(PATH.join(outDir, 'tests', 'handshake.rs'), test);
	} else {
		console.log(`[NoiseExplorer] Note: No Cacophony test vector found for ${json.name}; skipping Rust test generation.`);
	}
	process.exit(0);
}

if (
	ARGV.hasOwnProperty('generate') &&
	(ARGV.generate === 'wasm')
) {
	let pattern = READFILE(ARGV.pattern);
	let json = NOISEPARSER.parse(pattern);
	let psk = '';
	json.messages.forEach((message) => {
		if (message.tokens.indexOf('psk') >= 0) {
			psk = ', Psk';
		}
	});
	let parsedWasm = NOISE2WASM.parse(json);
	let output = WASMRENDER(pattern, json, parsedWasm);
	let outDir = REPO_PATH('implementations', 'wasm', json.name);

	WRITEFILE(PATH.join(outDir, 'src', 'lib.rs'), output[0]);
	WRITEFILE(PATH.join(outDir, 'src', 'types.rs'), output[1]);
	WRITEFILE(PATH.join(outDir, 'src', 'consts.rs'), output[2]);
	WRITEFILE(PATH.join(outDir, 'src', 'utils.rs'), output[3]);
	WRITEFILE(PATH.join(outDir, 'src', 'prims.rs'), output[4]);
	WRITEFILE(PATH.join(outDir, 'src', 'state.rs'), output[5]);
	WRITEFILE(PATH.join(outDir, 'src', 'noisesession.rs'), output[6]);
	WRITEFILE(PATH.join(outDir, 'src', 'error.rs'), output[7]);
	WRITEFILE(PATH.join(outDir, 'src', 'macros.rs'), output[8]);
	WRITEFILE(PATH.join(outDir, 'Cargo.toml'), output[9]);
	WRITEFILE(PATH.join(outDir, 'Makefile'), output[10]);
	WRITEFILE(PATH.join(outDir, 'README.md'), output[11]);

	let testGen = NOISE2WASMTESTGEN.generate(json, pattern);
	if (testGen) {
		let test = READFILE(SRC_PATH('wasm', 'test.rs'))
			.replace('$NOISE2WASM_S$', psk)
			.replace('$NOISE2WASM_T$', testGen)
			.replace(/\$NOISE2WASM_N\$/g, json.name.toLowerCase());
		WRITEFILE(PATH.join(outDir, 'tests', 'handshake.rs'), test);
	} else {
		console.log(`[NoiseExplorer] Note: No Cacophony test vector found for ${json.name}; skipping Wasm test generation.`);
	}
	process.exit(0);
}

if (ARGV.hasOwnProperty('render')) {
	let pattern = READFILE(ARGV.pattern);
	let pvOutputActive = READFILE(ARGV.activeResults);
	let pvOutputPassive = READFILE(ARGV.passiveResults);
	let activeModel = READFILE(ARGV.activeModel);
	let json = NOISEPARSER.parse(pattern);
	let [readResultsActive, rawResultsActive] = NOISEREADER.read(pvOutputActive);
	let [readResultsPassive, rawResultsPassive] = NOISEREADER.read(pvOutputPassive);
	let html = NOISEREADER.render(
		json, readResultsActive, readResultsPassive,
		rawResultsActive, rawResultsPassive
	);
	let patternLines = pattern.replace(/\r\n?/g, '\n').split('\n').filter((line) => line.length > 0);
	let patternSplitS = `${JSON.stringify(patternLines)}.join('\\n')`;
	let output = READFILE(SRC_PATH('html', 'template.html'))
		.replace(/\$NOISERENDER_T\$/g, json.name)
		.replace(/\$NOISERENDER_H\$/g, html.svgHeight)
		.replace(/\$NOISERENDER_R\$/g, html.arrowSvg)
		.replace(/\$NOISERENDER_A\$/g, html.analysisTxt)
		.replace(/\$NOISERENDER_M\$/g, patternSplitS);
	let outDir = REPO_PATH('html', 'patterns', json.name);
	WRITEFILE(PATH.join(outDir, 'index.html'), output);
	json.messages.forEach((message, i) => {
		html = NOISEREADER.renderDetailed(
			activeModel, json, i, readResultsActive, readResultsPassive,
			rawResultsActive, rawResultsPassive
		);
		let detailOutput = READFILE(SRC_PATH('html', 'templateDetailed.html'))
			.replace(/\$NOISERENDER_T\$/g, json.name)
			.replace(/\$NOISERENDER_R\$/g, html.arrowSvg)
			.replace(/\$NOISERENDER_A\$/g, html.analysisTxt)
			.replace(/\$NOISERENDER_N\$/g, html.navHtml)
			.replace(/\$NOISERENDER_I\$/g, html.title);
		WRITEFILE(PATH.join(outDir, `${UTIL.abc[i].toUpperCase()}.html`), detailOutput);
	});
	process.exit(0);
}

if (ARGV.hasOwnProperty('web')) {
	let port = 8000;
	if (ARGV.web !== true) {
		port = parseInt(ARGV.web, 10);
		if (Number.isNaN(port) || String(port) !== String(ARGV.web).trim()) {
			throw new Error('[NoiseExplorer] Error: Invalid port for web interface.');
		}
	}
	if ((port < 1) || (port > 65535)) {
		throw new Error('[NoiseExplorer] Error: Invalid port for web interface.');
	}
	console.log(`[NoiseExplorer] Running Noise Explorer web interface on http://127.0.0.1:${port}.`);
	console.log(`[NoiseExplorer]`);
	console.log(`[NoiseExplorer] WARNING: Noise Explorer's web interface is meant for internal use only.`);
	console.log(`[NoiseExplorer]          It is not recommended to expose it to the global Internet.`);
	const HTTP = require('http');
	const MIME_TYPES = {
		'.html': 'text/html; charset=utf-8',
		'.css': 'text/css; charset=utf-8',
		'.js': 'application/javascript; charset=utf-8',
		'.json': 'application/json; charset=utf-8',
		'.svg': 'image/svg+xml',
		'.png': 'image/png',
		'.woff2': 'font/woff2',
		'.pv': 'text/plain; charset=utf-8',
		'.go': 'text/plain; charset=utf-8',
		'.rs': 'text/plain; charset=utf-8',
		'.toml': 'text/plain; charset=utf-8',
		'.md': 'text/markdown; charset=utf-8',
		'.m': 'text/plain; charset=utf-8',
		'.txt': 'text/plain; charset=utf-8'
	};
	const htmlRoot = FS.realpathSync(REPO_PATH('html'));
	const allowedRealRoots = [
		htmlRoot,
		FS.realpathSync(SRC_PATH('go')),
		FS.realpathSync(SRC_PATH('pv')),
		FS.realpathSync(SRC_PATH('rs')),
		FS.realpathSync(SRC_PATH('wasm')),
		FS.realpathSync(SRC_PATH('parser')),
		FS.realpathSync(SRC_PATH('versions.json'))
	];
	const isWithin = (target, root) => {
		return target === root || target.startsWith(root + PATH.sep);
	};
	HTTP.createServer((req, res) => {
		try {
			if (req.method !== 'GET' && req.method !== 'HEAD') {
				res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
				res.end('Method Not Allowed');
				return;
			}
			let parsedUrl = new URL(req.url, 'http://localhost');
			let decodedPath;
			try {
				decodedPath = decodeURIComponent(parsedUrl.pathname);
			} catch (e) {
				res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
				res.end('Bad Request');
				return;
			}
			if (decodedPath.includes('\0') || decodedPath.includes('\\')) {
				res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
				res.end('Bad Request');
				return;
			}
			let fsPath = PATH.resolve(htmlRoot, '.' + decodedPath);
			if (!isWithin(fsPath, htmlRoot)) {
				res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
				res.end('Forbidden');
				return;
			}
			FS.stat(fsPath, (statErr, stats) => {
				if (statErr) {
					res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
					res.end('Not Found');
					return;
				}
				if (stats.isDirectory() && !decodedPath.endsWith('/')) {
					res.writeHead(301, { 'Location': `${decodedPath}/${parsedUrl.search}` });
					res.end();
					return;
				}
				let targetPath = stats.isDirectory() ? PATH.join(fsPath, 'index.html') : fsPath;
				FS.realpath(targetPath, (realErr, realTarget) => {
					if (realErr) {
						res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
						res.end('Not Found');
						return;
					}
					if (!allowedRealRoots.some((root) => isWithin(realTarget, root))) {
						res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
						res.end('Forbidden');
						return;
					}
					let ext = PATH.extname(realTarget).toLowerCase();
					let contentType = MIME_TYPES[ext] || 'application/octet-stream';
					let fileStream = FS.createReadStream(realTarget);
					fileStream.on('open', () => {
						res.writeHead(200, {
							'Content-Type': contentType,
							'X-Content-Type-Options': 'nosniff'
						});
						if (req.method === 'HEAD') {
							fileStream.destroy();
							res.end();
						} else {
							fileStream.pipe(res);
						}
					});
					fileStream.on('error', () => {
						if (!res.headersSent) {
							res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
							res.end('Not Found');
						} else {
							res.destroy();
						}
					});
				});
			});
		} catch (e) {
			if (!res.headersSent) {
				res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
				res.end('Internal Server Error');
			}
		}
	}).listen(port, '127.0.0.1');
}
