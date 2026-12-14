#!/usr/bin/env node
'use strict';

const cp = require('child_process');
const fs = require('fs');
const path = require('path');

const SRC_DIR = path.resolve(__dirname, '..');
const ROOT_DIR = path.resolve(SRC_DIR, '..');
const VERSIONS_PATH = path.join(SRC_DIR, 'versions.json');
const PACKAGE_JSON_PATH = path.join(SRC_DIR, 'package.json');
const PACKAGE_LOCK_PATH = path.join(SRC_DIR, 'package-lock.json');
const RS_CARGO_PATH = path.join(ROOT_DIR, 'implementations', 'rs', 'Cargo.toml');
const README_PATH = path.join(ROOT_DIR, 'README.md');
const CMD_HTML_PATH = path.join(ROOT_DIR, 'html', 'cmd', 'index.html');

const VERSION_SCOPES = ['engine', 'go', 'rust', 'wasm', 'pv', 'codegen', 'testgen', 'web'];
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const HELP = `Usage: node src/util/release.js <version|major|minor|patch> [options]
       make -C src release VERSION=<version|major|minor|patch>

Unified Noise Explorer release script. Updates version metadata across the
entire repository, regenerates the parser, ProVerif models, Go/Rust/Wasm
implementations, and website HTML, runs verification checks, and cleans
temporary build artifacts.

Arguments:
  <version>        Explicit semver (e.g. 1.0.8, 1.1.0, 2.0.0) or bump keyword:
                   major | minor | patch (relative to src/versions.json)

Options:
  --dry-run        Print planned actions without modifying any files
  --skip-tests     Skip Go, Rust, Wasm, and ProVerif parse verification
  --commit         Stage all release changes and commit as "Release v<version>"
  --tag            Create annotated git tag v<version> (implies --commit)
  -h, --help       Show this help message
`;

function fail(msg) {
	console.error(`[NoiseExplorer] Error: ${msg}`);
	process.exit(1);
}

function log(msg) {
	console.log(`[NoiseExplorer] ${msg}`);
}

function parseArgs(argv) {
	const opts = {
		target: null,
		dryRun: false,
		skipTests: false,
		commit: false,
		tag: false,
		help: false
	};
	for (const arg of argv) {
		if (arg === '-h' || arg === '--help') {
			opts.help = true;
		} else if (arg === '--dry-run') {
			opts.dryRun = true;
		} else if (arg === '--skip-tests') {
			opts.skipTests = true;
		} else if (arg === '--commit') {
			opts.commit = true;
		} else if (arg === '--tag') {
			opts.tag = true;
			opts.commit = true;
		} else if (arg.startsWith('-')) {
			fail(`Unknown option: ${arg}\n\n${HELP}`);
		} else if (!opts.target) {
			opts.target = arg;
		} else {
			fail(`Unexpected extra argument: ${arg}\n\n${HELP}`);
		}
	}
	return opts;
}

function resolveVersion(target, current) {
	let major = current.major_engine;
	let minor = current.minor_engine;
	let patch = current.patch_engine;

	if (target === 'major') {
		major += 1;
		minor = 0;
		patch = 0;
	} else if (target === 'minor') {
		minor += 1;
		patch = 0;
	} else if (target === 'patch') {
		patch += 1;
	} else {
		const m = SEMVER_RE.exec(target);
		if (!m) {
			fail(`Invalid version "${target}". Expected X.Y.Z or major|minor|patch.`);
		}
		major = parseInt(m[1], 10);
		minor = parseInt(m[2], 10);
		patch = parseInt(m[3], 10);
	}
	return { major, minor, patch, str: `${major}.${minor}.${patch}` };
}

function run(cmd, args, options = {}) {
	const label = [cmd, ...args].join(' ');
	log(`Running: ${label}`);
	const res = cp.spawnSync(cmd, args, {
		cwd: options.cwd || ROOT_DIR,
		env: options.env || process.env,
		stdio: options.capture ? 'pipe' : 'inherit',
		encoding: 'utf8'
	});
	if (res.error) {
		fail(`Failed to execute "${label}": ${res.error.message}`);
	}
	if (res.status !== 0) {
		if (options.capture && res.stderr) {
			process.stderr.write(res.stderr);
		}
		if (options.capture && res.stdout) {
			process.stdout.write(res.stdout);
		}
		fail(`Command failed with exit code ${res.status}: ${label}`);
	}
	return res;
}

function hasCommand(name) {
	const res = cp.spawnSync('which', [name], { stdio: 'ignore' });
	return res.status === 0;
}

function replaceOrFail(filePath, regex, replacement, description) {
	const original = fs.readFileSync(filePath, 'utf8');
	if (!regex.test(original)) {
		fail(`Could not find expected ${description} in ${path.relative(ROOT_DIR, filePath)}`);
	}
	const updated = original.replace(regex, replacement);
	fs.writeFileSync(filePath, updated, 'utf8');
}

function updateVersionFiles(next, dryRun) {
	const files = [
		'src/versions.json',
		'src/package.json',
		...(fs.existsSync(PACKAGE_LOCK_PATH) ? ['src/package-lock.json'] : []),
		'implementations/rs/Cargo.toml',
		'README.md',
		'html/cmd/index.html'
	];

	if (dryRun) {
		log(`[dry-run] Would update version to ${next.str} in:`);
		files.forEach((f) => console.log(`  - ${f}`));
		return;
	}

	// 1. src/versions.json (source of truth; symlinked into html/res/js/versions.json)
	const ver = JSON.parse(fs.readFileSync(VERSIONS_PATH, 'utf8'));
	for (const scope of VERSION_SCOPES) {
		ver[`major_${scope}`] = next.major;
		ver[`minor_${scope}`] = next.minor;
		ver[`patch_${scope}`] = next.patch;
	}
	fs.writeFileSync(VERSIONS_PATH, `${JSON.stringify(ver, null, '\t')}\n`, 'utf8');

	// 2. src/package.json
	const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, 'utf8'));
	pkg.version = next.str;
	fs.writeFileSync(PACKAGE_JSON_PATH, `${JSON.stringify(pkg, null, '\t')}\n`, 'utf8');

	// 3. src/package-lock.json (if present)
	if (fs.existsSync(PACKAGE_LOCK_PATH)) {
		const lock = JSON.parse(fs.readFileSync(PACKAGE_LOCK_PATH, 'utf8'));
		lock.version = next.str;
		if (lock.packages && lock.packages['']) {
			lock.packages[''].version = next.str;
		}
		fs.writeFileSync(PACKAGE_LOCK_PATH, `${JSON.stringify(lock, null, '\t')}\n`, 'utf8');
	}

	// 4. implementations/rs/Cargo.toml (workspace root + all 59 pattern crate deps)
	replaceOrFail(
		RS_CARGO_PATH,
		/version = "\d+\.\d+\.\d+"/g,
		`version = "${next.str}"`,
		'Rust workspace Cargo.toml version fields'
	);

	// 5. README.md (header + --help example)
	replaceOrFail(
		README_PATH,
		/^## Version \d+\.\d+\.\d+, based on Noise Protocol Revision 34\.$/m,
		`## Version ${next.str}, based on Noise Protocol Revision 34.`,
		'README.md version heading'
	);
	replaceOrFail(
		README_PATH,
		/Noise Explorer version \d+\.\d+\.\d+ \(specification revision 34\)/g,
		`Noise Explorer version ${next.str} (specification revision 34)`,
		'README.md --help version line'
	);

	// 6. html/cmd/index.html (--help example on website)
	replaceOrFail(
		CMD_HTML_PATH,
		/Noise Explorer version \d+\.\d+\.\d+ \(specification revision 34\)/g,
		`Noise Explorer version ${next.str} (specification revision 34)`,
		'html/cmd/index.html --help version line'
	);

	log(`Updated version metadata to ${next.str} in ${files.length} files.`);
}

function verifyVersionConsistency(expectedStr) {
	const helpOut = run(process.execPath, [path.join(SRC_DIR, 'noiseExplorer.js'), '--help'], {
		capture: true
	}).stdout;
	if (!helpOut.includes(`Noise Explorer version ${expectedStr} (`)) {
		fail(`CLI --help output did not report version ${expectedStr}`);
	}

	// Check generated Go, Rust, and Wasm manifests/headers stamped with expectedStr
	const sampleGo = fs.readFileSync(path.join(ROOT_DIR, 'implementations', 'go', 'XX.noise.go'), 'utf8');
	if (!sampleGo.includes(`Implementation Version: ${expectedStr}`)) {
		fail(`Generated Go implementation does not contain version ${expectedStr}`);
	}
	const sampleRsCargo = fs.readFileSync(path.join(ROOT_DIR, 'implementations', 'rs', 'XX', 'Cargo.toml'), 'utf8');
	if (!sampleRsCargo.includes(`version = "${expectedStr}"`)) {
		fail(`Generated Rust Cargo.toml does not contain version ${expectedStr}`);
	}
	const sampleWasmCargo = fs.readFileSync(path.join(ROOT_DIR, 'implementations', 'wasm', 'XX', 'Cargo.toml'), 'utf8');
	if (!sampleWasmCargo.includes(`version = "${expectedStr}"`)) {
		fail(`Generated Wasm Cargo.toml does not contain version ${expectedStr}`);
	}
	const sampleWasmReadme = fs.readFileSync(path.join(ROOT_DIR, 'implementations', 'wasm', 'XX', 'README.md'), 'utf8');
	if (!sampleWasmReadme.includes(`(v${expectedStr})`)) {
		fail(`Generated Wasm README.md does not contain version ${expectedStr}`);
	}

	// Verify parser parses all 59 patterns cleanly
	const parser = require(path.join(SRC_DIR, 'parser', 'noiseParser.js'));
	const patternFiles = fs.readdirSync(path.join(ROOT_DIR, 'patterns')).filter((f) => f.endsWith('.noise'));
	for (const file of patternFiles) {
		const src = fs.readFileSync(path.join(ROOT_DIR, 'patterns', file), 'utf8');
		parser.parse(src);
	}
	log(`Verified version ${expectedStr} consistency and parsed all ${patternFiles.length} patterns.`);
}

function runChecks() {
	// 1. ProVerif -parse-only (if proverif is available)
	if (process.env.PROVERIF || hasCommand('proverif')) {
		run('bash', [path.join(SRC_DIR, 'util', 'verify.sh'), '--parse-only']);
	} else {
		log('Note: proverif not found on PATH; skipping ProVerif -parse-only check.');
	}

	// 2. Go vet + all 59 Cacophony vector tests (single temporary module)
	const goTestsDir = path.join(ROOT_DIR, 'implementations', 'go', 'tests');
	try {
		if (!fs.existsSync(path.join(goTestsDir, 'go.mod'))) {
			run('go', ['mod', 'init', 'noiseexplorertests'], { cwd: goTestsDir, capture: true });
		}
		run('go', ['mod', 'tidy'], { cwd: goTestsDir, capture: true });
		run('go', ['vet', './...'], { cwd: goTestsDir });
		const dirs = fs.readdirSync(goTestsDir, { withFileTypes: true })
			.filter((d) => d.isDirectory())
			.map((d) => d.name)
			.sort();
		for (const name of dirs) {
			run('go', ['run', path.join(name, `${name}.noise.go`)], { cwd: goTestsDir, capture: true });
		}
		log(`Go vet and all ${dirs.length} Cacophony test vectors passed.`);
	} finally {
		fs.rmSync(path.join(goTestsDir, 'go.mod'), { force: true });
		fs.rmSync(path.join(goTestsDir, 'go.sum'), { force: true });
	}

	// 3. Rust clippy + cargo test --all
	const rsDir = path.join(ROOT_DIR, 'implementations', 'rs');
	run('cargo', ['clippy', '--all-targets', '--', '-D', 'warnings'], { cwd: rsDir });
	run('cargo', ['test', '--all'], { cwd: rsDir });
	log('Rust clippy and all 59 workspace crate tests passed.');

	// 4. Wasm clippy + unit tests on representative patterns
	const wasmEnv = Object.assign({}, process.env, {
		CARGO_TARGET_DIR: path.join(ROOT_DIR, 'implementations', 'wasm', 'target')
	});
	for (const name of ['XX', 'N', 'NNpsk0', 'IKpsk2']) {
		const crateDir = path.join(ROOT_DIR, 'implementations', 'wasm', name);
		run('cargo', ['clippy', '--all-targets', '--', '-D', 'warnings'], { cwd: crateDir, env: wasmEnv });
		run('cargo', ['test', '--lib'], { cwd: crateDir, env: wasmEnv });
	}
	log('Wasm clippy and unit tests passed.');
}

function main() {
	const opts = parseArgs(process.argv.slice(2));
	if (opts.help || !opts.target) {
		console.log(HELP);
		process.exit(opts.help ? 0 : 1);
	}

	const currentVer = JSON.parse(fs.readFileSync(VERSIONS_PATH, 'utf8'));
	const prevStr = `${currentVer.major_engine}.${currentVer.minor_engine}.${currentVer.patch_engine}`;
	const next = resolveVersion(opts.target, currentVer);

	log(`Preparing Noise Explorer release: v${prevStr} -> v${next.str}${opts.dryRun ? ' (dry-run)' : ''}`);

	if (opts.tag && !opts.dryRun) {
		const existing = cp.spawnSync('git', ['rev-parse', '-q', '--verify', `refs/tags/v${next.str}`], {
			cwd: ROOT_DIR,
			stdio: 'ignore'
		});
		if (existing.status === 0) {
			fail(`Git tag v${next.str} already exists.`);
		}
	}

	// Ensure pegjs dependency exists
	if (!fs.existsSync(path.join(SRC_DIR, 'node_modules', '.bin', 'pegjs'))) {
		if (opts.dryRun) {
			log('[dry-run] Would run: make -C src dependencies');
		} else {
			run('make', ['-C', 'src', 'dependencies']);
		}
	}

	// 1. Update version numbers everywhere
	updateVersionFiles(next, opts.dryRun);

	// 2. Regenerate parser, models, Go/Rust/Wasm implementations, and HTML
	if (opts.dryRun) {
		log('[dry-run] Would run: make -C src parser models implementations html');
		if (!opts.skipTests) {
			log('[dry-run] Would run: version consistency checks, ProVerif -parse-only, Go vet/tests, Rust clippy/tests, Wasm clippy/tests');
		}
		log('[dry-run] Would run: make -C src clean');
		if (opts.commit) {
			log(`[dry-run] Would stage and commit as "Release v${next.str}"${opts.tag ? ` and create tag v${next.str}` : ''}`);
		}
		return;
	}

	run('make', ['-C', 'src', 'parser', 'models', 'implementations', 'html']);
	verifyVersionConsistency(next.str);

	// 3. Run full verification checks (unless skipped)
	if (!opts.skipTests) {
		runChecks();
	} else {
		log('Skipping Go/Rust/Wasm/ProVerif tests (--skip-tests).');
	}

	// 4. Clean build artifacts
	run('make', ['-C', 'src', 'clean']);

	// 5. Optional commit & tag
	if (opts.commit) {
		run('git', ['add', '-A']);
		run('git', ['commit', '-m', `Release v${next.str}`]);
		if (opts.tag) {
			run('git', ['tag', '-a', `v${next.str}`, '-m', `Noise Explorer v${next.str}`]);
			log(`Created release commit and annotated tag v${next.str}.`);
		} else {
			log(`Created release commit for v${next.str}.`);
		}
	} else {
		log(`Release v${next.str} prepared and verified.`);
		console.log('');
		console.log('Next steps:');
		console.log('  git status');
		console.log(`  git add -A && git commit -m "Release v${next.str}"`);
		console.log(`  git tag -a v${next.str} -m "Noise Explorer v${next.str}"`);
		console.log(`  git push && git push origin v${next.str}`);
	}
}

main();
