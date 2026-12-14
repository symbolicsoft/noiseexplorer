const exec = require('child_process').exec;
const conventionalCommitsParser = require('conventional-commits-parser');
const fs = require('fs');
const path = require('path');

const patch = ['fix', 'refactor', 'opt', 'dep'];
const minor = ['feat', 'perf'];
const major = ['rewrite', 'breaking change', 'breaking changes', 'breaking'];
const scopes = ['parsing', 'codegen', 'testgen', 'web', 'pv', 'go', 'rust', 'wasm'];

let changeType = {
	parsing: { name: 'parsing', major: false, minor: false, patch: false },
	codegen: { name: 'codegen', major: false, minor: false, patch: false },
	testgen: { name: 'testgen', major: false, minor: false, patch: false },
	web: { name: 'web', major: false, minor: false, patch: false },
	pv: { name: 'pv', major: false, minor: false, patch: false },
	go: { name: 'go', major: false, minor: false, patch: false },
	rust: { name: 'rust', major: false, minor: false, patch: false },
	wasm: { name: 'wasm', major: false, minor: false, patch: false }
};

let isMajor = false;
let isMinor = false;
let isPatch = false;
let change = false;

let changelog = {
	codegen: ['- Code Generation:\n'],
	go: ['- Go:\n'],
	misc: ['- Miscellaneous:\n'],
	parsing: ['- Parsing:\n'],
	pv: ['- ProVerif:\n'],
	rust: ['- Rust:\n'],
	testgen: ['- Test Generation:\n'],
	wasm: ['- WebAssembly:\n'],
	web: ['- Webpage:\n'],
};

const SRC_DIR = path.join(__dirname, '..');
const ROOT_DIR = path.join(__dirname, '..', '..');

exec('git cherry -v master', (error, stdout) => {
	if (error) {
		console.error(`[NoiseExplorer] git cherry failed with code ${error.code}: ${error.message}`);
		process.exit(1);
	}
	let verPath = path.join(SRC_DIR, 'versions.json');
	let ver = JSON.parse(fs.readFileSync(verPath, 'utf8'));

	let parsedCommits = [];
	stdout.split('\n').filter((line) => line.trim().length > 0).forEach((commit) => {
		let parts = commit.split(' ');
		parsedCommits.push(conventionalCommitsParser.sync(parts.slice(2).join(' ')));
	});

	parsedCommits.forEach((commit) => {
		let scope = commit.scope ? commit.scope.toLowerCase() : null;
		let type = commit.type ? commit.type.toLowerCase() : null;
		let footer = commit.footer ? commit.footer.toLowerCase() : '';
		if (scope && scopes.includes(scope) && type) {
			if (
				major.includes(type) ||
				footer.includes('breaking change') ||
				footer.includes('rewrite') ||
				footer.includes('breaking')
			) {
				changeType[scope].major = true;
				isMajor = true;
				changelog[scope].push(`\t- **${commit.header}.**\n`);
				change = true;
			} else if (minor.includes(type)) {
				changeType[scope].minor = true;
				isMinor = true;
				changelog[scope].push(`\t- ${commit.header}.\n`);
				change = true;
			} else if (patch.includes(type)) {
				changeType[scope].patch = true;
				isPatch = true;
				changelog[scope].push(`\t- _${commit.header}_.\n`);
				change = true;
			}
		} else if (commit.header != null) {
			changelog.misc.push(`\t- _${commit.header}._\n`);
			change = true;
		}
	});

	if (change) {
		if (isMajor || isMinor || isPatch) {
			if (isMajor) {
				ver.major_engine++;
				ver.minor_engine = 0;
				ver.patch_engine = 0;
			} else if (isMinor) {
				ver.minor_engine++;
				ver.patch_engine = 0;
			} else if (isPatch) {
				ver.patch_engine++;
			}
			Object.values(changeType).forEach((scope) => {
				if (scope.major) {
					ver[`major_${scope.name}`]++;
					ver[`minor_${scope.name}`] = 0;
					ver[`patch_${scope.name}`] = 0;
				} else if (scope.minor) {
					ver[`minor_${scope.name}`]++;
					ver[`patch_${scope.name}`] = 0;
				} else if (scope.patch) {
					ver[`patch_${scope.name}`]++;
				}
			});
			fs.writeFileSync(verPath, JSON.stringify(ver, null, '\t') + '\n', 'utf8');
		}
		let changelogString = '';
		Object.values(changelog).forEach((scope) => {
			if (scope.length > 1) {
				changelogString += `${scope.join('')}\n`;
			}
		});
		let changelogPath = path.join(ROOT_DIR, 'CHANGELOG.md');
		let oldChangelog = fs.existsSync(changelogPath) ? fs.readFileSync(changelogPath, 'utf8') : '';
		fs.writeFileSync(
			changelogPath,
			`## Noise Explorer v${ver.major_engine}.${ver.minor_engine}.${ver.patch_engine}\n${changelogString}\n${oldChangelog}`
		);

		let readmePath = path.join(ROOT_DIR, 'README.md');
		let readme = fs.readFileSync(readmePath, 'utf8').split('\n');
		readme[1] = `## Version ${ver.major_engine}.${ver.minor_engine}.${ver.patch_engine}, based on Noise Protocol Revision 34.`;
		fs.writeFileSync(readmePath, readme.join('\n'));

		let crateCargoPath = path.join(ROOT_DIR, 'implementations', 'rs', 'Cargo.toml');
		let crateCargo = fs.readFileSync(crateCargoPath, 'utf8').replace(
			/version = "(.*?)"/g,
			`version = "${ver.major_rust}.${ver.minor_rust}.${ver.patch_rust}"`
		);
		fs.writeFileSync(crateCargoPath, crateCargo);

		let packagePath = path.join(SRC_DIR, 'package.json');
		let pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8'));
		pkg.version = `${ver.major_engine}.${ver.minor_engine}.${ver.patch_engine}`;
		fs.writeFileSync(packagePath, JSON.stringify(pkg, null, '\t') + '\n');
	}
});
