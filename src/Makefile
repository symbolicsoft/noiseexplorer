PEGJS := ./node_modules/.bin/pegjs

dependencies:
	@/bin/echo -n "[NoiseExplorer] Installing dependencies..."
	@npm install
	@/bin/echo " OK."

parser:
	@/bin/echo -n "[NoiseExplorer] Generating NoiseParser..."
	@$(PEGJS) --format umd --export-var NOISEPARSER -o parser/noiseParser.js parser/noiseParser.pegjs
	@/bin/echo " OK."

models: parser
	@cd util && bash genModels.sh

implementations: parser
	@cd util && bash genImplementations.sh

wasm:
	@command -v wasm-pack >/dev/null 2>&1 || cargo install wasm-pack
	@cd util && bash genWasmBins.sh

tests:
	@cd util && bash genTests.sh

html:
	@cd util && bash genHtml.sh

clean:
	@/bin/echo -n "[NoiseExplorer] Cleaning up... "
	@rm -rf ../implementations/rs/target
	@rm -rf ../implementations/rs/*/target
	@rm -f ../implementations/rs/Cargo.lock
	@rm -f ../implementations/rs/*/Cargo.lock
	@rm -rf ../implementations/wasm/target
	@rm -rf ../implementations/wasm/*/target
	@rm -rf ../implementations/wasm/*/pkg
	@rm -f ../implementations/wasm/*/Cargo.lock
	@rm -f ../implementations/go/go.mod ../implementations/go/go.sum
	@rm -f ../implementations/go/tests/*/go.mod ../implementations/go/tests/*/go.sum
	@/bin/echo " OK."

.PHONY: dependencies parser models implementations wasm tests html clean
