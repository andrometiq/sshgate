.PHONY: all build install-local test test-jail test-integration test-journey vet clean sshgate-gate-linux \
	sshgate-mcp-darwin sshgate-signer-telegram-darwin darwin cross sshgate-signer-server \
	preflight e2e smoke gitleaks release-gate verify-dist verify-repro verify-versions mcpb \
	test-refapp-js test-jail-root test-jail-mutate selftest-testjail selftest-jailmut \
	verify-gate-closure verify-mcp-closure verify-lifecycle-closure verify-executor-closure \
	verify-darwin-build

# ---------------------------------------------------------------------------
# Verified release channel (spec §11)
# ---------------------------------------------------------------------------
# VERSION is the top-level repo/gate version (its own line, e.g. v0.1.4). It
# becomes the gate's build-injected version marker via -X (§11.2). $(shell cat)
# strips the trailing newline; release-gate re-validates the file at recipe time.
VERSION := $(shell cat VERSION 2>/dev/null)

# GATE_BUILD_FLAGS is the SHARED gate build flag set (§11.3, LOW-4): the dev
# `sshgate-gate-linux` target and the strict `release-gate` target use the SAME
# flags so their output cannot drift — they differ ONLY in toolchain env and
# destination. -trimpath strips local paths; -buildid= empties the Go build id;
# -X injects the version marker (§11.2); -buildvcs=false turns vcs stamping OFF
# (the binary is committed in a commit whose hash it cannot contain, and vcs.time
# would break reproducibility, §11.1).
GATE_BUILD_FLAGS := -trimpath -ldflags '-s -w -buildid= -X main.versionMarker=SSHGATE_GATE_VERSION{$(VERSION)}' -buildvcs=false

# The pinned RELEASE toolchain (§11.1), single-sourced from go.mod's `toolchain`
# directive so the two pins can never drift. release-gate forces GOTOOLCHAIN to
# this exact patch so a byte-identical binary comes out on any machine —
# including one whose LOCAL `go` is a custom build (this repo's dev box runs
# go1.26.4-X:nodwarf5, a live instance of the MED-2 trap). Go auto-downloads the
# genuine release toolchain on first use. release-gate asserts the derivation is
# non-empty before compiling.
GATE_RELEASE_TOOLCHAIN := $(shell awk '/^toolchain /{print $$2}' go.mod)

DIST_GATE_DIR := dist/gate
DIST_GATE_BIN := $(DIST_GATE_DIR)/sshgate-gate-linux-amd64

# ---------------------------------------------------------------------------
# Version stamping for the NON-gate binaries (T4)
# ---------------------------------------------------------------------------
# The gate carries a scannable .rodata version MARKER (§11.2, package gatever)
# for downgrade-cue safety. The other binaries have no such constraint, so they
# take a PLAIN -X of their version variable, single-sourced from the same
# VERSION file the gate marker and the plugin-manifest guard already use. The
# source defaults are "dev"; these flags stamp the real version at link time.
# A wrong -X symbol path is SILENTLY IGNORED by the Go linker, so a build that
# looks stamped could still ship "dev" — the `verify-versions` target builds and
# RUNS each binary to prove the stamp actually landed, so the T4 drift (a
# hardcoded 0.2.0 while VERSION said 0.1.4) can never silently return.
MCP_PKG                     := github.com/karthikeyan5/sshgate/src/mcp
MCP_VERSION_FLAGS           := -ldflags '-X $(MCP_PKG).Version=$(VERSION)'
SIGNER_VERSION_FLAGS        := -ldflags '-X main.version=$(VERSION)'
EXECUTOR_VERSION_FLAGS      := -ldflags '-X main.version=$(VERSION)'
SIGNER_SERVER_VERSION_FLAGS := -ldflags '-X main.version=$(VERSION)'

# HOST_OS is this machine's kernel name (Linux on a Linux laptop, Darwin on a
# Mac). The gate and the executor are Linux-only: the gate runs on the remote
# Linux servers and its package uses Linux-only syscalls, so it does not compile
# for macOS. `build` therefore makes the native bin/sshgate-gate and the
# executor only on a Linux host; elsewhere the gate comes from
# sshgate-gate-linux (a cross-compile) and install-local stages the committed
# dist/gate binary. On Linux the recipe is unchanged.
# uname, not go env: parse-time go calls would perturb make fixtures that stub go.
HOST_OS := $(shell uname -s)
ifeq ($(HOST_OS),Linux)
EXECUTOR_TARGET := sshgate-executor
endif

all: vet test build

build: sshgate-signer-server sshgate-gate-linux $(EXECUTOR_TARGET)
	mkdir -p bin
	go build $(MCP_VERSION_FLAGS)    -o bin/sshgate-mcp              ./src/mcp/cmd/sshgate-mcp
	go build $(SIGNER_VERSION_FLAGS) -o bin/sshgate-signer-telegram  ./src/signer/cmd/sshgate-signer-telegram
ifeq ($(HOST_OS),Linux)
	go build -o bin/sshgate-gate             ./src/gate/cmd/sshgate-gate
else
	@echo "build: skipping the native bin/sshgate-gate on $(HOST_OS): the gate is Linux-only (bin/sshgate-gate-linux-amd64 is its build for the remote servers)"
endif
	go build -o bin/sshgate                  ./src/cli/cmd/sshgate

.PHONY: sshgate-executor
sshgate-executor:
	mkdir -p bin
	GOOS=linux go build $(EXECUTOR_VERSION_FLAGS) -o bin/sshgate-executor ./src/executor/cmd/sshgate-executor

# sshgate-signer-server: v2 hosted approval daemon (scaffold). Built into
# bin/ alongside the v1 binaries so a single `make build` produces
# every component the operator might deploy. Production VPS installs
# normally use install/deploy.sh, which re-builds at the deploy path;
# this target is for laptop-side dev + cross-compile parity.
sshgate-signer-server:
	mkdir -p bin
	go build $(SIGNER_SERVER_VERSION_FLAGS) -o bin/sshgate-signer-server ./src/signer-server/cmd/sshgate-signer-server

# Cross-compile sshgate-gate for the remote host (linux/amd64) — the DEV build.
# Fast + unpinned: it uses the LOCAL toolchain and writes to bin/, sharing only
# the flag set (GATE_BUILD_FLAGS) with release-gate. It NEVER uses the pinned
# release toolchain env and NEVER writes to dist/ (LOW-4), so a dev build can
# never dirty the committed, CI-verified artifact.
sshgate-gate-linux:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build $(GATE_BUILD_FLAGS) \
		-o bin/sshgate-gate-linux-amd64 ./src/gate/cmd/sshgate-gate

# release-gate is the STRICT, reproducible gate build (§11.1). It forces the
# pinned release toolchain + the full deterministic env and writes the committed
# artifact + its sha256 sidecar into dist/gate/. Run twice from a clean state it
# MUST produce a byte-identical binary. This is the ONLY target that touches
# dist/; dev targets (build/preflight/sshgate-gate-linux) never do.
release-gate:
	@# LOW-3: VERSION must be a single clean line — a stray CR/space/comment would
	@# land outside the marker charset and blank every version scan.
	@if [ ! -f VERSION ]; then echo "release-gate: VERSION file is missing" >&2; exit 1; fi
	@# grep -c '' counts LINES (including a final partial line); wc -l counts
	@# newline bytes, which false-rejects a no-trailing-newline single-line file
	@# and false-accepts "v0.1.4\ngarbage".
	@if [ "$$(grep -c '' VERSION)" -ne 1 ]; then echo "release-gate: VERSION must be exactly one line" >&2; exit 1; fi
	@if ! printf '%s' "$$(cat VERSION)" | grep -Eq '^v[0-9A-Za-z._+-]+$$'; then \
		echo "release-gate: VERSION '$$(cat VERSION)' must match ^v[0-9A-Za-z._+-]+\$$ (no CRLF, spaces, or comments)" >&2; exit 1; fi
	@# §11.1 single-source guard: the pin is derived from go.mod's `toolchain`
	@# directive at parse time; an empty derivation means the directive is gone.
	@if [ -z "$(GATE_RELEASE_TOOLCHAIN)" ]; then \
		echo "release-gate: GATE_RELEASE_TOOLCHAIN is empty — go.mod must carry a 'toolchain goX.Y.Z' directive (§11.1 single-source pin)" >&2; exit 1; fi
	@# MED-2: force the genuine release toolchain and ASSERT it before compiling.
	@# The local go here is go1.26.4-X:nodwarf5 (custom); GOTOOLCHAIN pins the real
	@# release build, which Go auto-downloads on first use.
	@have=$$(GOTOOLCHAIN=$(GATE_RELEASE_TOOLCHAIN) go version 2>/dev/null | awk '{print $$3}'); \
	if [ "$$have" != "$(GATE_RELEASE_TOOLCHAIN)" ]; then \
		echo "release-gate: toolchain mismatch: need $(GATE_RELEASE_TOOLCHAIN), have '$$have' — install it or check network (Go auto-downloads the release toolchain; do NOT fall back to a local custom toolchain for the dist artifact)" >&2; exit 1; fi
	mkdir -p $(DIST_GATE_DIR)
	@# MED-1: export the COMPLETE build env, overriding whatever the shell holds
	@# (GOAMD64 microarch, GOEXPERIMENT, a stray GOFLAGS all change emitted bytes).
	GOTOOLCHAIN=$(GATE_RELEASE_TOOLCHAIN) CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64= GOEXPERIMENT= GOFLAGS=-mod=readonly \
		go build $(GATE_BUILD_FLAGS) -o $(DIST_GATE_BIN) ./src/gate/cmd/sshgate-gate
	go run ./scripts/jailmut -check-binary $(DIST_GATE_BIN)
	@# Regenerate the sha256sum-compatible sidecar (basename form so `sha256sum -c`
	@# passes when run from inside dist/gate/).
	cd $(DIST_GATE_DIR) && sha256sum sshgate-gate-linux-amd64 > sshgate-gate-linux-amd64.sha256
	@echo "release-gate: built $(DIST_GATE_BIN) (VERSION=$(VERSION), toolchain=$(GATE_RELEASE_TOOLCHAIN))"
	@cat $(DIST_GATE_BIN).sha256

# macOS desktop builds (v1.1 Task C — for users running Claude Code on a Mac).
# sshgate-signer-telegram + sshgate-mcp run on the user's laptop; sshgate-gate is Linux-only
# (it's deployed to remote Linux servers, so no darwin target for it).
# Both archs built: amd64 (Intel Macs) + arm64 (Apple Silicon).
sshgate-mcp-darwin:
	mkdir -p bin
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags='-s -w -X $(MCP_PKG).Version=$(VERSION)' -o bin/sshgate-mcp-darwin-amd64 ./src/mcp/cmd/sshgate-mcp
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags='-s -w -X $(MCP_PKG).Version=$(VERSION)' -o bin/sshgate-mcp-darwin-arm64 ./src/mcp/cmd/sshgate-mcp

sshgate-signer-telegram-darwin:
	mkdir -p bin
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags='-s -w -X main.version=$(VERSION)' -o bin/sshgate-signer-telegram-darwin-amd64 ./src/signer/cmd/sshgate-signer-telegram
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags='-s -w -X main.version=$(VERSION)' -o bin/sshgate-signer-telegram-darwin-arm64 ./src/signer/cmd/sshgate-signer-telegram

darwin: sshgate-mcp-darwin sshgate-signer-telegram-darwin
	@echo "darwin builds done; sshgate-gate remains linux-only (deployed to Linux remotes)"

# Full cross-build matrix: linux laptop binaries + linux remote sshgate-gate + darwin laptop binaries.
cross: build darwin

# verify-darwin-build is the macOS regression guard. On a Mac, `make build` and
# `make install-local` compile these packages natively, and release.yml
# publishes each of them for darwin/amd64 and darwin/arm64. A Linux-only symbol
# reaching any of them (as NewDurableFileAuditSink once reached the hosted
# signer-server) breaks every Mac install, and nothing on a Linux box notices.
# This cross-compiles and links each one for both Mac architectures, with
# CGO_ENABLED=0 as release.yml builds them, discarding the output (bin/ is not
# touched). The gate and the executor are deliberately absent: both are
# Linux-only, and release.yml builds the executor for Linux only.
DARWIN_BUILD_PKGS := ./src/mcp/cmd/sshgate-mcp ./src/signer/cmd/sshgate-signer-telegram \
	./src/signer-server/cmd/sshgate-signer-server ./src/cli/cmd/sshgate

verify-darwin-build:
	@tmpdir=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	for arch in amd64 arm64; do \
		mkdir -p "$$tmpdir/$$arch"; \
		CGO_ENABLED=0 GOOS=darwin GOARCH=$$arch go build -o "$$tmpdir/$$arch/" $(DARWIN_BUILD_PKGS) || { \
			echo "verify-darwin-build: FAIL — darwin/$$arch build failed (make install-local would fail on a Mac)" >&2; exit 1; }; \
	done; \
	echo "verify-darwin-build: OK — the laptop binaries and sshgate-signer-server build for darwin/amd64 and darwin/arm64"

# install-local is the fresh-clone laptop install used by /sshgate:setup
# and INSTALL.md. It depends on `build`, so ONE `make install-local`
# produces everything the install needs:
#   - <clone>/bin/*  (sshgate-mcp, sshgate-signer-telegram, sshgate-gate
#                     (Linux only, see HOST_OS), sshgate (human CLI),
#                     sshgate-gate-linux-amd64) for dev
#   - $PATH binaries in $(go env GOPATH)/bin via `go install`
#                     (.mcp.json now references the bare `sshgate-mcp`)
#   - the COMMITTED, CI-verified gate (dist/gate/sshgate-gate-linux-amd64)
#     COPIED (never rebuilt, §11.3) into the STABLE config location the MCP
#     hashes + pushes (~/.config/sshgate/bin/). A local rebuild on a
#     slightly-different toolchain would hash to something the §11.5 published
#     check rejects — so the bytes staged for update_gate MUST be the exact
#     published bytes.
# Run from the user's clone (it has src/). Honors $XDG_CONFIG_HOME.
install-local: build
	go install $(MCP_VERSION_FLAGS)    ./src/mcp/cmd/sshgate-mcp
	go install $(SIGNER_VERSION_FLAGS) ./src/signer/cmd/sshgate-signer-telegram
	go install ./src/cli/cmd/sshgate
	@if [ "$(EXECUTOR_TARGET)" != "" ]; then go install $(EXECUTOR_VERSION_FLAGS) ./src/executor/cmd/sshgate-executor; fi
	@if [ ! -f $(DIST_GATE_BIN) ]; then \
		echo "install-local: $(DIST_GATE_BIN) is missing — it is committed to the repo; run 'make release-gate' to (re)build it, or fetch it from the clean tree" >&2; exit 1; fi
	mkdir -p "$${XDG_CONFIG_HOME:-$$HOME/.config}/sshgate/bin"
	cp $(DIST_GATE_BIN) "$${XDG_CONFIG_HOME:-$$HOME/.config}/sshgate/bin/sshgate-gate-linux-amd64"
	@if [ "$(EXECUTOR_TARGET)" != "" ]; then echo "Linux executor binary installed; run scripts/install-executor.sh yourself to enable its user service."; fi
	@echo "install-local done:"
	@echo "  <clone>/bin/* -> dev binaries"
	@echo "  sshgate-mcp, sshgate-signer-telegram, sshgate -> $$(go env GOPATH)/bin (must be on PATH)"
	@echo "  COMMITTED $(DIST_GATE_BIN) COPIED -> $${XDG_CONFIG_HOME:-$$HOME/.config}/sshgate/bin/ (the verified bytes update_gate pushes)"

# 60m: pkg/signerkit/lifecycle takes 14-28 min under -race and timed out at 30m under machine load.
test:
	go test -race -timeout 60m ./...

# test-jail: the kernel-jail acceptance matrix (confine package, #22) PLUS
# the gate-package real-effect confine tests (TestExecWithRedactionConfine*), which
# exercise ExecWithRedaction end to end — the matrix alone never proves the
# executor actually entered the jail. The gate read-path tests run run() on the
# host's live jail level, and build the real gate binary to drive a forced-command
# read through its own jail re-exec. All of these need the full ro-v1 jail
# (unprivileged user namespaces that can mount, plus Landlock); they fail on a
# host that runs reads unconfined.
# Tagged jail_e2e so the matrix is OUT of the default `make test`. Run on a host
# with unprivileged userns + Landlock (see docs/TESTING.md §12), never "green by
# skip": this target FAILS on any `--- SKIP`/`SKIP jail` as well as on any FAIL. -count=1: the go
# test cache does not track host jail facts, so a cached replay proves nothing.
# Each invocation owns its status file; a later pass cannot erase an earlier failure.
# -timeout=30m: go test's 10-minute default is too short for the confine matrix on
# a loaded host; a hang still ends the run.
# The confine run also includes the untagged unit-proof tests (filter and syscall
# tables, spec/status protocol, catalogue units): the case manifest checked below
# requires their PROOF lines in every lane.
define jail-runner
	if [ -n "$(JAIL_EVIDENCE_DIR)" ] && [ -e "$(JAIL_EVIDENCE_DIR)" ] && [ -n "$$(ls -A "$(JAIL_EVIDENCE_DIR)" 2>/dev/null)" ]; then \
		echo "test-jail: refusing reuse of non-empty JAIL_EVIDENCE_DIR=$(JAIL_EVIDENCE_DIR)" >&2; exit 1; \
	fi; \
	tmp=$$(mktemp -d) || { echo "test-jail: mktemp failed" >&2; exit 1; }; \
	[ -n "$$tmp" ] && [ -d "$$tmp" ] || { echo "test-jail: invalid mktemp directory" >&2; exit 1; }; \
	trap 'rm -rf "$$tmp"' 0; \
	log="$$tmp/log"; json="$$tmp/baseline.json"; : > "$$json"; fail=0; \
	go mod download || { echo "test-jail: go mod download failed" >&2; exit 1; }; \
	run_jail_start() { \
		idx=$$1; shift; \
		st="$$tmp/status-$$idx"; invjson="$$tmp/json-$$idx"; inverr="$$tmp/stderr-$$idx"; teest="$$tmp/tee-$$idx"; \
		{ "$$@"; echo $$? > "$$st"; } 2>"$$inverr" | tee "$$invjson" >/dev/null; echo $$? > "$$teest"; \
	}; \
	run_jail_collect() { \
		idx=$$1; \
		st="$$tmp/status-$$idx"; invlog="$$tmp/log-$$idx"; invjson="$$tmp/json-$$idx"; inverr="$$tmp/stderr-$$idx"; teest="$$tmp/tee-$$idx"; \
		[ -f "$$st" ] && [ "$$(cat "$$st")" = 0 ] && [ -f "$$teest" ] && [ "$$(cat "$$teest")" = 0 ] || fail=1; \
		go run ./scripts/jailmut -render-json "$$invjson" > "$$invlog" || fail=1; \
		cat "$$inverr" >> "$$invlog" || fail=1; \
		[ ! -s "$$inverr" ] || fail=1; \
		tee -a "$$log" < "$$invlog" || fail=1; \
		cat "$$invjson" >> "$$json" || fail=1; \
	}; \
	run_jail_start 1 go test -json -race -count=1 -timeout=30m -tags=jail_e2e ./src/gate/confine/ -v -run 'TestJailMatrix|TestPhase1Tables|TestJailAttemptUsernsCountUsedUpIsFailed|TestFilterTables|TestHostPIDFilters|TestSyscallRowDecisions|TestStrictSpecDecode|TestStatusMutation|TestCatalogueControls|TestCatalogueRouting|TestLane2WorkerJail'; \
	run_jail_collect 1; \
	run_jail_start 2 go test -json -race -count=1 -timeout=30m -v -run 'TestExecWithRedactionConfine' ./src/gate/ & pid2=$$!; \
	run_jail_start 3 go test -json -race -count=1 -timeout=30m -tags=jail_e2e -v -run 'TestRunReadJailedRealEffect|TestGateBinaryJailedRead|TestRunReadJailSetupFailureDenies|TestRunReadJailAbsentFallsBack|TestPhase2Tables|TestJailMatrixPhase2|TestPhase3Tables|TestJailMatrixPhase3|TestPhase4Tables|TestJailMatrixPhase4|TestGateBinaryNetworkPin|TestGateBinaryNetGrant|TestInProcessReadLeavesDumpable|TestGateBinaryJailVerb|TestDoctorRehearsalRealHost|TestSealResidualJailedCommandReachable|TestGateBinaryLane2|TestLane2HeldFDsClosedJailed|TestLane2DockerHostContact|TestGateBinaryEnabledLabelContract|TestReleaseGateLabelContract' ./src/gate/cmd/sshgate-gate/ & pid3=$$!; \
	run_jail_start 4 go test -json -race -count=1 -timeout=30m -tags=jail_e2e -v -run 'TestJailMatrixM|TestRunNetworkRealCapability|TestRunNetworkInterleavings|TestMDriversAgree' ./src/mcp/tools/ & pid4=$$!; \
	wait $$pid2 || fail=1; wait $$pid3 || fail=1; wait $$pid4 || fail=1; \
	run_jail_collect 2; run_jail_collect 3; run_jail_collect 4; \
	grep -qE '^FAIL' "$$log" && fail=1; \
	grep -qE -- '--- SKIP|SKIP jail|no tests to run' "$$log" && fail=1; \
	if [ "$${SSHGATE_JAIL_CI:-}" = 1 ]; then grep -q 'CONTROL-SKIPPED' "$$log" && fail=1; fi; \
	for t in TestPhase1Tables TestFilterTables TestHostPIDFilters TestSyscallRowDecisions TestStrictSpecDecode TestLane2WorkerJail TestStatusMutation TestCatalogueControls TestCatalogueRouting TestJailMatrix TestJailMatrixP12 TestJailMatrixPhase1 TestJailMatrixP14 TestJailMatrixP15 TestJailMatrixP15c TestJailMatrixCovers TestJailMatrixCredentials TestJailMatrixCatalogue TestJailMatrixWrite TestJailMatrixSyscallSweep TestJailAttemptUsernsCountUsedUpIsFailed TestExecWithRedactionConfinedNamespace TestExecWithRedactionConfineLifecycle TestExecWithRedactionConfinedEROFS TestExecWithRedactionConfineFailClosed TestExecWithRedactionConfineClosesInheritedFDs TestRunReadJailedRealEffect TestGateBinaryJailedRead TestRunReadJailSetupFailureDenies TestRunReadJailAbsentFallsBack TestPhase2Tables TestJailMatrixPhase2 TestPhase3Tables TestJailMatrixPhase3 TestPhase4Tables TestJailMatrixPhase4 TestGateBinaryNetworkPin TestGateBinaryNetGrant TestInProcessReadLeavesDumpable TestGateBinaryJailVerb TestDoctorRehearsalRealHost TestSealResidualJailedCommandReachable TestGateBinaryLane2 TestLane2HeldFDsClosedJailed TestLane2DockerHostContact TestGateBinaryEnabledLabelContract TestReleaseGateLabelContract TestJailMatrixM TestRunNetworkRealCapability TestRunNetworkInterleavings TestMDriversAgree; do \
		grep -qE -- "^--- PASS: $$t( |$$)" "$$log" || { echo "test-jail: no PASS line for $$t"; fail=1; }; \
	done; \
	printf '%s\n' "$$fail" > "$$json.status"; \
	go run ./scripts/jailmut -check-manifest "$$json" || fail=1; \
	if [ -n "$(JAIL_EVIDENCE_DIR)" ]; then \
		if [ -e "$(JAIL_EVIDENCE_DIR)" ] && [ -n "$$(ls -A "$(JAIL_EVIDENCE_DIR)" 2>/dev/null)" ]; then \
			echo "test-jail: refusing reuse of non-empty JAIL_EVIDENCE_DIR=$(JAIL_EVIDENCE_DIR)" >&2; fail=1; \
		else \
			mkdir -p "$(JAIL_EVIDENCE_DIR)" && chmod 0700 "$(JAIL_EVIDENCE_DIR)" && \
			cp "$$json" "$(JAIL_EVIDENCE_DIR)/raw.jsonl" && \
			cp "$$log" "$(JAIL_EVIDENCE_DIR)/rendered.log" && \
			cp "$$tmp"/status-* "$(JAIL_EVIDENCE_DIR)/" 2>/dev/null || true; \
			cp "$$tmp"/stderr-* "$(JAIL_EVIDENCE_DIR)/" 2>/dev/null || true; \
		fi; \
	fi; \
	if [ $$fail = 0 ] && [ -n "$(JAIL_BASELINE)" ]; then \
		cp "$$json" "$(JAIL_BASELINE)" && printf '0\n' > "$(JAIL_BASELINE).status" || fail=1; \
	fi; \
	if [ -n "$(JAIL_EVIDENCE_DIR)" ] && [ -d "$(JAIL_EVIDENCE_DIR)" ]; then \
		printf '%s\n' "$$fail" > "$(JAIL_EVIDENCE_DIR)/final.status" || fail=1; \
	fi; \
	[ $$fail = 0 ] || { echo "test-jail: FAILED"; exit 1; }; \
	echo "test-jail: OK (every invocation, logger and expected test passed)"
endef

test-jail:
	@$(jail-runner)

test-jail-root:
	@[ "$$(id -u)" = 0 ] || { echo "test-jail-root: run as root" >&2; exit 1; }
	@$(jail-runner)

# test-ledger-root runs the nonce ledger on full and read-only ext4, xfs and
# btrfs images, in a mount namespace of its own so that no mount outlives it.
# Then it runs the gate as an ordinary account beside a lease.pub of root.
.PHONY: test-ledger-root
test-ledger-root:
	@[ "$$(id -u)" = 0 ] || { echo "test-ledger-root: run as root" >&2; exit 1; }
	unshare --mount --propagation private go test -count=1 -timeout=30m -tags=ledgerroot -v -run '^TestLedgerFilesystem' ./src/gate
	go test -count=1 -tags=ledgerroot -v -run '^TestLeasePubOwnedByRoot$$' ./src/gate/cmd/sshgate-gate

# MUTATION_REPORT captures a lane; MUTATION_UNION checks two CI lane reports.
# Optional: JAILMUT_WORKERS (0=auto), JAILMUT_SHARD (K/N), JAILMUT_MERGE_SHARDS (p1,p2,...).
test-jail-mutate:
	@tmp=$$(mktemp -d) || { echo "test-jail-mutate: mktemp failed" >&2; exit 1; }; \
	[ -n "$$tmp" ] && [ -d "$$tmp" ] || exit 1; \
	trap 'rm -rf "$$tmp"' 0; st="$$tmp/status"; \
	{ go run ./scripts/jailmut -mutate "$(MUTATE)" -report "$(MUTATION_REPORT)" -union "$(MUTATION_UNION)" -merge-shards "$(JAILMUT_MERGE_SHARDS)" -shard "$(JAILMUT_SHARD)" -workers "$${JAILMUT_WORKERS:-0}" -proof-log "$(JAIL_PROOF_LOG)" -evidence-dir "$(JAILMUT_EVIDENCE_DIR)"; echo $$? > "$$st"; } 2>&1 | tee "$$tmp/log"; tee_st=$$?; \
	[ -f "$$st" ] && [ "$$(cat "$$st")" = 0 ] && [ "$$tee_st" = 0 ]

selftest-testjail:
	TESTJAIL_SHELL='$(SHELL)' go test -count=1 ./scripts/jailmut -run '^TestTestJailStatusCapture$$' -v

selftest-jailmut:
	go test -count=1 ./scripts/jailmut ./src/gate/confine/jailmut/... -run '^TestHarness|^TestRegistryValidation|^TestCase|^TestManifest|^TestBaseline|^TestRender' -v
	go test -count=1 -tags=jail_mutation ./src/gate/confine/jailmut -run '^TestHarnessHooksOn$$' -v

.PHONY: selftest-jailmatrix check-readsafe-closure test-jail-expect-absent test-jail-matrix
selftest-jailmatrix:
	go test -race -count=1 -v ./scripts/jailmatrix ./internal/gatecandidate
	go test -race -count=1 -v ./src/gate/cmd/sshgate-gate -run '^TestAbsentTargetStatusCapture$$'
	go test -race -count=1 -v ./src/mcp/tools -run '^TestLabelSDKContract$$'

test-jail-expect-absent:
	@cfg="$${MATRIX_CONFIG:-ubuntu-24.04-stock-absent}"; \
	ev="$${MATRIX_EVIDENCE:-}"; \
	if [ -n "$$ev" ] && [ -e "$$ev" ] && [ -n "$$(ls -A "$$ev" 2>/dev/null)" ]; then \
		echo "test-jail-expect-absent: refusing reuse of non-empty MATRIX_EVIDENCE=$$ev" >&2; exit 1; \
	fi; \
	tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' 0; \
	st="$$tmp/status"; json="$$tmp/raw.jsonl"; errlog="$$tmp/stderr"; log="$$tmp/rendered.log"; fail=0; \
	go mod download || { echo "test-jail-expect-absent: go mod download failed" >&2; exit 1; }; \
	{ MATRIX_CONFIG="$$cfg" go test -json -race -count=1 -timeout=10m -tags=jail_e2e ./src/gate/cmd/sshgate-gate -v -run '^TestJailExpectAbsent$$'; echo $$? > "$$st"; } 2>"$$errlog" | tee "$$json" >/dev/null; tee_st=$$?; \
	[ -f "$$st" ] && [ "$$(cat "$$st")" = 0 ] && [ "$$tee_st" = 0 ] || fail=1; \
	go run ./scripts/jailmut -render-json "$$json" > "$$log" || fail=1; \
	cat "$$errlog" >> "$$log" || fail=1; \
	[ ! -s "$$errlog" ] || fail=1; \
	cat "$$log"; \
	grep -qE '^FAIL|--- SKIP|no tests to run' "$$log" && fail=1; \
	for leaf in doctor unsigned pin-deny pin-allow envelope-confined envelope-net signed-net; do \
		grep -qE -- "PASS: TestJailExpectAbsent/$$leaf( |$$)" "$$log" || { echo "test-jail-expect-absent: missing PASS for $$leaf" >&2; fail=1; }; \
	done; \
	if [ -n "$$ev" ]; then \
		mkdir -p "$$ev" && chmod 0700 "$$ev" && \
		cp "$$json" "$$ev/raw.jsonl" && cp "$$log" "$$ev/rendered.log" && cp "$$st" "$$ev/status" && cp "$$errlog" "$$ev/stderr" && \
		printf '%s\n' "$$fail" > "$$ev/final.status"; \
	fi; \
	[ $$fail = 0 ] || { echo "test-jail-expect-absent: FAILED" >&2; exit 1; }; \
	echo "test-jail-expect-absent: OK (config=$$cfg, all 7 leaves passed)"

test-jail-matrix:
	@set -e; \
	if [ -z "$(MATRIX_CONFIG)" ] || [ -z "$(MATRIX_EVIDENCE)" ]; then \
		echo "test-jail-matrix: set MATRIX_CONFIG=<id> MATRIX_EVIDENCE=<dir>" >&2; exit 1; \
	fi; \
	if [ -e "$(MATRIX_EVIDENCE)" ] && [ -n "$$(ls -A "$(MATRIX_EVIDENCE)" 2>/dev/null)" ]; then \
		echo "test-jail-matrix: refusing reuse of non-empty MATRIX_EVIDENCE=$(MATRIX_EVIDENCE)" >&2; exit 1; \
	fi; \
	mkdir -p "$(MATRIX_EVIDENCE)" && chmod 0700 "$(MATRIX_EVIDENCE)"; \
	SSHGATE_JAIL_CI=1 $(MAKE) test-jail JAIL_EVIDENCE_DIR="$(MATRIX_EVIDENCE)/jail-nonroot" JAIL_BASELINE="$(MATRIX_EVIDENCE)/nonroot-baseline.json"; \
	SSHGATE_JAIL_CI=1 $(MAKE) test-fidelity FIDELITY_EVIDENCE_DIR="$(MATRIX_EVIDENCE)/fidelity-nonroot"; \
	go test -race -count=1 ./src/mcp/tools -run '^TestLabelSDKContract$$' -v > "$(MATRIX_EVIDENCE)/sdk-contract.log" 2>&1; \
	echo "test-jail-matrix: OK (config=$(MATRIX_CONFIG))"

check-readsafe-closure:
	@if [ -z "$(READSAFE_CLOSURE)" ] || [ -z "$(READSAFE_CLOSURE_SHA256)" ]; then echo "check-readsafe-closure: set READSAFE_CLOSURE=<path> and READSAFE_CLOSURE_SHA256=<hex>" >&2; exit 1; fi
	go run ./scripts/jailmatrix check-closure --bundle "$(READSAFE_CLOSURE)" --sha256 "$(READSAFE_CLOSURE_SHA256)"

test-refapp-js:
	@command -v node >/dev/null 2>&1 || { echo "test-refapp-js: node is required to verify the hosted WebAuthn browser adapter" >&2; exit 1; }
	node --test pkg/signerkit/hosted/refapp/test/*.test.js

# Phase-1 e2e against a real Docker SSH target. Skipped automatically
# if `docker compose` is unavailable. Excluded from `make test` so
# contributor machines without Docker still get a green per-package
# suite. Both Docker-backed packages own host port 2222, so package
# serialization prevents competing test targets during the release gate.
# This live-environment gate must never reuse a cached pass or skip.
test-integration:
	go test -count=1 -p=1 -race -tags=integration ./internal/redteam ./tests/integration/... -timeout=1200s -v

.PHONY: test-integration-strict selftest-integration-strict test-provision-jail
test-integration-strict:
	@if [ -z "$(INTEGRATION_FIXTURE)" ]; then echo "test-integration-strict: set INTEGRATION_FIXTURE=<path-to-descriptor.json>" >&2; exit 1; fi
	go run ./scripts/strictint -fixture "$(INTEGRATION_FIXTURE)" $(if $(INTEGRATION_EVIDENCE),-evidence "$(INTEGRATION_EVIDENCE)",)

selftest-integration-strict:
	go test -race -count=1 -v ./scripts/strictint -run '^TestIntegrationStrictJudge$$'

test-provision-jail:
	@if [ -z "$(PROVISION_CASE)" ] || [ -z "$(PROVISION_FIXTURE)" ]; then echo "test-provision-jail: set PROVISION_CASE=capable|absent|apparmor and PROVISION_FIXTURE=<path-to-descriptor.json>" >&2; exit 1; fi
	go run ./scripts/provjail -case "$(PROVISION_CASE)" -fixture "$(PROVISION_FIXTURE)" $(if $(PROVISION_EVIDENCE),-evidence "$(PROVISION_EVIDENCE)",)

# `go vet ./...` errors with "matched no packages" while the module is empty
# (Phase 0). Guard with `go list` so vet is a no-op until source exists.
vet:
	@if [ -n "$$(go list ./... 2>/dev/null)" ]; then \
		go vet ./...; \
	else \
		echo "vet: no packages yet, skipping"; \
	fi

clean:
	rm -rf bin

# ---------------------------------------------------------------------------
# Verification strategy (see docs/E2E-TEST-STRATEGY.md)
#
#   make preflight   run before EVERY push      — fast, no Docker
#   make e2e         run after a large build /  — full end-to-end, needs Docker
#                    before a release
# ---------------------------------------------------------------------------

# preflight: the standing pre-push gate. Format-adjacent vet, the full race
# unit suite, a secret scan of the commits about to be pushed, a clean build,
# the CHEAP verified-release-channel checks, and the two-build reproducibility
# assertion. No Docker, so it runs anywhere in well under a minute.
preflight: vet test test-refapp-js gitleaks build verify-darwin-build verify-dist verify-versions verify-repro verify-no-sqlite-local verify-no-humanauth-local \
	verify-gate-closure verify-mcp-closure verify-lifecycle-closure verify-executor-closure
	@echo "preflight: OK — safe to push"

# verify-no-sqlite-local proves the SQLite-containment invariant (D10 / spec
# contract #5): the local Telegram signer binary must NOT link the SQLite
# driver. The hosted Store's sqlite implementation lives in
# pkg/signerkit/sqlitestore (imported ONLY by the hosted signer-server front
# end); the shared signerkit core carries only the driver-free Store interface
# + types (pkg/signerkit/store). A regression that made signerkit — or the local
# signer — import sqlitestore would pull modernc.org/sqlite into the local
# signer's transitive imports, bloating its binary and widening its TCB. This
# gate fails the build if that ever happens. It is an import-graph check (no
# build needed): `go list -deps` enumerates every transitive dependency.
verify-no-sqlite-local:
	@deps="$$(go list -deps ./src/signer/cmd/sshgate-signer-telegram/...)" || { echo "verify-no-sqlite-local: FAIL — go list could not resolve the local signer dependency graph" >&2; exit 1; }; \
	if printf '%s\n' "$$deps" | grep -q '^modernc.org/sqlite'; then \
		echo "verify-no-sqlite-local: FAIL — the local signer links modernc.org/sqlite (D10 violation: the sqlite impl must stay contained in pkg/signerkit/sqlitestore)" >&2; exit 1; \
	fi
	@echo "verify-no-sqlite-local: OK — local Telegram signer does not link SQLite"

# verify-no-humanauth-local proves the human-auth containment invariant (the
# TCB-minimization premise behind the phase-5 hosted carve): the local Telegram
# signer binary must NOT link the human-plane auth stack — WebAuthn/CBOR/TPM
# (github.com/go-webauthn) or TOTP (github.com/pquerna/otp). Those live ONLY in
# pkg/signerkit/hosted (imported by the hosted signer-server front end); the
# local signer is a key-custody daemon and must stay that lean. A regression
# that made signerkit — or the local signer — import the hosted package would
# pull the WebAuthn/OTP parser stack into the local signer's transitive imports,
# bloating its binary and widening its TCB. This gate fails the build if that
# ever happens. Like verify-no-sqlite-local it is an import-graph check (no
# build needed): `go list -deps` enumerates every transitive dependency.
verify-no-humanauth-local:
	@deps="$$(go list -deps ./src/signer/cmd/sshgate-signer-telegram/...)" || { echo "verify-no-humanauth-local: FAIL — go list could not resolve the local signer dependency graph" >&2; exit 1; }; \
	if printf '%s\n' "$$deps" | grep -qE '^github.com/go-webauthn/|^github.com/pquerna/otp'; then \
		echo "verify-no-humanauth-local: FAIL — the local signer links the human-plane auth stack (go-webauthn/pquerna-otp must stay contained in pkg/signerkit/hosted)" >&2; exit 1; \
	fi
	@echo "verify-no-humanauth-local: OK — local Telegram signer does not link the human-auth (WebAuthn/TOTP) stack"

# The closure gates keep the approval lifecycle (#76/#65) out of binaries that
# must not carry it. Like the two gates above they are import-graph checks.
#
# verify-gate-closure: the gate's closure must not gain the approval packages,
# signerkit, the executor or anything of the MCP; every gate byte stays proven
# by the reproducible build.
verify-gate-closure:
	@deps="$$(go list -deps ./src/gate/cmd/sshgate-gate)" || { echo "verify-gate-closure: FAIL — go list could not resolve the gate dependency graph" >&2; exit 1; }; \
	if printf '%s\n' "$$deps" | grep -E 'approvalplan|approvalwire|approvalreview|/pkg/signerkit|/src/executor|/src/mcp/' >&2; then \
		echo "verify-gate-closure: FAIL — the gate links the packages above" >&2; exit 1; \
	fi
	@echo "verify-gate-closure: OK — the gate links no approval, signerkit, executor or MCP package"

# verify-mcp-closure: the MCP talks to signers only over approvalwire, so it
# must never link signerkit, SQLite or the human-auth stack.
verify-mcp-closure:
	@deps="$$(go list -deps ./src/mcp/cmd/sshgate-mcp)" || { echo "verify-mcp-closure: FAIL — go list could not resolve the MCP dependency graph" >&2; exit 1; }; \
	if printf '%s\n' "$$deps" | grep -E '/pkg/signerkit|modernc.org/sqlite|go-webauthn|pquerna/otp' >&2; then \
		echo "verify-mcp-closure: FAIL — the MCP links the packages above" >&2; exit 1; \
	fi
	@echo "verify-mcp-closure: OK — the MCP links no signerkit, SQLite or human-auth package"

# The executor uses wire clients, never signer implementation or human auth.
verify-executor-closure:
	@deps="$$(GOOS=linux go list -deps ./src/executor/cmd/sshgate-executor)" || { echo "verify-executor-closure: go list failed" >&2; exit 1; }; \
	if printf '%s\n' "$$deps" | grep -E '/pkg/signerkit|modernc.org/sqlite|go-webauthn|pquerna/otp' >&2; then \
		echo "verify-executor-closure: forbidden dependency" >&2; exit 1; \
	fi
	@echo "verify-executor-closure: OK"

# verify-lifecycle-closure: pkg/signerkit imports the local lifecycle, so the
# lifecycle must never import signerkit, the hosted packages, SQLite or
# WebAuthn (E62). A no-op until pkg/signerkit/lifecycle exists.
verify-lifecycle-closure:
	@if [ ! -d pkg/signerkit/lifecycle ]; then echo "verify-lifecycle-closure: OK — pkg/signerkit/lifecycle does not exist yet"; exit 0; fi; \
	deps="$$(go list -deps ./pkg/signerkit/lifecycle/...)" || { echo "verify-lifecycle-closure: FAIL — go list could not resolve the lifecycle dependency graph" >&2; exit 1; }; \
	if printf '%s\n' "$$deps" | grep -E '/pkg/signerkit$$|/pkg/signerkit/(hosted|sqlitestore)|modernc.org/sqlite|go-webauthn' >&2; then \
		echo "verify-lifecycle-closure: FAIL — the lifecycle links the packages above" >&2; exit 1; \
	fi; \
	echo "verify-lifecycle-closure: OK — the lifecycle links no signerkit, hosted, SQLite or WebAuthn package"

# verify-dist: the FAST verified-release-channel checks (§11). It deliberately
# does NOT do the reproducible rebuild (that needs the pinned-toolchain download
# and is CI's job, verify-gate.yml, §11.4) — it only confirms, locally and in
# milliseconds, that (a) the committed binary still matches its own published
# .sha256 (binary↔sidecar drift) and (b) VERSION is a single clean line. It
# scopes its claim honestly: source↔binary drift is caught ONLY by CI (NIT-1).
verify-dist:
	@if [ ! -f VERSION ]; then echo "verify-dist: VERSION file is missing" >&2; exit 1; fi
	@# grep -c '' counts LINES (incl. a final partial line), not newline bytes.
	@if [ "$$(grep -c '' VERSION)" -ne 1 ]; then echo "verify-dist: VERSION must be exactly one line" >&2; exit 1; fi
	@if ! printf '%s' "$$(cat VERSION)" | grep -Eq '^v[0-9A-Za-z._+-]+$$'; then \
		echo "verify-dist: VERSION '$$(cat VERSION)' must match ^v[0-9A-Za-z._+-]+\$$" >&2; exit 1; fi
	@if [ ! -f $(DIST_GATE_BIN).sha256 ]; then echo "verify-dist: $(DIST_GATE_BIN).sha256 is missing" >&2; exit 1; fi
	@cd $(DIST_GATE_DIR) && sha256sum -c sshgate-gate-linux-amd64.sha256
	@# Manifest↔VERSION drift guard: the plugin manifest version MUST equal the
	@# VERSION file minus its leading 'v'. Nothing else caught this before, so the
	@# two silently diverged (plugin.json lagged VERSION). No jq dependency — the
	@# preflight gate runs anywhere.
	@pv=$$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' .claude-plugin/plugin.json | head -1); \
	vf=$$(sed 's/^v//' VERSION); \
	if [ -z "$$pv" ]; then echo "verify-dist: could not read version from .claude-plugin/plugin.json" >&2; exit 1; fi; \
	if [ "$$pv" != "$$vf" ]; then \
		echo "verify-dist: plugin.json version '$$pv' != VERSION '$$vf' (manifest must follow VERSION, sans leading v)" >&2; exit 1; fi
	@# MCP Registry pre-tag guard: server.json has exactly two release versions:
	@# its top-level value and packages[0].version. A loose "first version" scan
	@# would miss a stale package value or a duplicate key, so this deliberately
	@# accepts only the canonical two-field layout and fails closed otherwise. No
	@# jq dependency: this fast local gate must run on contributor machines too.
	@vf=$$(sed 's/^v//' VERSION); \
	version_lines=$$(sed -n '/^[[:space:]]*"version"[[:space:]]*:/p' server.json | wc -l | tr -d '[:space:]'); \
	versions=$$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)"[[:space:]]*,\{0,1\}[[:space:]]*$$/\1/p' server.json); \
	version_values=$$(printf '%s\n' "$$versions" | sed '/^$$/d' | wc -l | tr -d '[:space:]'); \
	top_versions=$$(sed -n '1,/"packages"[[:space:]]*:/ { s/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)"[[:space:]]*,\{0,1\}[[:space:]]*$$/\1/p; }' server.json); \
	package_versions=$$(sed -n '/"packages"[[:space:]]*:/,$$ { s/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)"[[:space:]]*,\{0,1\}[[:space:]]*$$/\1/p; }' server.json); \
	top_count=$$(printf '%s\n' "$$top_versions" | sed '/^$$/d' | wc -l | tr -d '[:space:]'); \
	package_count=$$(printf '%s\n' "$$package_versions" | sed '/^$$/d' | wc -l | tr -d '[:space:]'); \
	if [ "$$version_lines" != 2 ] || [ "$$version_values" != 2 ] || [ "$$top_count" != 1 ] || [ "$$package_count" != 1 ]; then \
		echo "verify-dist: server.json must contain exactly one parseable top-level version and one parseable packages[0] version (exactly two version fields total)" >&2; exit 1; \
	fi; \
	if [ "$$top_versions" != "$$vf" ] || [ "$$package_versions" != "$$vf" ]; then \
		echo "verify-dist: server.json versions (top='$$top_versions', package='$$package_versions') must both equal VERSION '$$vf' (sans leading v)" >&2; exit 1; \
	fi; \
	identifier_lines=$$(sed -n '/^[[:space:]]*"identifier"[[:space:]]*:/p' server.json | wc -l | tr -d '[:space:]'); \
	identifier=$$(sed -n 's/^[[:space:]]*"identifier"[[:space:]]*:[[:space:]]*"\([^"]*\)"[[:space:]]*,\{0,1\}[[:space:]]*$$/\1/p' server.json); \
	expected_identifier="https://github.com/andrometiq/sshgate/releases/download/$(VERSION)/sshgate-mcp.mcpb"; \
	if [ "$$identifier_lines" != 1 ] || [ -z "$$identifier" ] || [ "$$identifier" != "$$expected_identifier" ]; then \
		echo "verify-dist: server.json packages[0].identifier must be exactly '$$expected_identifier' (release tag + sshgate-mcp.mcpb asset)" >&2; exit 1; \
	fi
	@# Gemini carries one ordinary hand-set version; MCPB's committed manifest is
	@# a template because `make mcpb` stamps it from VERSION at pack time.
	@vf=$$(sed 's/^v//' VERSION); \
	fv=$$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' gemini-extension.json | head -1); \
	if [ -z "$$fv" ]; then echo "verify-dist: could not read version from gemini-extension.json" >&2; exit 1; fi; \
	if [ "$$fv" != "$$vf" ]; then \
		echo "verify-dist: gemini-extension.json version '$$fv' != VERSION '$$vf' (manifest must follow VERSION, sans leading v)" >&2; exit 1; fi
	@echo "verify-dist: OK — committed gate matches its .sha256; plugin.json, both server.json release versions, the server MCPB release URL, and gemini-extension.json match VERSION (source↔binary is CI's job, §11.4)"

# verify-versions: the T4 version-stamp drift guard. verify-dist proves the
# plugin.json↔VERSION pair; this proves the -X-stamped Go binaries
# (MCP, signers, and on Linux the executor) report VERSION
# too. It BUILDS each with its version flags and RUNS `--version`, because a
# wrong -X symbol path is silently ignored by the linker — only building+running
# proves the stamp reached the binary. A binary reporting "dev" (stamp did not
# land) or any value != VERSION (a reintroduced hardcode) fails the gate. Kept
# out of verify-dist so that target stays build-free; wired into preflight.
verify-versions:
	@vf=$$(cat VERSION 2>/dev/null); \
	if [ -z "$$vf" ]; then echo "verify-versions: VERSION file is missing/empty" >&2; exit 1; fi; \
	tmpdir=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	go build $(MCP_VERSION_FLAGS)           -o "$$tmpdir/sshgate-mcp"             ./src/mcp/cmd/sshgate-mcp || exit 1; \
	go build $(SIGNER_VERSION_FLAGS)        -o "$$tmpdir/sshgate-signer-telegram" ./src/signer/cmd/sshgate-signer-telegram || exit 1; \
	go build $(SIGNER_SERVER_VERSION_FLAGS) -o "$$tmpdir/sshgate-signer-server"   ./src/signer-server/cmd/sshgate-signer-server || exit 1; \
	binaries="sshgate-mcp sshgate-signer-telegram sshgate-signer-server"; \
	if [ "$(EXECUTOR_TARGET)" != "" ]; then \
		go build $(EXECUTOR_VERSION_FLAGS) -o "$$tmpdir/sshgate-executor" ./src/executor/cmd/sshgate-executor || exit 1; \
		binaries="$$binaries sshgate-executor"; \
	fi; \
	fail=0; \
	for b in $$binaries; do \
		got=$$(XDG_RUNTIME_DIR="$$tmpdir/missing-runtime" XDG_CONFIG_HOME="$$tmpdir/config" "$$tmpdir/$$b" --version 2>/dev/null | awk '{print $$NF}'); \
		if [ "$$got" != "$$vf" ]; then \
			echo "verify-versions: FAIL — $$b reports '$$got', expected VERSION '$$vf' (broken -X wiring or a reintroduced hardcoded version)" >&2; \
			fail=1; \
		fi; \
	done; \
	[ $$fail -eq 0 ] || exit 1; \
	echo "verify-versions: OK — $$binaries all report VERSION $$vf"

# verify-repro: the STANDING two-build reproducibility assertion (spec §11.8
# task 14). Builds the gate TWICE with the SHARED flag set (GATE_BUILD_FLAGS)
# on the LOCAL toolchain into throwaway scratch paths — never bin/, never
# dist/ — and fails loudly if the two hashes differ. This catches flag-set
# nondeterminism regressions (a dropped -buildid= / -buildvcs=false, a stray
# env-sensitive flag) at preflight time, before push; CROSS-MACHINE
# reproducibility of the COMMITTED artifact (pinned toolchain, rebuild vs
# committed bytes) stays CI's job (verify-gate.yml, §11.4).
verify-repro:
	@tmpdir=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build $(GATE_BUILD_FLAGS) -o "$$tmpdir/gate-a" ./src/gate/cmd/sshgate-gate || exit 1; \
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build $(GATE_BUILD_FLAGS) -o "$$tmpdir/gate-b" ./src/gate/cmd/sshgate-gate || exit 1; \
	ha=$$(sha256sum "$$tmpdir/gate-a" | awk '{print $$1}'); \
	hb=$$(sha256sum "$$tmpdir/gate-b" | awk '{print $$1}'); \
	if [ "$$ha" != "$$hb" ]; then \
		echo "verify-repro: FAIL — two identical-flag gate builds hashed differently ($$ha vs $$hb): GATE_BUILD_FLAGS has a nondeterminism regression" >&2; exit 1; fi; \
	echo "verify-repro: OK — two local gate builds byte-identical ($$ha) (cross-machine repro vs the committed artifact is CI's job, §11.4)"

# ---------------------------------------------------------------------------
# MCPB bundle — the A2 artifact for Smithery + the Official MCP Registry
# ---------------------------------------------------------------------------
# `make mcpb` packs packaging/mcpb/ into a single sshgate-mcp.mcpb: a zip (the
# documented MCPB format) with manifest.json at the archive ROOT and one
# sshgate-mcp binary per OS+arch under server/bin/, chosen at runtime by
# server/sshgate-mcp-launch.sh (MCPB's platform_overrides key on OS only — there
# is no arch selector in the manifest spec, so a launcher does the arch pick).
#
# Reproducible by construction: CGO-free deterministic Go builds (-trimpath
# -buildid=, VERSION stamped via -X) into a staging tree, then a NORMALIZED zip
# (fixed mtimes via SOURCE_DATE_EPOCH, sorted entries, -X to drop uid/gid/extra
# attrs). release.yml and publish-mcp.yml both call this and MUST get
# byte-identical output, so publish-mcp can prove the Release asset whose sha256
# it injects into server.json IS the reproducible build.
#
# We pack the documented zip layout directly instead of `npx @anthropic-ai/mcpb
# pack`: the official packer needs network at build time and stamps live mtimes
# (non-reproducible), either of which would break that byte-identical cross-check.
MCPB_DIR    := packaging/mcpb
MCPB_OUTDIR := $(MCPB_DIR)/dist
MCPB_STAGE  := $(MCPB_OUTDIR)/bundle
MCPB_BUNDLE := $(MCPB_OUTDIR)/sshgate-mcp.mcpb
# Fixed timestamp for reproducible zips (2020-01-01 UTC; DOS zip can't encode
# pre-1980). Override SOURCE_DATE_EPOCH to pin a different value.
SOURCE_DATE_EPOCH ?= 1577836800
MCPB_MCP_BUILD_FLAGS := -trimpath -ldflags '-s -w -buildid= -X $(MCP_PKG).Version=$(VERSION)' -buildvcs=false

mcpb:
	@command -v zip >/dev/null 2>&1 || { echo "mcpb: 'zip' is required (Info-ZIP)" >&2; exit 1; }
	@command -v jq  >/dev/null 2>&1 || { echo "mcpb: 'jq' is required" >&2; exit 1; }
	@if [ -z "$(VERSION)" ]; then echo "mcpb: VERSION is empty" >&2; exit 1; fi
	rm -rf "$(MCPB_STAGE)"
	mkdir -p "$(MCPB_STAGE)/server/bin"
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 GOAMD64= GOEXPERIMENT= go build $(MCPB_MCP_BUILD_FLAGS) -o "$(MCPB_STAGE)/server/bin/sshgate-mcp-linux-amd64"  ./src/mcp/cmd/sshgate-mcp
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 GOAMD64= GOEXPERIMENT= go build $(MCPB_MCP_BUILD_FLAGS) -o "$(MCPB_STAGE)/server/bin/sshgate-mcp-linux-arm64"  ./src/mcp/cmd/sshgate-mcp
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 GOAMD64= GOEXPERIMENT= go build $(MCPB_MCP_BUILD_FLAGS) -o "$(MCPB_STAGE)/server/bin/sshgate-mcp-darwin-amd64" ./src/mcp/cmd/sshgate-mcp
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 GOAMD64= GOEXPERIMENT= go build $(MCPB_MCP_BUILD_FLAGS) -o "$(MCPB_STAGE)/server/bin/sshgate-mcp-darwin-arm64" ./src/mcp/cmd/sshgate-mcp
	install -m 0755 "$(MCPB_DIR)/server/sshgate-mcp-launch.sh" "$(MCPB_STAGE)/server/sshgate-mcp-launch.sh"
	@# manifest.json at the archive ROOT, version stamped from VERSION (sans 'v')
	@# so the bundle can never disagree with the repo.
	@vf=$$(sed 's/^v//' VERSION); \
	jq --arg v "$$vf" '.version = $$v' "$(MCPB_DIR)/manifest.json" > "$(MCPB_STAGE)/manifest.json"
	@# Reproducible archive: normalize modes (zip records them in the central
	@# directory, and `go build`/`jq >` output modes follow the builder's umask
	@# — an 002/077 umask would silently change the bundle hash), pin every
	@# mtime, then zip sorted entries with no uid/gid/extra attrs (-X) and no
	@# directory entries (-D). manifest.json 0644; everything under server/ is
	@# executable (launcher + binaries) → 0755.
	find "$(MCPB_STAGE)" -type d -exec chmod 0755 {} +
	chmod 0644 "$(MCPB_STAGE)/manifest.json"
	find "$(MCPB_STAGE)/server" -type f -exec chmod 0755 {} +
	find "$(MCPB_STAGE)" -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} +
	rm -f "$(MCPB_BUNDLE)"
	cd "$(MCPB_STAGE)" && find . -type f | LC_ALL=C sort | sed 's|^\./||' | zip -q -X -D "$(abspath $(MCPB_BUNDLE))" -@
	@echo "mcpb: built $(MCPB_BUNDLE) (VERSION=$(VERSION))"
	@sha256sum "$(MCPB_BUNDLE)"
	@unzip -l "$(MCPB_BUNDLE)" | awk '{print $$4}' | grep -qx 'manifest.json' \
		&& echo "mcpb: OK — manifest.json is at the archive root" \
		|| { echo "mcpb: FAIL — manifest.json is not at the archive root" >&2; exit 1; }

# gitleaks scans the commits that would be pushed (origin/main..HEAD) for
# secrets. Skips with a loud note if gitleaks is not installed — CI must have
# it. Scanning the push delta (not full history) keeps intentional test
# fixtures on other branches from failing an unrelated push.
gitleaks:
	@if command -v gitleaks >/dev/null 2>&1; then \
		if git rev-parse --verify -q origin/main >/dev/null 2>&1; then \
			gitleaks detect --no-banner -c .gitleaks.toml --log-opts="origin/main..HEAD"; \
		else \
			gitleaks detect --no-banner -c .gitleaks.toml; \
		fi; \
	else \
		echo "gitleaks: NOT INSTALLED — install before pushing (https://github.com/gitleaks/gitleaks)"; \
	fi

test-journey:
	scripts/test-journey.sh

# e2e: the full end-to-end strategy. Everything in preflight, plus the Docker
# integration suite (real gate deploy + read / write-denial over SSH against a
# live sshd), the keyless-startup smoke, and the installed user journey.
# Run on a disposable amd64 Linux Docker host before cutting a release.
e2e: preflight test-integration smoke test-journey
	@echo "e2e: OK — full end-to-end strategy passed"

# smoke: the headless fresh-user regression — the MCP server must start with
# no config/key (Tier-1 first-run) instead of dying and killing the tool surface.
smoke:
	@bash scripts/smoke-fresh-install.sh

.PHONY: test-fidelity-smoke test-fidelity selftest-fidelity
test-fidelity-smoke:
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' 0; \
	{ go test -race -count=1 -timeout=30m -tags=jail_e2e ./src/gate/confine -v -run '^TestFidelitySmoke$$' && \
	  go test -race -count=1 -timeout=30m -tags=jail_e2e ./src/gate/cmd/sshgate-gate -v -run '^TestFidelitySmokeDaemonRead$$'; echo $$? > "$$tmp/status"; } 2>&1 | tee "$$tmp/log"; tee_st=$$?; \
	[ -f "$$tmp/status" ] && [ "$$(cat "$$tmp/status")" = 0 ] && [ "$$tee_st" = 0 ] || exit 1; \
	! grep -qE -- '--- SKIP|no tests to run' "$$tmp/log" || exit 1; \
	grep -qE '^--- PASS: TestFidelitySmoke( |$$)' "$$tmp/log" && grep -qE '^--- PASS: TestFidelitySmokeDaemonRead( |$$)' "$$tmp/log"

selftest-fidelity:
	go test -race -count=1 -v ./internal/fidelity
	go test -race -count=1 -v ./src/gate/cmd/sshgate-gate -run '^(TestFidelityDaemonGrammarCoverage|TestFidelityTargetStatusCapture|TestProjectDockerPs)$$'

# Full Phase 6/7 fidelity: smoke subset + mandatory direct-confinement diagnostics
# + all ordinary corpus occurrences + all 8 systemctl / 7 docker daemon verbs
# + Go-CLI (docker 50MiB logs/stats, kubectl ordinary) at native ABI and ABI 1.
test-fidelity:
	@if [ -n "$(FIDELITY_EVIDENCE_DIR)" ] && [ -e "$(FIDELITY_EVIDENCE_DIR)" ] && [ -n "$$(ls -A "$(FIDELITY_EVIDENCE_DIR)" 2>/dev/null)" ]; then \
		echo "test-fidelity: refusing reuse of non-empty FIDELITY_EVIDENCE_DIR=$(FIDELITY_EVIDENCE_DIR)" >&2; exit 1; \
	fi; \
	tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' 0; \
	log="$$tmp/log"; json="$$tmp/events.jsonl"; : > "$$json"; fail=0; inv=0; \
	go mod download || { echo "test-fidelity: go mod download failed" >&2; exit 1; }; \
	run_fid() { \
		inv=$$((inv + 1)); st="$$tmp/status-$$inv"; ij="$$tmp/json-$$inv"; ie="$$tmp/stderr-$$inv"; il="$$tmp/log-$$inv"; \
		{ "$$@"; echo $$? > "$$st"; } 2>"$$ie" | tee "$$ij" >/dev/null; tee_st=$$?; \
		[ -f "$$st" ] && [ "$$(cat "$$st")" = 0 ] && [ "$$tee_st" = 0 ] || fail=1; \
		go run ./scripts/jailmut -render-json "$$ij" > "$$il" || fail=1; \
		cat "$$ie" >> "$$il" || fail=1; \
		[ ! -s "$$ie" ] || fail=1; \
		tee -a "$$log" < "$$il" || fail=1; \
		cat "$$ij" >> "$$json" || fail=1; \
	}; \
	run_fid go test -json -race -count=1 -timeout=30m -tags=jail_e2e ./src/gate/confine -v -run '^(TestFidelitySmoke|TestFidelityDirectDiagnostics)$$'; \
	run_fid go test -json -race -count=1 -timeout=45m -tags=jail_e2e ./src/gate/cmd/sshgate-gate -v -run '^(TestFidelitySmokeDaemonRead|TestFidelityFull|TestFidelityFullDaemonRead|TestFidelityGoCLI)$$'; \
	grep -qE '^FAIL|--- SKIP|no tests to run' "$$log" && fail=1; \
	for t in TestFidelitySmoke TestFidelityDirectDiagnostics TestFidelitySmokeDaemonRead TestFidelityFull TestFidelityFullDaemonRead TestFidelityGoCLI; do \
		grep -qE -- "^--- PASS: $$t( |$$)" "$$log" || { echo "test-fidelity: no PASS line for $$t" >&2; fail=1; }; \
	done; \
	if [ -n "$(FIDELITY_EVIDENCE_DIR)" ]; then \
		mkdir -p "$(FIDELITY_EVIDENCE_DIR)" && chmod 0700 "$(FIDELITY_EVIDENCE_DIR)" && \
		cp "$$json" "$(FIDELITY_EVIDENCE_DIR)/raw.jsonl" && \
		cp "$$log" "$(FIDELITY_EVIDENCE_DIR)/rendered.log" && \
		cp "$$tmp"/status-* "$(FIDELITY_EVIDENCE_DIR)/" 2>/dev/null || true; \
		cp "$$tmp"/stderr-* "$(FIDELITY_EVIDENCE_DIR)/" 2>/dev/null || true; \
		printf '%s\n' "$$fail" > "$(FIDELITY_EVIDENCE_DIR)/final.status"; \
	fi; \
	[ $$fail = 0 ] || { echo "test-fidelity: FAILED" >&2; exit 1; }; \
	echo "test-fidelity: OK (all smoke, direct-diagnostic, ordinary, daemon, and Go-CLI roots passed)"

# Source overlays affect only code compiled into the selected test binary.
.PHONY: test-srcmut selftest-srcmut
test-srcmut:
	SRCMUT='$(SRCMUT)' SRCMUT_EVIDENCE_DIR='$(SRCMUT_EVIDENCE_DIR)' go run ./scripts/srcmut -timeout 30m -workers "$${SRCMUT_WORKERS:-0}"

selftest-srcmut:
	go test -count=1 -timeout 30m ./scripts/srcmut ./scripts/srcmut/execwrap ./internal/srcmut

# Opt-in: disposable privileged container, never the operator's user manager.
.PHONY: test-install-smoke
test-install-smoke:
	bash tests/install-smoke/run.sh
