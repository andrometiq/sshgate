# SSHGate integration test target

A throwaway OpenSSH server in a container that real `ssh` clients can connect
to. Used by Go integration tests to exercise SSHGate end-to-end against a live
sshd rather than a mock.

## Boot

```sh
cd tests/integration && docker compose up -d
```

Or from the repo root:

```sh
docker compose -f tests/integration/docker-compose.yml up -d
```

## Tear-down

```sh
docker compose -f tests/integration/docker-compose.yml down -v
```

`-v` removes the anonymous volumes the image creates; keys live on the host
under `fixtures/keys/` and are unaffected.

## Why `linuxserver/openssh-server`

- Rootless: runs sshd as a non-root user (`PUID=1000`).
- Pubkey-auth and a pre-created login user out of the box — set `USER_NAME`
  and point `PUBLIC_KEY_FILE` at a mounted key, no `useradd`/`sshd_config`
  scripting needed.
- Well-maintained, multi-arch, no surprises.

## Notes

- SSH listens on host port **2222** (not 22) to avoid clashing with the host's
  own sshd. The container also listens on 2222 internally — that's the image
  default, no `Port` override needed.
- `fixtures/keys/` is empty in git (just a `.gitkeep`). Test setup code in
  Phase 1 generates a fresh `sshgate_ed25519` keypair into it before bringing
  the container up; tear-down deletes the keys.
- Lifecycle is automated: the Go test helpers (`helpers_test.go`) spawn and
  stop the container via `docker compose` themselves (falling back to
  `docker-compose`, and skipping the suite when neither is available). The
  manual commands above remain useful for debugging a hung container.

## The hosted signer in a browser

`hosted_browser_linux_test.go` walks through the pages of the hosted signer as its
operators do, in a real headless Chromium with a virtual passkey: the built server with
the flags of its systemd unit, a TLS proxy, a laptop in hosted mode, and the container
above as the server. `browser_linux_test.go` drives the browser over a pipe, with the
standard library alone.

```sh
SSHGATE_BROWSER=1 go test -tags=integration -count=1 -timeout 20m -v ./tests/integration -run TestHostedBrowser
```

It is skipped without `SSHGATE_BROWSER=1`, and where there is no Chromium
(`SSHGATE_CHROMIUM` names one that is not in `PATH`). `SSHGATE_BROWSER_SHOTS` names a
folder for pictures of every page, in the size of a desktop and of a phone.
`TestHostedBrowserExpiredRequest` waits five minutes for a request to end.

## The fleet, without Docker

The tests of the server list (`serverlist_linux_test.go`, `servers_command_linux_test.go`),
of the read lease (`read_lease_linux_test.go`), of the AI check (`ai_check_linux_test.go`) and of an agent's own requests
(`ask_linux_test.go`) need no container. They build the CLI, the MCP server, both signers and the gate from
this tree and run them as separate processes:

- `fleet_linux_test.go` has the machines: SSH servers in the test process, each with
  its own host keys and accounts, which start the gate as sshd does. The gate reads
  the host keys below `/etc/ssh`, so each machine gets its own there, in a user and
  mount namespace. Without unprivileged user namespaces (stock Ubuntu 24.04) the
  tests are skipped. The CI job `server-list` allows them and fails on a skip.
- `fleet_signers_linux_test.go` has the local signer with the fake Telegram of
  `tests/journey/faketg`, and the hosted signer over HTTP. `eachSigner` runs a test
  with both, and `card` is a request as the person sees it.
- `sshd_fleet_linux_test.go` has the machines of the last two: this machine's own
  `sshd`, one process for each connection, without root and with a home folder of its
  own. The tests reach it with the MCP server, the executor and plain `ssh`. These tests
  are skipped where there is no `sshd`.
- `ask_linux_test.go` has a login with a shell and an `ssh-agent`. It runs the ssh
  configuration and the commands of `docs/install-step-by-step.md` as they stand there, so a
  change of that text is tested too. It needs `curl` and `jq`.
- Tests with v0.3 programs build them from their commit, and are skipped in a clone
  that doesn't have it.

```sh
go test -tags=integration ./tests/integration -run 'TestServerList|TestServersEnroll|TestServersLease|TestAdd|TestReadLease|TestAsk|TestAICheck'
```

To see one of them fail, change the product code in an overlay, for the test and for
the programs that it builds: `GOFLAGS=-overlay=/path/to/overlay.json go test …`.
