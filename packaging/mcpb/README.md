# MCPB bundle (`sshgate-mcp.mcpb`)

This directory is the source for SSHGate's [MCPB](https://github.com/anthropics/mcpb)
bundle — the single-file artifact meant to be listed on the
[Official MCP Registry](https://registry.modelcontextprotocol.io) (via
[`server.json`](../../server.json)) and installable on Smithery and any MCPB-aware
client. Tagged releases (starting with `v0.2.0`) attach the reproducible bundle
to GitHub Releases and publish `server.json`; you can also build it locally. It
bundles **only** the MCP client half
(`sshgate-mcp`); the signer daemon, per-server gate provisioning, and (for Linux
async execution) the `sshgate-executor` user service are still prerequisites
(see [`INSTALL.md`](../../INSTALL.md)). On macOS or installs without
`sshgate-executor`, `async:true` returns `executor_unavailable` while
synchronous tools work normally.

## Layout

| Path | Committed? | What it is |
|---|---|---|
| `manifest.json` | yes | MCPB manifest template (`manifest_version` 0.3, `server.type` `binary`, 13 tool declarations, `user_config.signer_sock` and `user_config.executor_sock`). Its `version` is re-stamped from the repo `VERSION` at pack time. |
| `server/sshgate-mcp-launch.sh` | yes | Launcher. MCPB `platform_overrides` key on OS only, so this picks the `sshgate-mcp-<os>-<arch>` binary from `server/bin/` at runtime and `exec`s it. |
| `dist/` | no (gitignored) | Build output: the cross-compiled binaries and the packed `sshgate-mcp.mcpb`. |

## Build

Needs Go, `zip` (Info-ZIP) and `jq` on `PATH`.

```sh
make mcpb        # → packaging/mcpb/dist/sshgate-mcp.mcpb
```

The target cross-builds `sshgate-mcp` for linux/darwin × amd64/arm64
(`CGO_ENABLED=0`, deterministic `-trimpath -buildid=`, `VERSION` stamped via
`-X`), stamps the manifest version, and packs a **reproducible** zip (fixed
mtimes via `SOURCE_DATE_EPOCH`, sorted entries, no uid/gid/extra attributes) with
`manifest.json` at the archive root. `make mcpb` run twice produces a
byte-identical bundle — which is what lets `publish-mcp.yml` prove the SHA-256 it
injects into `server.json` matches the GitHub Release asset. `release.yml`
attaches the bundle to the Release; `publish-mcp.yml` publishes the metadata.
The committed `server.json` deliberately carries an all-zero `fileSha256`
placeholder: `publish-mcp.yml` replaces it with the real hash at publish time
and refuses to run if the placeholder is missing.

The documented zip layout is packed directly rather than via `npx
@anthropic-ai/mcpb pack`, because the official packer needs network at build time
and records live mtimes (non-reproducible) — either of which would break the
byte-identical release↔publish cross-check.
