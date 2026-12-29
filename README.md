# sicli

`sicli` is a Go monorepo for service CLIs.

Hast, OpenPencil and Penpot use the official [Go MCP SDK](https://github.com/modelcontextprotocol/go-sdk)
on Linux, macOS and Windows. Each archive contains one standalone command.
Use `--json` or `--ndjson` before or after a command, for example `ping --json`,
`ls --resources --prompts --ndjson` or `tool call TOOL --arg limit=3 --json`.

## Structure

- `cmd/` contains release command entrypoints (`sicli`, `hast`, `openpencil`, `penpot`, `paseo-bridge`, `aityp`, `netcup`).
- `internal/hastrt/` exposes Hast MCP tools, resources and prompts with Bearer auth and write guards.
- `internal/penpotrt/` handles Penpot authentication, server RPC, MCP tools, and the local Chromium bridge.
- `internal/paseobridgert/` binds Paseo Bridge OpenAPI 3.1, scoped Bearer auth, E2EE, and send safety to Restish.
- `internal/aityprt/` binds the bundled Dodo Container Mirror OpenAPI 3.1 to Restish.
- `internal/netcuprt/` binds the bundled Netcup SCP REST API v1 OpenAPI 3.1, OAuth2 device-code auth, and write guards to Restish.
- `internal/cli/` contains JSON helpers used by the `sicli` registry command.
- `services/` contains service registrations and command-surface metadata.

## Hast AIP MCP (`hast`)

`hast` discovers the tools, resources and prompts available to the selected key at
`https://backend.hast.so/api/public/v1/mcp`, following the
[MCP guide](https://hast.so/zh-CN/docs/mcp). Saved AIP Agents are represented by
Webhooks; `post_webhooks` creates one. Tool availability depends on the key's
Profile and scopes. Agent configuration requires `webhooks:read`; creating,
updating and invoking Agents requires `webhooks:write`.

```sh
hast auth login --mode key
hast auth status
hast context list
hast --context work auth login --mode key
hast ls
hast --help
hast get_models --json
```

Credentials remain at `$XDG_CONFIG_HOME/sicli/hast/config.toml`, mode `0600`.

## OpenPencil Cloud (`openpencil`)

`openpencil` connects to `https://cloud.openpencil.dev/mcp` over Streamable HTTP.
Use `--endpoint` or `OPENPENCIL_MCP_URL` to override the saved URL. Select a
separate login with `--context` or `OPENPENCIL_CONTEXT`.

### Install

On Windows, verify the amd64 or arm64 ZIP and extract `openpencil.exe` to a directory on `PATH`.
On Linux or macOS, download and verify the release archive, then install the binary to
`~/.local/bin`. Add that directory to your `PATH` if needed.

```sh
(
  set -eu
  version=0.4.0
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) echo "This install script requires Linux or macOS" >&2; exit 1 ;;
  esac
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "Unsupported CPU architecture" >&2; exit 1 ;;
  esac
  archive="openpencil_${version}_${os}_${arch}.tar.gz"
  release="https://github.com/fewensa/sicli/releases/download/v${version}"
  scratch="$(mktemp -d)"
  trap 'rm -rf "$scratch"' EXIT
  cd "$scratch"
  curl -fsSLO "$release/$archive"
  curl -fsSLO "$release/checksums.txt"
  awk -v file="./$archive" '$2 == file { print; found=1 } END { if (!found) exit 1 }' checksums.txt > archive.sha256
  shasum -a 256 -c archive.sha256
  tar -xzf "$archive" openpencil
  mkdir -p "$HOME/.local/bin"
  install -m 755 openpencil "$HOME/.local/bin/openpencil"
)
"${HOME}/.local/bin/openpencil" --version
```

### Authenticate and use tools

`openpencil auth login` opens OpenPencil in a browser and completes OAuth with
PKCE through a loopback callback. Run it on the machine where the browser can
reach that callback. The CLI requests `offline_access` when advertised and uses
the refresh token before expiry or once after a 401. Run `openpencil auth login`
again if refresh fails or you have only the old `tokens.json`. Each context
stores credentials in `oauth_token.json` and serializes refresh across processes.

```sh
openpencil --help
openpencil auth login
openpencil auth status
openpencil tool list --json
openpencil ls --tools
openpencil TOOL_NAME --help
openpencil tool call TOOL_NAME --args-file args.json --json
openpencil auth logout
```

`tool list --json` fetches the tools available to your account, including their
input schemas. Use a tool name from that output and put the arguments required
by its schema in `args.json`. Alternatively, pass `--args-json` or repeat `--arg key=value`.

For automation with an existing OpenPencil OAuth access token, pipe it from
your secret store to `openpencil auth login --non-interactive`. A manually
provided token cannot refresh automatically. The CLI
stores the token with mode `0600` under `sicli/openpencil` in your user config
directory (`${XDG_CONFIG_HOME:-$HOME/.config}` on Linux or
`~/Library/Application Support` on macOS). `auth logout` clears the local token.

## Penpot (`penpot`)

`penpot` supports Penpot 2.19.5 server RPC, MCP tools, and a local headless
Chromium canvas. Download the `penpot_<version>_<os>_<arch>.tar.gz` archive
for Linux or macOS (amd64 or arm64), verify it against `checksums.txt`,
and install `penpot` into `~/.local/bin`. [GitHub Releases](https://github.com/fewensa/sicli/releases)

Named contexts keep their own instance and credentials.

### Sign in

In a terminal, `penpot auth login` prompts for `Penpot Base URL [<default>]:`
before asking for credentials in any mode. Press Enter to use the current
context's saved URL or, for a new context, `https://design.penpot.app`.
Enter an HTTPS URL for a self-hosted instance, such as
`https://selfhosted.example.test`. HTTP is allowed for `localhost` and
`127.0.0.1`.

The URL prompt is skipped when you supply `--base-url` or
`PENPOT_BASE_URL`, use `--non-interactive` or `--password-stdin`, or pipe
stdin. In those cases the URL comes from `--base-url`, then
`PENPOT_BASE_URL`, then the current context's saved URL, then
`https://design.penpot.app`.

- `penpot auth login` prompts for your email and password. It reuses a
  valid Personal Access Token for the selected instance or creates one with
  no expiration. For scripts, pipe the password to
  `penpot auth login --email EMAIL --password-stdin`.
- `penpot auth login --mode token` accepts a single Personal Access Token
  at a hidden prompt. For scripts, pipe the token to
  `penpot auth login --mode token --non-interactive`.
- `penpot auth login --mode key` accepts an MCP key or the full MCP URL
  from Penpot Integrations. `penpot auth login --non-interactive` retains
  the key-only stdin workflow. A full MCP URL selects its own instance
  even if you entered another Base URL. A bare key uses the selected Base URL.

Password and PAT login also set up the MCP key and enable MCP on your
Penpot account. Existing key-only configs keep working for MCP tools. Use
`penpot auth status --json` to check `mcp_ready` and `rpc_ready`.

```sh
penpot context use cloud
penpot --base-url https://design.penpot.app auth login --mode token
penpot auth status --json
penpot context use default
```

Credentials are stored in `$XDG_CONFIG_HOME/sicli/penpot/config.toml` with
file mode `0600` and directory mode `0700`. Named contexts live under
`contexts/NAME/`. Each credential stays bound to its saved instance.
`penpot auth login` is required again if an older config has credentials
without a saved `base_url`.
`penpot auth logout` clears the local credentials for the selected context.

### Manage teams, projects, and files

```sh
penpot team list --json
penpot project list
penpot project create --name 'New project' --team-id TEAM_ID
penpot file list --project-id PROJECT_ID
penpot file create --project-id PROJECT_ID --name 'New file' --json
penpot file get --id FILE_ID
penpot file get --id FILE_ID --raw > file.json
penpot file url --id FILE_ID --page-id PAGE_ID
```

RPC commands require a PAT and work without a browser. Project list and
create use the default or only team when you omit `--team-id`. Project
and file commands also support `rename --id ID --name NAME` and
`delete --id ID`. File get defaults to compact metadata and a page list.
Use `--raw` for the full file JSON. File create and file URL return a
workspace URL. All RPC commands support `--json`.

### Run canvas tools

```sh
penpot bridge start --file-id FILE_ID --wait-timeout 30s
penpot bridge status --json
penpot ls
penpot tool list --json
penpot inspect execute_code
penpot tool call TOOL_NAME --args-file args.json --json
penpot bridge stop
```

Bridge start opens a separate Chromium profile and waits for Penpot MCP to
report the target file. It opens the file's first page by default.
Use `--page-id PAGE_ID` to select a page and wait for that exact page. Each start replaces the
previous local bridge. Run `penpot bridge stop` to close Chromium and
remove its temporary profile.

Set `PENPOT_BROWSER_BIN` to use a specific executable. Otherwise the bridge
looks for Chrome, Chromium, Edge, Brave, or Vivaldi on `PATH`, then checks
standard macOS application locations. If it finds no system browser, it
downloads the pinned Chrome for Testing Headless Shell (158.0.8127.107),
verifies its SHA-256 checksum, and caches it under
`$XDG_CACHE_HOME/sicli/penpot/browser/` for later starts.

The bridge keeps its state at `$XDG_CACHE_HOME/sicli/penpot/bridge/state.json`.
Status and stop work even after you sign out.

## Paseo Bridge (`paseo-bridge`)

Commands are generated from `<base-url>/api/v1/openapi.json`; the default origin
is `https://paseo-bridge.kahub.in`.

```sh
paseo-bridge auth login --mode token
paseo-bridge auth status
paseo-bridge status list-host-status -o json
paseo-bridge agents list-agents --host HOST -o json
PASEO_BRIDGE_WRITE_MODE=write paseo-bridge send send-message HOST AGENT 'prompt: hello'
```

Config is stored at `$XDG_CONFIG_HOME/sicli/paseo-bridge/config.toml`, mode `0600`.
Legacy `~/.config/aicli/paseo-bridge/` trees are migrated automatically on first run.

## Dodo Container Mirror (`aityp`)

`aityp` uses the public, read-only [Dodo Container Mirror API](https://docker.aityp.com/manage/api).
Download the `aityp` archive for Linux, macOS, or Windows from
[GitHub Releases](https://github.com/fewensa/sicli/releases). The standalone
binary includes its OpenAPI spec and needs no credentials.

```sh
aityp image --search nginx --site docker.io --platform linux/amd64 -o json
aityp latest -f 'body.results' -o table
aityp email user@example.com
aityp website
aityp --help
```

The API URL is selected from `--base-url`, `AITYP_BASE_URL`, the selected
context's `base_url` in `config.toml`, then `https://docker.aityp.com`, in that
order. Use HTTPS. Plain HTTP is allowed for `localhost` and `127.0.0.1`.

Set `base_url = "https://docker.aityp.com"` in
`$XDG_CONFIG_HOME/sicli/aityp/config.toml` (defaults to
`~/.config/sicli/aityp/config.toml`). Named contexts use
`contexts/NAME/config.toml` under the same directory. Run `aityp context list`,
`aityp context current`, or `aityp context use NAME` to manage the selection.
Use `aityp --context NAME image --search nginx` or `AITYP_CONTEXT` for an override.

## Netcup SCP (`netcup`)

`netcup` wraps the full [Netcup Server Control Panel (SCP) REST API v1](https://www.servercontrolpanel.de/scp-core/api/v1/openapi)
using its bundled OpenAPI 3.1 specification (86 endpoints across 12 command groups:
`servers`, `disks`, `firewalls`, `iso`, `images`, `metrics`, `networking`, `snapshots`,
`tasks`, `users`, `encryption-keys`, and `misc`).

### Authenticate

`netcup auth login` uses the Netcup SCP OAuth2 Device Authorization Flow
(`https://www.servercontrolpanel.de/realms/scp`, client `scp`, scope `offline_access openid`)
and saves tokens with automatic access-token refresh.

```sh
netcup auth login
netcup auth status
netcup auth whoami
netcup auth logout
```

To import an existing offline refresh token instead of running the device flow:

```sh
netcup auth login --mode token
```

Credentials are stored in `$XDG_CONFIG_HOME/sicli/netcup/config.toml` with file mode `0600`.
Named contexts use `contexts/NAME/config.toml` (`netcup context list`, `netcup context current`,
`netcup context use NAME`, or `--context NAME` / `NETCUP_CONTEXT`).

### Examples and write safety

```sh
netcup misc ping
netcup servers list -o json
netcup servers get SERVER_ID -o json
netcup disks list SERVER_ID -o json
netcup firewalls get SERVER_ID MAC -o json
netcup iso list SERVER_ID -o json
netcup tasks list -o json
```

By default `NETCUP_WRITE_MODE` is `readonly`, which blocks mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`).
Set `NETCUP_WRITE_MODE=write` for non-destructive mutations (power actions, ISO attach/detach, firewall updates,
snapshots, rDNS, metadata updates), or `NETCUP_WRITE_MODE=destructive` for destructive operations (`DELETE`,
disk formatting, image installation, snapshot revert).

## Build and verify

```sh
just verify
just test-hast
just test-openpencil
just test-penpot
just test-paseo-bridge
just test-aityp
just test-netcup
just test-release
just build-hast
```

Release binaries are static (`CGO_ENABLED=0`) and built with stripped symbols.
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for embedded dependency notices.
