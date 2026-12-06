# sicli

`sicli` is a Go monorepo for service CLIs.

MCP services use the pinned [mcp2cli](https://github.com/mcp2cli/source-code) runtime
shipped in their release archive. Users install one command per service.

## Structure

- `cmd/` contains release command entrypoints (`sicli`, `hast`, `openpencil`, `penpot`, `paseo-bridge`, `aityp`).
- `internal/hastrt/` exposes Hast MCP tools, resources and prompts with Bearer auth and write guards.
- `internal/penpotrt/` connects to Penpot MCP with per-context tokens and a loopback proxy.
- `internal/paseobridgert/` binds Paseo Bridge OpenAPI 3.1, scoped Bearer auth, E2EE, and send safety to Restish.
- `internal/aityprt/` binds the bundled Dodo Container Mirror OpenAPI 3.1 to Restish.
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
It is available as a standalone Linux or macOS binary for amd64 and arm64.

### Install

Download and verify the release archive, then install the binary to
`~/.local/bin`. Add that directory to your `PATH` if needed.

```sh
(
  set -eu
  version=0.4.0
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) echo "OpenPencil archives are available for Linux and macOS" >&2; exit 1 ;;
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
reach that callback. The runtime requests the scopes advertised by OpenPencil,
which include document read and write access. Sign in again when the access
token expires. See the [protected resource metadata](https://cloud.openpencil.dev/.well-known/oauth-protected-resource/mcp)
and [authorization server metadata](https://cloud.openpencil.dev/.well-known/oauth-authorization-server/api/auth).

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
by its schema in `args.json`. Run `tool list` again to refresh the cached
command list after changing accounts.

For automation with an existing OpenPencil OAuth access token, pipe it from
your secret store to `openpencil auth login --non-interactive`. The runtime
stores the token with mode `0600` under `sicli/openpencil` in your user config
directory (`${XDG_CONFIG_HOME:-$HOME/.config}` on Linux or
`~/Library/Application Support` on macOS). `auth logout` clears the local token.

## Penpot MCP (`penpot`)

`penpot` connects to Penpot 2.19.5 over Streamable HTTP. Download the
`penpot_<version>_<os>_<arch>.tar.gz` archive for Linux or macOS (amd64 or arm64)
from [GitHub Releases](https://github.com/fewensa/sicli/releases), verify it
against `checksums.txt`, and install `penpot` into `~/.local/bin`.

The default instance is `https://penpot.iprtapp.com`. To select another instance,
use `--base-url` or `PENPOT_BASE_URL` when you log in. A named context keeps
that instance and its token separate from your default login.

```sh
penpot auth login --mode password
penpot context use cloud
penpot --base-url https://design.penpot.app auth login --mode key
penpot auth status
penpot ls
penpot tool list --json
penpot inspect execute_code
penpot tool call TOOL_NAME --args-file args.json --json
penpot context use default
```

Password login reuses or creates an MCP token and enables MCP on the account.
For scripted password login, pipe the password to
`penpot auth login --email EMAIL --password-stdin`. For key login, paste the
MCP key or full MCP URL from Penpot Integrations at the hidden prompt. You
can also pipe either form to `penpot auth login --non-interactive`. A full URL
selects its own instance, and each saved token stays bound to its instance.

Credentials are stored in `$XDG_CONFIG_HOME/sicli/penpot/config.toml` (mode
`0600`), with named contexts under `contexts/NAME/`. `auth logout` clears the
local token. Tools can edit designs when the saved token grants access.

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

## Build and verify

```sh
just verify
just test-hast
just test-openpencil
just test-penpot
just test-paseo-bridge
just test-aityp
just test-release
just build-hast
```

Release binaries are static (`CGO_ENABLED=0`) and built with stripped symbols.
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for embedded dependency notices.
