#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/test home" CODEX_HOME="$work/codex"
export XDG_CONFIG_HOME="$HOME/.config" PSY_MCP_HOME="$HOME/.psy/mcp-ts"
export PSY_MCP_KEYSTORE_DIR="$HOME/keys" PSY_MCP_INSTALL_DIR="$HOME/bin"
export PSY_CONFIG="$PWD/config.json" PSY_MCP_NETWORK=testnet
mkdir -p "$CODEX_HOME" "$HOME"
printf '[mcp_servers.psy]\ncommand = "existing"\n' > "$work/original"
cp "$work/original" "$CODEX_HOME/config.toml"
mv "$CODEX_HOME/config.toml" "$work/real-config"
ln -s "$work/real-config" "$CODEX_HOME/config.toml"
echo '{"mcpServers":{"psy":{"command":"existing"}}}' > "$HOME/.claude.json"
for target in codex codex claude-code claude-cli claude-desktop cursor workbuddy; do
  PSY_INSTALL_TARGET="$target" ./install.sh >/dev/null
  if [[ ! -f "$work/token" ]]; then
    cp "$PSY_MCP_HOME/owner-token" "$work/token"
    cp "$CODEX_HOME/config.toml" "$work/first"
  fi
  cmp "$PSY_MCP_HOME/owner-token" "$work/token"
  cmp "$CODEX_HOME/config.toml" "$work/first"
done
test -L "$CODEX_HOME/config.toml"
cmp "$work/original" "$work/real-config.psy-ts.bak"
python3 - <<'PY'
import json, os, sys, tomllib
from pathlib import Path
home = Path.home()
launcher = home/"bin/psy-mcp-ts"
assert launcher.stat().st_mode & 0o777 == 0o700
token = home/".psy/mcp-ts/owner-token"
assert token.stat().st_mode & 0o777 == 0o600
assert token.read_text().strip() not in launcher.read_text()
config = Path(os.environ["CODEX_HOME"])/"config.toml"
servers = tomllib.loads(config.read_text())["mcp_servers"]
assert servers["psy"]["command"] == "existing"
assert servers["psy-ts"]["command"] == str(launcher)
desktop = "Library/Application Support" if sys.platform=="darwin" else ".config"
for name in [".claude.json",desktop+"/Claude/claude_desktop_config.json",".cursor/mcp.json",".workbuddy/mcp.json"]:
    servers = json.loads((home/name).read_text())["mcpServers"]
    assert servers["psy-ts"]["command"] == str(launcher)
    if name==".claude.json": assert servers["psy"]["command"] == "existing"
PY
# A checkout installed without the native addon is repaired in place. Without a
# compiler the installer stops with one line that names what is missing.
rm -rf typescript/node_modules/fs-ext/build
bare="$work/bare-path"
mkdir "$bare"
for tool in bash sh env node npm python3 dirname mktemp grep rm; do ln -s "$(command -v "$tool")" "$bare/$tool"; done
if (unset CXX; TMPDIR="$work" PATH="$bare" PSY_INSTALL_TARGET=cursor ./install.sh >/dev/null 2>"$work/build-error"); then
  echo "install.sh succeeded without a compiler" >&2
  exit 1
fi
test "$(wc -l < "$work/build-error")" -eq 1
grep -q '^error: fs-ext native addon was not built\. Missing: make, a C++ compiler' "$work/build-error"
PSY_INSTALL_TARGET=cursor ./install.sh >/dev/null
if command -v codex >/dev/null; then
  codex mcp get psy-ts
  codex mcp remove psy-ts
  codex mcp get psy
fi
cd typescript
node --input-type=module <<'JS'
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import assert from "node:assert/strict";
const c=new Client({name:"installer-test",version:"1"});
try {
  await c.connect(new StdioClientTransport({command:process.env.HOME+"/bin/psy-mcp-ts",env:{HOME:process.env.HOME}}));
  const names=(await c.listTools()).tools.map(t=>t.name);
  for(const n of ["list_wallets","prepare_deposit","prepare_claim_deposit","prepare_withdraw"])assert(names.includes(n));
} finally { await c.close(); }
JS
