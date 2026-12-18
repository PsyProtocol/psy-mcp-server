#!/usr/bin/env bash
# Install the TypeScript Psy MCP wallet from this checkout.
# PSY_INSTALL_TARGET=codex ./install.sh
set -euo pipefail
umask 077

die() { echo "error: $*" >&2; exit 1; }
TARGET=${PSY_INSTALL_TARGET:-claude-code}
NETWORK=${PSY_MCP_NETWORK:-testnet}
PSY_HOME=${PSY_MCP_HOME:-$HOME/.psy/mcp-ts}
INSTALL_DIR=${PSY_MCP_INSTALL_DIR:-$HOME/.psy/bin}
KEYSTORE=${PSY_MCP_KEYSTORE_DIR:-$HOME/.psy-mcp-keys}
case "$TARGET" in
  claude-code|claude-cli) CLIENT_CONFIG="$HOME/.claude.json" ;;
  claude-desktop)
    if [[ $(uname -s) == Darwin ]]; then
      CLIENT_CONFIG="$HOME/Library/Application Support/Claude/claude_desktop_config.json"
    else
      CLIENT_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json"
    fi ;;
  codex) CLIENT_CONFIG="${CODEX_HOME:-$HOME/.codex}/config.toml" ;;
  cursor) CLIENT_CONFIG="$HOME/.cursor/mcp.json" ;;
  workbuddy) CLIENT_CONFIG="$HOME/.workbuddy/mcp.json" ;;
  *) die "Unknown PSY_INSTALL_TARGET. Use claude-code, claude-desktop, codex, cursor or workbuddy." ;;
esac
[[ "$NETWORK" =~ ^[a-z0-9_-]+$ ]] || die "Invalid network"
for tool in node npm python3; do command -v "$tool" >/dev/null || die "$tool is required"; done
if [[ "$TARGET" == codex ]]; then
  python3 -c 'import tomllib' 2>/dev/null || die "Codex installation requires Python 3.11+"
fi
NODE=$(node -p 'process.execPath')
"$NODE" --use-env-proxy -e 'require("node:sqlite")' >/dev/null || die "Use Node 24.5+ with SQLite and --use-env-proxy"
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
CONFIG=${PSY_CONFIG:-$ROOT/config.json}
absolute() { python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$1"; }
CONFIG=$(absolute "$CONFIG")
PSY_HOME=$(absolute "$PSY_HOME")
KEYSTORE=$(absolute "$KEYSTORE")
LAUNCHER="$(absolute "$INSTALL_DIR")/psy-mcp-ts"
"$NODE" -e 'const c=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"));
  if(!Object.hasOwn(c.networks,process.argv[2])) throw Error("Unknown network: "+process.argv[2])' "$CONFIG" "$NETWORK"

CLIENT_CONFIG=$(absolute "$CLIENT_CONFIG")
echo "(1) Building Psy MCP TypeScript for $NETWORK"
cd "$ROOT/typescript"
tmp="" devdir=""
cleanup() {
  [[ -z "$tmp" ]] || rm -f "$tmp"
  [[ -z "$devdir" ]] || rm -rf "$devdir"
}
trap cleanup EXIT
if [[ ! -x node_modules/.bin/tsc ]] || ! npm ls --depth=0 >/dev/null 2>&1; then
  npm ci --include=dev --ignore-scripts --no-audit --no-fund </dev/null
fi
# fs-ext is the only dependency with an install script. Build it here on every
# npm version: npm 12 needs the allowScripts approval in package.json to do so.
fs_ext_loads() { "$NODE" -e 'require("fs-ext")' >/dev/null 2>&1; }
if ! fs_ext_loads; then
  # node-gyp passes its header cache to the compiler unquoted.
  if [[ -z "${npm_package_config_node_gyp_devdir:-}" && "${XDG_CACHE_HOME:-$HOME}" =~ [[:space:]] ]]; then
    devdir=$(mktemp -d /tmp/psy-node-gyp.XXXXXX)
    export npm_package_config_node_gyp_devdir="$devdir"
  fi
  log=$(mktemp "${TMPDIR:-/tmp}/psy-fs-ext-build.XXXXXX")
  npm rebuild fs-ext </dev/null >"$log" 2>&1 || true
  if ! fs_ext_loads; then
    missing=()
    command -v make >/dev/null || missing+=("make")
    command -v "${CXX:-c++}" >/dev/null || command -v g++ >/dev/null || command -v clang++ >/dev/null ||
      missing+=("a C++ compiler (g++ or clang++)")
    grep -qi 'find python' "$log" && missing+=("a Python version node-gyp accepts")
    grep -qiE 'node-gyp(: command|:)? not found|cannot find module.*node-gyp' "$log" && missing+=("node-gyp")
    if ((${#missing[@]})); then
      list=$(printf ', %s' "${missing[@]}")
      die "fs-ext native addon was not built. Missing: ${list:2}. Build log: $log"
    fi
    die "fs-ext native addon was not built: node-gyp failed. Build log: $log"
  fi
  rm -f "$log"
fi
npm run build </dev/null
"$NODE" --input-type=module -e 'import "fs-ext"; import "./dist/bridge.js"'
echo "(2) Installing $LAUNCHER"
mkdir -p "$PSY_HOME" "$(dirname "$LAUNCHER")" "$KEYSTORE"
TOKEN="$PSY_HOME/owner-token"
L1_KEY="$PSY_HOME/l1-key"
if [[ ! -e "$TOKEN" ]]; then
  "$NODE" -e 'require("node:fs").writeFileSync(process.argv[1],"psy-"+require("node:crypto").randomBytes(32).toString("hex")+"\n",{flag:"wx",mode:0o600})' "$TOKEN"
fi
[[ -f "$TOKEN" && ! -L "$TOKEN" ]] && grep -q '[^[:space:]]' "$TOKEN" || die "Invalid owner token file"
chmod 600 "$TOKEN"
tmp=$(mktemp "$LAUNCHER.XXXXXX")
{
  echo '#!/usr/bin/env bash'
  echo 'set -euo pipefail'
  printf 'export PSY_CONFIG=%q\n' "$CONFIG"
  printf 'export PSY_MCP_NETWORK=%q\n' "$NETWORK"
  printf 'export PSY_MCP_KEYSTORE_DIR=%q\n' "$KEYSTORE"
  printf 'PSY_MCP_OWNER_TOKEN="$(tr -d %q < %q)"\n' '\r\n' "$TOKEN"
  echo 'export PSY_MCP_OWNER_TOKEN'
  printf 'if [[ -s %q ]]; then PSY_MCP_L1_KEY="$(tr -d %q < %q)"; export PSY_MCP_L1_KEY; fi\n' "$L1_KEY" '\r\n' "$L1_KEY"
  echo 'export NO_PROXY="localhost,127.0.0.1,${NO_PROXY:-${no_proxy:-}}"'
  echo 'export no_proxy="$NO_PROXY"'
  printf 'exec %q --use-env-proxy %q --config "$PSY_CONFIG" --network "$PSY_MCP_NETWORK" "$@"\n' "$NODE" "$PWD/dist/server.js"
} > "$tmp"
chmod 700 "$tmp"
mv -f "$tmp" "$LAUNCHER"

echo "(3) Registering psy-ts with $TARGET"
python3 - "$CLIENT_CONFIG" "$LAUNCHER" "$TARGET" <<'PY'
import json, os, shutil, sys, tempfile
from pathlib import Path

path = Path(sys.argv[1]).resolve()
launcher, target = sys.argv[2:]
old = text = path.read_text(encoding="utf-8") if path.exists() else ""
entry = {"command": launcher, "args": []}
if target == "codex":
    import tomllib
    original = tomllib.loads(text)
    # Replace only our generated block. Validate that all other TOML values survive.
    start, end = "# BEGIN psy-ts installer", "# END psy-ts installer"
    if start in text or end in text:
        if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
            raise SystemExit("Invalid psy-ts installer markers")
        before, tail = text.split(start)
        _, after = tail.split(end)
        text = before.rstrip("\n") + after
    elif "psy-ts" in original.get("mcp_servers", {}):
        raise SystemExit("Existing unmanaged psy-ts entry. Review it before installing.")
    keys = ["PSY_MCP_L1_KEY", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "no_proxy"]
    entry.update(env_vars=keys, startup_timeout_sec=90, tool_timeout_sec=1200)
    block = [start, "[mcp_servers.psy-ts]"]
    block += [f"{key} = {json.dumps(value,ensure_ascii=False)}" for key,value in entry.items()]
    result = text.rstrip("\n") + "\n\n" + "\n".join(block + [end, ""])
    original.setdefault("mcp_servers", {})["psy-ts"] = entry
    if tomllib.loads(result) != original:
        raise SystemExit("Cannot update Codex configuration without changing unrelated settings")
else:
    data = json.loads(text) if text.strip() else {}
    servers = data.setdefault("mcpServers", {})
    if target in ("claude-code", "claude-cli"):
        entry.update(type="stdio", env={})
    if "psy-ts" in servers and servers["psy-ts"] != entry:
        raise SystemExit("Existing different psy-ts entry. Review it before installing.")
    servers["psy-ts"] = entry
    result = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
if result != old:
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = Path(str(path)+".psy-ts.bak")
    if path.exists() and not backup.exists():
        shutil.copy2(path, backup)
    with tempfile.NamedTemporaryFile(dir=path.parent,mode="w",encoding="utf-8",delete=False) as f:
        f.write(result)
    if path.exists():
        shutil.copymode(path, f.name)
    os.replace(f.name, path)
print(path)
PY
echo "Restart $TARGET and check psy-ts with list_wallets. Keystore: $KEYSTORE"
echo "Configuration: $CONFIG. Optional L1 signer: $L1_KEY (mode 600) or PSY_MCP_L1_KEY."
