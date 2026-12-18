#!/usr/bin/env python3
"""End-to-end smoke test for the mandatory prepare/execute confirmation flow.

Drives a real psy-mcp-server binary over stdio MCP and checks, in order:

  1. tools/list advertises prepare_*/execute_* pairs and NO raw transaction
     route (transfer, claim_batch, x402_fetch, …) and keeps read-only tools.
  2. A direct call to a raw transaction route is refused.
  3. Invalid arguments and missing wallet prerequisites fail during prepare.
  4. Each ticket opens at most one host form, including after decline/cancel.
  5. Execute rejects a mismatched operation or changed arguments.
  6. Acceptance dispatches a wallet import using a missing temporary key file.

The run uses a throwaway keystore directory and a random owner token, so it
never touches real wallets, policies, or the installed owner token.

Usage:
    python3 scripts/smoke_confirmation_flow.py [binary] [config.json]

    binary  defaults to PSY_MCP_SERVER_BIN, then <workspace>/target/release/
            psy-mcp-server relative to this script.
    config  defaults to PSY_CONFIG, then the bundled config.json.

Exit status 0 = all checks passed.
"""

import json
import os
import secrets
import select
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BIN = os.path.join(SCRIPT_DIR, "..", "target", "release", "psy-mcp-server")
DEFAULT_CONFIG = os.path.expanduser(os.environ.get("PSY_CONFIG", os.path.join(SCRIPT_DIR, "..", "config.json")))

BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PSY_MCP_SERVER_BIN", DEFAULT_BIN)
CONFIG = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_CONFIG
OWNER = "smoke-owner-" + secrets.token_hex(12)

for path, what in ((BIN, "binary"), (CONFIG, "config")):
    if not os.path.exists(path):
        sys.exit(f"missing {what}: {path}")

workdir = tempfile.mkdtemp(prefix="psy-mcp-smoke-")
env = dict(os.environ)
env.pop("PSY_MCP_KEY_FILE", None)
env.update({
    "PSY_CONFIG": CONFIG,
    "PSY_MCP_KEYSTORE_DIR": os.path.join(workdir, "keys"),
    "PSY_MCP_OWNER_TOKEN": OWNER,
})
proc = subprocess.Popen(
    [BIN, "--config", CONFIG],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    env=env, text=True,
)

RAW_TRANSACTION_TOOLS = [
    "transfer", "transfer_batch", "claim_all", "deposit", "withdraw",
    "claim_batch", "private_transfer", "private_claim", "claim_deposit",
    "x402_fetch", "call_contract", "psyup_deploy", "create_wallet",
    "mint_agent_account", "claim_faucet", "retry_deposit_delivery",
]


def send(obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def recv(want_id, timeout=60, approval=None, preview=None, tool=None):
    forms = 0
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([proc.stdout], [], [], 1)
        if not ready:
            continue
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("server closed stdout")
        message = json.loads(line)
        if message.get("method") == "elicitation/create":
            forms += 1
            assert approval is not None and forms == 1, "unexpected approval form"
            if preview is not None:
                headline, shown = message["params"]["message"].split("\n")
                if tool == "execute_claim_faucet":
                    assert headline.startswith("领取测试 PSY（水龙头）")
                    assert str(preview["network"]) in headline
                    if "userId" in preview:
                        assert f"Psy-{preview['userId']:08d}" in headline
                assert json.loads(shown) == preview
            send({"jsonrpc": "2.0", "id": message["id"], "result": {
                "action": approval, "content": {}}})
        if message.get("id") == want_id:
            assert forms == int(approval is not None), (want_id, forms, approval)
            return message
    raise TimeoutError(f"no response for id {want_id}")


_next_id = 1


def request(tool, arguments, approval=None, preview=None):
    global _next_id
    request_id = _next_id
    _next_id += 1
    send({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
          "params": {"name": tool, "arguments": arguments}})
    return recv(request_id, approval=approval, preview=preview, tool=tool)


def call(tool, arguments, approval=None, preview=None):
    return json.loads(request(tool, arguments, approval, preview)["result"]["content"][0]["text"])


send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}},
    "clientInfo": {"name": "smoke-confirmation", "version": "0"}}})
assert "result" in recv(0), "initialize failed"
send({"jsonrpc": "2.0", "method": "notifications/initialized"})

# 1. tools/list: raw transaction routes hidden, prepare_/execute_ pairs present
send({"jsonrpc": "2.0", "id": 100, "method": "tools/list", "params": {}})
tools = {t["name"]: t["inputSchema"] for t in recv(100)["result"]["tools"]}
leaked = [name for name in RAW_TRANSACTION_TOOLS if name in tools]
assert not leaked, f"raw routes leaked: {leaked}"
for name in ("transfer", "claim_batch", "x402_fetch"):
    assert f"prepare_{name}" in tools and f"execute_{name}" in tools, f"missing pair for {name}"
assert "wallet_status" in tools and "get_balance" in tools, "read-only tools disappeared"
for operation in RAW_TRANSACTION_TOOLS:
    required = set(tools[f"execute_{operation}"]["required"])
    expected = {"confirmation_token"}
    assert required == expected, (operation, required)
    if operation != "create_wallet":
        assert set(tools[f"execute_{operation}"]["properties"]) == {"confirmation_token"}
print(f"[1] tools/list OK: {len(tools)} tools, no raw transaction routes")

# Every route refuses malformed input before opening a form or issuing a ticket.
for operation in RAW_TRANSACTION_TOOLS:
    network_key = "psy_network" if operation == "x402_fetch" else "network"
    result = call(f"prepare_{operation}", {network_key: 123})
    assert result["submitted"] is False and "confirmation_token" not in result, result

for args in ({"name": 123}, {"mode": "load"}, {"mode": "typo"}):
    result = call("prepare_create_wallet", args)
    assert result["gate"] == "args" and "confirmation_token" not in result, result
address = "0x" + "11" * 20
for operation, args in (
    ("withdraw", {"amount": 1, "l1_recipient": "0x" + "00" * 20}),
    ("withdraw", {"amount": 1, "l1_recipient": address, "nonce": "123"}),
    ("withdraw", {"amount": 1, "l1_recipient": address, "dest_chain_index": 2**32}),
    ("private_transfer", {"amount": 1, "to_shielded_address": "00" * 32, "recipient_npub": "invalid"}),
    ("x402_fetch", {"url": "not a URL"}),
):
    result = call(f"prepare_{operation}", args)
    assert result["gate"] == "args" and "confirmation_token" not in result, result
for tool, args in (("select_wallet", {"user": "unknown"}), ("issue_session", {"policy_id": "unknown"})):
    result = call(tool, args)
    assert result["submitted"] is False, result
for operation, args in (("claim_faucet", {}), ("transfer", {"amount": 1, "to_user_id": 42, "session": "invalid"})):
    result = call(f"prepare_{operation}", args)
    assert result["submitted"] is False and "confirmation_token" not in result, result

result = call("transfer", {"amount": 1, "to_user_id": 2, "session": "x"})
assert result["status"] == "error" and "prepare_transfer" in result["error"], result
print("[2] malformed parameters, missing wallet and direct execution refused without forms")

# The isolated keystore has no such backup. Acceptance can reach the real
# import handler without creating a key, issuing a policy or submitting funds.
for action in ("decline", "cancel", "accept"):
    prepared = call("prepare_create_wallet", {"mode": "load", "key_file": os.path.join(workdir, "absent.json")})
    assert prepared["status"] == "prepared" and prepared["submitted"] is False, prepared
    ticket = {"confirmation_token": prepared["confirmation_token"]}
    assert call("execute_claim_faucet", ticket)["gate"] == "confirmation"
    assert call("execute_create_wallet", dict(ticket, name="changed"))["gate"] == "confirmation"
    outcome = call("execute_create_wallet", ticket, action, prepared["transaction"])
    if action == "accept":
        assert outcome["gate"] == "args" and "mode=load" in outcome["error"], outcome
    else:
        assert outcome["submitted"] is False and action in outcome["error"], outcome
    replay = call("execute_create_wallet", ticket)
    assert replay["gate"] == "confirmation" and "already-consumed" in replay["error"], replay
print("[3] accept, decline and cancel each consume the ticket after exactly one host form")

proc.terminate()
print("ALL SMOKE CHECKS PASSED")
