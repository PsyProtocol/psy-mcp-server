# psy_mcp_server

This repository contains two MCP servers. The Rust wallet server builds from the repository root. The [TypeScript server](typescript/README.md) supports wallet operations and Bridge. Run `PSY_INSTALL_TARGET=codex ./install.sh` to register it as `psy-ts`. See [client installation](typescript/README.md#install-for-an-mcp-client) for other targets.

## Rust server

A native Rust **Model Context Protocol** server that exposes the real Psy wallet
engine — [`psy_prover::session::WalletSession`](https://github.com/PsyProtocol/psy-node/blob/de694ff2c234989e842e9af5dfea031558773616/client_prover/psy_prover/src/session/session.rs) —
to AI agents. Registration submits the public identity through the provider. Transfers
and claim/UPS batching run with **real client-side Plonky2 proving** through the
prove-proxy, not a mock.

> **Agents pay, humans control.** The agent never holds the key. The human sets a
> spending policy (per-tx / daily / 30-day / total caps, recipient & method
> allowlists, session TTL) up front; the agent presents a session token to every
> fund-moving tool. Every check is enforced *below the model* (`src/policy.rs`),
> so a prompt-injected agent cannot exceed its budget or pay a non-allowlisted
> recipient.

## Build and test

From the repository root, Cargo fetches the wallet engine from the revision pinned in `Cargo.toml`. Git access to PsyProtocol dependencies is required. The default build stage is `localhost`; set `PSY_NETWORK=testnet` or `PSY_NETWORK=mainnet` when building for those stages.

```sh
cargo build --locked --release
cargo test --locked --release
./target/release/psy-mcp-server --help
PSY_MCP_NETWORK=testnet python3 scripts/smoke_confirmation_flow.py
python3 dashboard/server.py
```

The confirmation smoke test uses a temporary keystore and needs a reachable prove proxy. The server and dashboard use the bundled `config.json` by default when run as above. Set `PSY_CONFIG` to select another runtime configuration. The migrated dashboard still uses the older direct `create_wallet` tool during onboarding. The current server requires `prepare_create_wallet` followed by owner-confirmed `execute_create_wallet`, so wallet onboarding from that dashboard is unavailable.

## Why native Rust (not a Node shim)

`WalletSession` is the same engine the CLI (`psy_user_cli`) and the relayer
daemon drive. Wrapping it in-process means the MCP server gets real proofs for
free — no reimplemented RPC, no `pending_proving` stub. Construction mirrors the
proven CLI path:

```
PsyConfigGoldilocks::from_file(config.json)   // carries prove_proxy_url + api_services_url
  → get_current_network()
  → WalletSession::new(&rpc_config)            // warms circuits from the prove-proxy
  → add_user / register_user                    // load the key
  → exec_contract_call / claim_batch            // REAL Plonky2 proof + submit
```

Reads go through the session's `RpcProvider` (`st_provider`) — the same reads the
wallet itself uses.

## Usage and tool reference

For release installation, source and Docker setup, client registration, a first payment and the complete tool reference, see the [Psy wallet MCP server guide](https://github.com/PsyProtocol/psy-node/blob/de694ff2c234989e842e9af5dfea031558773616/docs/src/rpc/PsyMcpServer.md). The guide also covers owner confirmation, wallet restoration, policy controls and recovery after partial execution.

For each manual operation, call the matching execute tool with the ticket to open the host form. The owner reviews the saved preview and approves once in that form. A preview-only request ends after prepare.

## Manual test checklist

Use a funded test wallet and substitute your own recipient and network. PSY uses Nano (1 PSY = 1e9 Nano). USDT uses six decimals.

### Group 1 — Identity & reads (~5 min)

| # | Prompt | Expected |
|---|---|---|
| 1.1 | "Get my psy user info" | Returns `userId` / `psyId` |
| 1.2 | "Check my PSY and USDT balance" | `status=ok`, PSY balance present |
| 1.3 | "Check my NOPE balance" | Error: "unknown token NOPE" |
| 1.4 | "Show my receive address" | Returns `shieldedAddress` + `npub` |
| 1.5 | "What is the chain status?" | Selected entry in `chains[]` has `connected=true` and a `checkpointId` |
| 1.6 | "Show my recent activity" | `get_activity` returns in/out items |
| 1.7 | "Describe my policy" | `perTransaction` etc. have values |

### Group 2 — Transfers & claims (~30 min)

For execution, pass the prepared ticket to the matching execute tool and approve the saved parameters in the host form.

| # | Prompt | Expected |
|---|---|---|
| 2.1 | "Transfer 0.001 PSY to Psy-00860160" then execute | `submitted=true` + `endUserLeafHash` |
| 2.2 | "Transfer -5 PSY" | Rejected: invalid amount |
| 2.3 | "Transfer 0 PSY" | Error: "a transfer of 0 is a no-op" |
| 2.4 | "Batch transfer 0.001 to Psy-00860160 and 0.002 to Psy-0024576" then execute | One `endUserLeafHash` |
| 2.5 | "Private transfer 0.05 PSY to my own shield address" then execute | `delivered=true` |
| 2.6 | "Claim all my private notes" then execute | `claimed >= 1` |

### Group 3 — Super UPS batch (~15 min)

| # | Prompt | Expected |
|---|---|---|
| 3.1 | "Claim faucet, then in one batch: claim grant, transfer 0.001 to Psy-00860160, withdraw 0.001 PSY to 0xd307a971BBb3007467A1fc99Ab3f8B1460ce10EF, and claim my private notes" | One `endUserLeafHash`; all legs present |
| 3.2 | "Run an empty batch" | Error: "nothing to claim" |
| 3.3 | `[owner]` "Remove claim_deposit from allowed methods, then run a batch with a deposit claim" | Error: "policy denied deposit claims" |

### Group 4 — Cross-chain bridge (optional, ~30 min)

| # | Prompt | Expected |
|---|---|---|
| 4.1 | "Deposit 1 USDT" | Returns `expectedDepositIndex` |
| 4.2 | "Claim the deposit once it is claimable" | `claimedBaseUnits=1000000` |
| 4.3 | "Withdraw 0.005 PSY to 0xd307...10EF" then execute | `submitted=true` + txHash |
| 4.4 | "Withdraw to 0x000...0" | Error: "zero address — would burn the funds" |

See the withdrawal and batch-claim entries in the [tool reference](https://github.com/PsyProtocol/psy-node/blob/de694ff2c234989e842e9af5dfea031558773616/docs/src/rpc/PsyMcpServer.md) for the destination-chain preflight, nonce and recovery fields.

### Group 5 — Contracts (~20 min)

| # | Prompt | Expected |
|---|---|---|
| 5.1 | "Create a new contract project qa-myname" | `ok=true` |
| 5.2 | "Write a contract with main returning 42 and compile it" | Build ok |
| 5.3 | "Deploy it" then execute | Output contains `contract_id` |
| 5.4 | "Call its main" then execute | `submitted=true` |
| 5.5 | "Deploy an add(a,b) contract and call it with 40 and 2" then execute | `submitted=true` |
| 5.6 | "Call add with only one argument 40" | Proving error: arity mismatch |

### Group 6 — x402 payments (~10 min)

Use a test resource that advertises an x402 challenge on the configured Psy network and a receiving wallet that can verify the receipt.

| # | Prompt | Expected |
|---|---|---|
| 6.1 | "Fetch my test resource URL with x402" then execute | `paid=true` |
| 6.2 | "Redeem an unused payment receipt on the seller wallet" | `status=ok` |
| 6.3 | "Verify this fake credential: garbage" | Error |

### Group 7 — Policy engine `[owner]` (~15 min)

| # | Action | Expected |
|---|---|---|
| 7.1 | Pause policy → ask agent to transfer | Error at execute: "policy paused by owner" |
| 7.2 | Resume → transfer again (prepare + execute) | `submitted=true` |
| 7.3 | Issue session → revoke it → spend with old session | Error: "session token is not valid" |
| 7.4 | Edit policy with wrong owner token | Error: "this is an owner tool" |
| 7.5 | Set per-tx cap to 1 PSY → transfer 2 PSY | Error: "over the per-transaction cap" |
| 7.6 | Check spend log | Records present; refunded items marked |
| 7.7 | `[owner]` Create wallet with `allowed_recipients=["Psy-00860160"]` → agent pays Psy-00245760 | Error: "recipient not on this policy's allowlist" |

## Layout

```
src/main.rs     rmcp server + tool surface
src/wallet.rs   thin wrapper over WalletSession (the real engine)
src/policy.rs   spending-policy gate (caps, allowlist, sessions) — below the model
```

## Host approval for wallet administration

Launch `psy-mcp-server` directly with `PSY_MCP_OWNER_TOKEN` in its environment.
The server requests a client approval form for manual transactions and privileged administrative calls. Forms require a client supporting MCP 2025-06-18 or
2025-11-25 form elicitation. The approval expires after 60 seconds. Keep the
credential on the server.

## Optional automatic sessions

Manual approval remains the default. To opt in, select a standard wallet or
a minted SD-Key account and review its policy and any mandate. The grant
uses the selected wallet’s own balance. Use authorize_auto_session
through the MCP client. The form names the operations that
will run without further prompts. The server retains the bounded session
and never returns its token. Check auto_session_status or call
revoke_auto_session to revoke it. Withdrawals, including withdrawals in a batch,
always use the manual preview flow. See the [grant and tool reference](https://github.com/PsyProtocol/psy-node/blob/de694ff2c234989e842e9af5dfea031558773616/docs/src/rpc/PsyMcpServer.md#automatic-sessions).
