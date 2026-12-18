# psy-mcp-server-ts

The TypeScript stdio server exposes `get_latest_checkpoint_id`, `get_user_info`, `get_balance` and `get_claimable`. Set `PSY_MCP_PUBLIC_KEY` to the public key to query. Wallet reads use the bundled network configuration or `PSY_CONFIG` and accept an optional `network` argument. The default is `PSY_MCP_NETWORK` or the configured default network.
The lockfile selects the Psy SDK. Wallet operations use a separate WASM session
for each provider. Restoring a wallet requires the configured proof proxy to
serve its circuit data. Private keys stay local during public key derivation.

From this directory, run `npm ci` and `npm run build`. `npm test` builds and
runs the tests. The `fs-ext` dependency compiles a native addon and needs
`make`, a C++ compiler and Python. npm 12 runs its install script because
`allowScripts` in `package.json` approves that one package. Configure the MCP host
to launch `node` with the absolute path to `dist/server.js`. All network endpoints come from the selected entry in
`config.json`. Use `--config <file>` or `PSY_CONFIG` to select a config file.
For example, `node dist/server.js --network testnet` selects the configured
testnet by default. An individual tool call can select a different configured
network through its `network` argument.

Use `get_receive_address` for the active wallet on the selected network. Share
both `shieldedAddress` and `npub` with the payer. The response also includes
`shieldedAddressHex` in field-element order.

Use `wallet_status` to inspect the active wallet, wallet count, configured endpoints
and L1 chains for a network. L1 metadata comes from its `l1_config_url`. The
server checks each chain ID against its EVM RPC before returning the list.

Use `get_chain_status` with no arguments to inspect all configured networks, or
pass `network` to inspect one. Each chain includes its latest coordinator block,
active wallet and endpoint probe results. HTTP status and reachability are
reported separately. Non-HTTP endpoints appear with null reachability.

The TypeScript read server also provides `get_activity`. It accepts a network,
a limit (default 20, maximum 200), and an optional services_url selected from
that network's configured api_services_url list.

## Install for an MCP client

Run from the repository root on macOS or Linux with Bash, Node.js 24.5+
(including npm), native build tools for fs-ext and Python 3.11+.

```bash
PSY_INSTALL_TARGET=codex ./install.sh
codex mcp get psy-ts
```

From the TypeScript directory the equivalent is `npm run install:codex`.
For another client set `PSY_INSTALL_TARGET` to `claude-code` (default, alias
`claude-cli`), `claude-desktop`, `cursor` or `workbuddy`. Restart the client and
check `list_wallets` before signing. The installer preserves the Rust entry
`psy` and backs up an existing client config with the suffix `.psy-ts.bak`.
To unregister from Codex run `codex mcp remove psy-ts`.

The launcher at `~/.psy/bin/psy-mcp-ts` uses the checkout's compiled server
and root `config.json`. Keep the checkout and Node installation in place.
Reinstall after moving them. A file-based SDK dependency requires the matching
tarball in `typescript/vendor/`. No release downloads are needed beyond npm
dependencies. The default network is testnet. For a separate wallet directory:

```bash
PSY_INSTALL_TARGET=codex PSY_MCP_NETWORK=testnet \
  PSY_MCP_KEYSTORE_DIR="$HOME/my-psy-wallets" ./install.sh
```

Set `PSY_CONFIG` to select another config file at install time. The default
keystore is `~/.psy-mcp-keys`. Override `PSY_MCP_INSTALL_DIR` for the launcher
and `PSY_MCP_HOME` for the credentials directory (default `~/.psy/mcp-ts`).
The launcher reads the generated owner token from `owner-token` there. An
optional nonempty `l1-key` file (mode 600) takes precedence over the server's
`PSY_MCP_L1_KEY`. Keep both secrets out of client config files.
Run `bash typescript/scripts/test-install.sh` from the root to test in an isolated home.

### Wallet backend mode

For the Rust wallet tool set, build the backend from the repository root with
`cargo build --locked --release`. From this directory launch
`node dist/server.js --wallet-backend`. To select another installed backend,
set `PSY_MCP_WALLET_BINARY` to its absolute path. Arguments after
`--wallet-backend` go to the backend, including `--config` and `--network`.
This mode passes the MCP stdio connection directly to the Rust process,
including host approval requests. Wallet storage, policy checks and proving
are handled by that process. The TypeScript-only read tools are available
through the default launch command.

The native server supports prepare_create_wallet, execute_create_wallet and
list_wallets. Set PSY_MCP_OWNER_TOKEN in the host environment to enable wallet
preparation. The execute call requires the prepared confirmation_token and an
interactive MCP form. Generate mode saves a private backup before registration.
Load mode accepts either `private_key_env: "PSY_MCP_WALLET_KEY"` or a
server-side `key_file`. An ordinary backup supplies its name, signing fingerprint
and key. The server checks its network and cached public identifiers. For
generation or environment-key loading, choose either a built-in `sign_type` or
its exact SDK-supported `fingerprint`. Wallet reads use the active public key for the chosen network.
The native server restores built-in signing identities from wallet backups in
PSY_MCP_KEYSTORE_DIR (default ~/.psy-mcp-keys). PSY_MCP_KEY_FILE selects an
explicit backup for this boot. Environment-key imports persist a public profile
and require the same PSY_MCP_WALLET_KEY on restart. The server derives each
identity again and queries its network for the current user ID. Use select_wallet
with a user ID or public key and approve the host form to persist the selection
for that network. Software-defined wallet recovery currently requires the Rust backend.

### Native policies and sessions

Use Node 24 for the native server. Wallet creation previews the per-payment,
daily, 30-day and lifetime limits and the recipient list in the host form.
Successful execution returns a policyId. Load mode never adds a policy to a
wallet that already has one on that network: it returns the existing policyId
with `policyReused: true` (or `policyIds` when several exist) and ignores the
limits in the request. Both servers read and update `policies.json` under the same
`policies.lock` in the keystore. On upgrade, stop older TS processes before
starting this version. Its first policy access imports missing IDs from
`policies-ts.sqlite`, preserves the original database and marks the import
complete. Existing IDs in the shared JSON retain their limits and counters.
Use `describe_policy` to inspect a policy, `pause_policy` to stop it, and
`resume_policy` or `update_policy` with host approval to change its authority.
Omitted limits survive partial edits. An empty recipient list allows no payees
and an empty `allowed_methods` list allows no methods.
A recipient entry written as an `http` or `https` URL names an x402 seller by
host and non-default port. The server compares it with the host of the parsed
URL it sends the request to. An entry that looks like a URL and does not parse
as one is refused.

`issue_session` requires host approval and returns a token valid for at most
24 hours. Sessions belong to the issuing native server process. Use
`check_budget` to inspect policy headroom and `revoke_session` to revoke a
token. A process restart invalidates its tokens.

### Automatic sessions

Call `authorize_auto_session` with the selected network, user_id, policy_id,
ttl_minutes (1–1440), and a positive maxSessionTotal in Nano. The host form
shows the wallet, lifetime, cumulative cap and operations. The native server
supports `transfer`, `claim_all`, `private_transfer` and `x402_fetch`; omitting operations selects the supported
subset already allowed by the policy. Approval replaces the previous grant.

While connected, the corresponding `auto_*` tools use that grant without
a separate per-call form. Network, wallet and session are fixed by the grant.
Use `auto_session_status` to inspect spend, expiration and pause state, and
`revoke_auto_session` to disconnect. The server checks the session and policy
again before broadcast. Revocation cannot recall an already submitted transaction.
Grants are process-local and expire on restart.

### Native public transfers

Call `prepare_transfer` with `to_user_id`, a positive integer `amount` in token
base units and, optionally, `network`, `token`, `session` or `policy_id`.
The default token is PSY. USDT and USDT_P use six decimal places. If several
active wallet policies allow a payment, select one explicitly. The ticket
binds the sender, network, policy, recipient, token and amount for five minutes.

For execution, pass only the confirmation_token to `execute_transfer` and
review the host form. The server checks balances, signs and proves through the
SDK and rechecks the reservation before broadcast. Approval reserves the budget.
A failed proof refunds the reservation and appears in the spend log as
`refunded: true`. So does a broadcast the SDK or the Realm edge refuses
because the wallet state changed before submission (stale trace anchor, stale
nonce, or the edge's `Invalid start_user_leaf_hash` reply): it returns
`submitted: false` with `code: "TRANSACTION_REJECTED"`. Every other broadcast
error is ambiguous: it returns `submitted: null` with
`code: "SUBMISSION_UNKNOWN"` and the end-user-leaf hash and retains
the charge. Check that hash before retrying. A successful response confirms
submission; inclusion requires a separate chain read.

For a batch use `prepare_transfer_batch` with one token and a `payments` array
of `{ "to_user_id": 7, "amount": 30 }` entries. Review all entries in order,
then pass the ticket to `execute_transfer_batch`. Each recipient and individual
payment must satisfy the policy. The entire batch must fit the wallet balance,
session budget and cumulative limits. The SDK receives all calls in one
transaction. The result reports the payment count and the total policy charge
in Nano.

### Faucet grants

Call `prepare_claim_faucet` for the network of the active wallet. The server
selects the first nonempty `faucet_rpc_url` from that network in `config.json`.
An optional `faucet_url` can select another configured entry. The server checks
`psy_get_psy_faucet_config` before issuing a ticket.

When Testnet returns `verification_required`, open the returned `verificationUrl`
in a browser. Check the Psy ID and complete Turnstile on the official account
page. The page submits the grant. Skip `execute_claim_faucet` for this flow.
Use the displayed operator ID to check `get_claimable` after settlement.

When the result is `prepared`, after reviewing
the wallet and endpoint, pass the ticket to `execute_claim_faucet`. A grant
arrives as a claimable from the returned operatorUserId. After settlement use
the public claim tools to add it to the wallet balance.

### Public claims

Use `prepare_claim_all` with a nonempty `sender_user_ids` list and the token
to claim. Check the selected wallet, network and sender list in the preview,
then pass its ticket to `execute_claim_all`. All public claim calls go into
one SDK transaction. The active policy must allow `claim`. The claimed amount
does not consume outgoing payment budget. A submitted result includes the
end-user-leaf hash and the sender IDs.

### Policy audit

Use `get_spend_log` for authorized charges and `get_blocked` for refusals
during policy checks. Each tool accepts `policy_id` and `limit` (default 20).
Each server process retains up to 100 entries of each kind until restart.
The spend log preferentially keeps positive charges when it fills.
The response includes the retained and discarded counts before filtering.
Each authorized batch payment has its own entry with the shared transaction
hash. An unknown broadcast outcome retains its charge. Refusals during a
preview appear in the blocked log and consume no budget.

### Contract authoring

Call `psy_agent_instructions` for the quickstart or `psy_get_doc` for a syntax
topic. Use `psyup_new` with a project name, `write_source` with the project,
relative path and source, then `psyup_build` with the project name. These tools
use the installed psyup binary and the same project layouts as the Rust server.
Set `PSY_MCP_CONTRACTS_ROOT` to override the default `~/psy-mcp-contracts`
directory and `PSYUP_BIN` to select a different installed binary.
A project name starts with a letter or digit. A psyup run is stopped after
10 minutes; `PSY_MCP_PSYUP_TIMEOUT_SECONDS` changes the limit. `write_source`
refuses any path with a `.git` component, in any letter case.

Use `prepare_call_contract` with the deployed contract_id, method_name and
inputs. Supply large unsigned inputs as decimal strings to preserve precision.
The policy must explicitly allow `call_contract:<contract_id>` and have room
for the fixed 1 PSY policy charge. Pass the ticket to `execute_call_contract`
for host review and submission. Use token-specific tools for PSY and USDT.

To deploy a compiled project, allow `deploy_contract` on the selected wallet
policy and call `prepare_psyup_deploy` with the project name. Review the
network, wallet, artifact SHA-256 and 1,000,000,000 Nano policy charge.
After approval, pass the confirmation token to `execute_psyup_deploy`.
A successful submission returns the coordinator's contract UUID.


### Private payments, mixed batches and x402

- Pass the recipient's shielded address, Nostr public key, token and amount to
  `prepare_private_transfer`. Confirm its ticket with `execute_private_transfer`.
  The server saves the recovery note under the selected network in the keystore
  before submission and publishes the proof and encrypted secrets to that
  network's configured `nostr_relay_url`. If submission succeeds and delivery
  fails, retain the transaction hash and use the recovery file for redelivery.
- `prepare_private_claim` accepts one explicit note. Omit it to query the
  active wallet's inbox at a configured `api_services_url`. The confirmation
  covers the listed commitments. `execute_private_claim` submits those claims.
- `prepare_claim_batch` accepts `public_claims`, `transfers`, `private_notes`
  and `drain_private`. Review each recipient, amount and token before calling
  `execute_claim_batch`. All legs must be allowed by the same wallet policy.
- For a paid URL, supply a wallet session, `url`, and optionally `maxAmount` to
  `prepare_x402_fetch`. A free resource returns immediately. A 402 produces a
  quote bound to the URL, seller, network, token and price. Confirm the ticket
  with `execute_x402_fetch`. A paid response includes the receipt for retry.
  Sellers use `x402_verify` with `x_payment`, `expectedAmount` (the price in
  token base units, above zero) and `expectedAsset` (`PSY`, `USDT`, `USDT_P` or
  a token contract ID). All three are required and unknown arguments are
  refused. The receipt and the indexed transfer must both be in the expected
  asset and cover the price. Verification checks recent indexed transfers to
  the active wallet, consumes the matched transaction in the Rust-compatible
  keystore receipt journal and returns its `contractId`. It does not prove who
  presented the receipt: any party that knows a recent matching transfer can
  present it once.

## Bridge

Use `get_bridge_config` to list the selected network's L1 chains, contracts and tokens.
Use the chain **index** from that list for source and destination, separate from the EVM chain ID.
`get_l1_balance` accepts an explicit EVM `address`. Without one it uses the server signer.
Only the server environment should contain `PSY_MCP_L1_KEY`. Never send it as a tool argument.

For each operation, show the full prepare result to the user and wait for explicit
approval before sending its single-use `confirmation_token` to the matching execute tool.
Existing wallet policies and host approval still apply.

- `prepare_deposit` takes `source_chain_index`, `token` and `amount_base_units`.
  One USDT is 1000000 units and one PSY is 1000000000 units. Execution can first
  approve the ERC-20 gateway for the exact amount. The L1 signer pays gas.
- `prepare_claim_deposit` accepts `source_chain_index` and `deposit_index`, or a
  `backup_path`. Claim after the deposit has been proved.
- `prepare_withdraw` takes `dest_chain_index`, `l1_recipient`, `token` and `amount`
  in base units. An optional nonce must be a nonzero 32-byte hex value.
  L2 submission does not confirm L1 settlement.
- `prepare_claim_batch` accepts `deposit_refs` (source index and deposit index),
  `deposit_indices` (chain 0), `backup_paths` and `withdraws` alongside existing items.

Protect the private backups in `networks/<network>/deposits/<source_chain_index>/`
under the keystore. If broadcast or delivery times out, check the L1 receipt first.
Use `prepare_retry_deposit_delivery` with the saved `backup_path` to retry Nostr
delivery without paying again. The policy must allow `retry_deposit_delivery`.
