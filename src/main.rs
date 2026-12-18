//! Psy Wallet — MCP server (native Rust, over `WalletSession`).
//!
//! Exposes the real Psy wallet engine (`psy_prover::session::WalletSession`) to
//! AI agents as MCP tools, so registration, transfers, and claim/UPS batching
//! run with REAL client-side Plonky2 proving through the prove-proxy — not a
//! mock. Human control is expressed ahead of time as spending policy (caps +
//! allowlists + session TTL, enforced below the model in `policy.rs`); the agent
//! holds a session token and never the key.
//!
//! Config (endpoints incl. prove_proxy_url and api_services_url) is read from
//! the standard Psy `config.json` via `PsyConfigGoldilocks`, exactly as the CLI
//! and the relayer daemon build their sessions.

mod owner_approval;
mod transaction_preview;
mod token_units;
mod agent_account;
mod keystore;
mod nostr_delivery;
mod l1;
mod x402;
mod policy;
mod wallet;
mod psyup;
mod psy_lang_docs;

mod startup;
mod wallet_tools;
mod x402_state;
mod x402_tools;
mod network;
mod claims_tools;
mod services_http;
mod private_tools;

use std::{collections::HashMap, sync::Arc, time::{Duration, Instant}};

use std::future::Future;
use futures_util::future::{FutureExt, Shared};
use tokio::sync::oneshot;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Parameters;
use rmcp::model::{CallToolRequestParam, CallToolResult, Content, ErrorData as McpError, Implementation, ListToolsResult, ServerCapabilities, ServerInfo, Tool};
use rmcp::service::RequestContext;
use rmcp::{tool, tool_router, RoleServer, ServerHandler, ServiceExt};
use rand::RngCore;
use serde::Deserialize;
use token_units::nano_equivalent;
use serde_json::json;

use network::NetworkId;
use policy::{AuthorizeAutoSessionArgs, auto_session_method, contract_call_method, Limits, PolicyEngine, SELF_RECIPIENT};
use wallet::{WalletManager, CONTRACT_PSY, CONTRACT_USDT};

/// Every transfer updates at least the fee payer's PSY balance slot.
const MIN_TRANSFER_FEE_NANO: u64 = psy_config::GUTA_FEE + psy_config::DA_FEE;

const CONTRACT_POLICY_CHARGE_NANO: u64 = 1_000_000_000;

fn is_token_contract(contract_id: u64) -> bool {
    contract_id == CONTRACT_PSY || contract_id == CONTRACT_USDT
}

/// Refuses unknown symbols instead of mapping them to PSY: a 402 challenge
/// naming asset "USDC" with USDC-scaled figures must not get paid in PSY at
/// that number. Same reason the x402 module refuses unknown SCHEMES.
fn contract_for(token: &str) -> Option<u64> {
    match token.to_ascii_uppercase().as_str() {
        "PSY" => Some(CONTRACT_PSY),
        "USDT" | "USDT_P" => Some(CONTRACT_USDT),
        _ => None,
    }
}

/// Chain-read balance pre-flight for spend tools. Bug #6: an over-budget USDT
/// transfer used to sail into proving and fail on the circuit's assertion
/// ~45s (and one fee) later, while PSY failed fast in the wallet layer —
/// same user mistake, two very different experiences, and the prove-stage
/// message names an assertion instead of the balance. One check for every
/// token, BEFORE any budget is charged. The PSY leg additionally needs the
/// tx fee headroom; USDT fees are charged in PSY.
async fn ensure_spendable_balance(
    wallet: &WalletManager,
    network: &NetworkId, 
    contract: u64, 
    amount: u64, 
    token_label: &str,
) -> Result<(), String> {
    let bal = wallet
        .balance(network, contract)
        .await
        .map_err(|e| format!("could not read the {token_label} balance: {e:#}"))?;
    if bal < amount {
        return Err(format!(
            "insufficient {token_label} balance: {bal} available, {amount} needed — the transfer was NOT sent (no fee charged)"
        ));
    }
    if contract == CONTRACT_PSY {
        let with_fee = amount.checked_add(MIN_TRANSFER_FEE_NANO).ok_or_else(|| {
            "transfer amount plus the minimum network fee exceeds the supported amount range".to_string()
        })?;
        if bal < with_fee {
            return Err(format!(
                "insufficient PSY balance for transfer plus the minimum network fee: {bal} available, {with_fee} needed"
            ));
        }
    } else {
        let psy_bal = wallet
            .balance(network, CONTRACT_PSY)
            .await
            .map_err(|e| format!("could not read the PSY balance needed for the transaction fee: {e:#}"))?;
        if psy_bal < MIN_TRANSFER_FEE_NANO {
            return Err(format!(
                "insufficient PSY balance for the minimum network fee: {psy_bal} available, {MIN_TRANSFER_FEE_NANO} needed"
            ));
        }
    }
    Ok(())
}

/// JSON result helpers — every tool returns one structured JSON blob.
fn ok_json(value: serde_json::Value) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![Content::text(
        json!({ "status": "ok" }).as_object().map(|_| ()).map_or_else(
            || value.to_string(),
            |_| {
                let mut merged = json!({ "status": "ok" });
                if let (Some(m), Some(v)) = (merged.as_object_mut(), value.as_object()) {
                    for (k, val) in v {
                        m.insert(k.clone(), val.clone());
                    }
                }
                merged.to_string()
            },
        ),
    )]))
}

fn err_json(reason: impl std::fmt::Display, extra: serde_json::Value) -> Result<CallToolResult, McpError> {
    let mut v = json!({ "status": "error", "error": reason.to_string() });
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in e {
            m.insert(k.clone(), val.clone());
        }
    }
    Ok(CallToolResult::error(vec![Content::text(v.to_string())]))
}

macro_rules! wallet_network {
    ($wallet:expr, $requested:expr) => {
        match $wallet.network_for($requested).await {
            Ok(network) => network,
            Err(e) => return err_json(e, json!({ "gate": "network" })),
        }
    };
}
pub(crate) use wallet_network;

struct ServerState {
    wallet: WalletManager,
}

const TRANSACTION_CONFIRMATION_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone)]
struct PendingTransaction {
    user_id: Option<u64>,
    summary: serde_json::Value,
    transaction_policy: Option<String>,
    charges: Vec<policy::PolicyCharge>,
    operation: String,
    arguments: rmcp::model::JsonObject,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct PsyWalletServer {
    /// `WalletManager` owns one async lock per network. Tool handlers never
    /// wrap it in another mutex, so a long proof on one network cannot block
    /// another network.
    state: Arc<ServerState>,
    /// Kept separate from wallet sessions: replay accounting never needs to
    /// wait for a proof, nor extend the wallet lock while persisting its set.
    consumed_payments: Arc<x402_state::ConsumedPayments>,
    /// The policy engine lives OUTSIDE the wallet mutex, behind a sync lock
    /// that is never held across an await: the wallet lock is held for whole
    /// tool bodies, including multi-minute proving and settlement waits, and
    /// the emergency pause must not queue behind them. This is what makes
    /// pause_policy an actual kill switch instead of a 10-minute promise.
    /// Lock rule: policy guards finish before any `.await`; wallet and replay
    /// locks are never acquired while a policy guard is live.
    policy: Arc<std::sync::Mutex<PolicyEngine>>,
    /// Prepared transaction arguments live only in this process. Execute calls
    /// receive a one-time opaque token, never a second editable copy of the
    /// recipient/amount payload.
    pending_transactions: Arc<std::sync::Mutex<HashMap<String, PendingTransaction>>>,
    tool_router: ToolRouter<PsyWalletServer>,
}

impl PsyWalletServer {
    async fn authorize_wallet(
        &self,
        network: &NetworkId,
        token: &str,
        recipient: &str,
        amount: u64,
        method: &str,
    ) -> anyhow::Result<policy::Authorization> {
        let user_id = self.state.wallet.current_user(network).await.map(|user| user.user_id);
        self.policy
            .lock()
            .unwrap()
            .authorize_for(network.as_str(), user_id, token, recipient, amount, method)
    }

    async fn authorize_wallet_aliases(
        &self,
        network: &NetworkId,
        token: &str,
        recipients: &[&str],
        amount: u64,
        method: &str,
    ) -> anyhow::Result<policy::Authorization> {
        let user_id = self.state.wallet.current_user(network).await.map(|user| user.user_id);
        self.policy
            .lock()
            .unwrap()
            .authorize_aliases_for(network.as_str(), user_id, token, recipients, amount, method)
    }

    async fn check_wallet_can_act(&self, network: &NetworkId, token: &str, method: &str) -> anyhow::Result<()> {
        let user_id = self.state.wallet.current_user(network).await.map(|user| user.user_id);
        self.policy.lock().unwrap().check_can_act_for(network.as_str(), user_id, token, method)
    }

    async fn authorize_wallet_batch(
        &self,
        network: &NetworkId,
        token: &str,
        legs: &[(&str, u64)],
        method: &str,
    ) -> anyhow::Result<policy::Authorization> {
        let user_id = self.state.wallet.current_user(network).await.map(|user| user.user_id);
        self.policy
            .lock()
            .unwrap()
            .authorize_batch_for(network.as_str(), user_id, token, legs, method)
    }
}

// ── Tool argument schemas ─────────────────────────────────────────────

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateWalletArgs {
    /// Psy config network. Omit to use the server's --network default.
    #[serde(default)]
    network: Option<String>,
    /// Local account name saved in the keystore; not part of the on-chain identity.
    #[serde(default = "default_wallet_name")]
    name: String,
    /// "generate" a fresh key and register it, or "load" an existing private key.
    #[serde(default = "default_generate")]
    mode: String,
    /// Signing circuit for generated keys or private_key_env loads. Defaults to `zk`.
    /// Supported held-key values: `zk`, `secp256k1`, `eth-personal-secp256k1`.
    #[serde(default)]
    sign_type: Option<String>,
    /// Exact registered signing-circuit fingerprint. Mutually exclusive with sign_type.
    /// A key_file already records its fingerprint and does not accept an override.
    #[serde(default)]
    fingerprint: Option<String>,
    /// For mode="load": the NAME of an environment variable (set by the owner
    /// in the server's environment) holding the private key. The key itself is
    /// never a tool argument — an argument is model context, and a key that
    /// has passed through the transcript is burned.
    #[serde(default)]
    private_key_env: Option<String>,
    /// For mode="load": alternatively, a key-backup file written by this
    /// server (the generate flow's backup, or PSY_MCP_KEY_FILE format).
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default = "default_agent")]
    agent_id: String,
    #[serde(default)]
    #[serde(rename = "perTransaction", alias = "per_transaction_nano")]
    per_transaction_nano: Option<u64>,
    /// Daily cap. The day is the UTC calendar day: the counter resets at 00:00 UTC.
    #[serde(default)]
    #[serde(rename = "perDay", alias = "per_day_nano")]
    per_day_nano: Option<u64>,
    /// 30-day cap over fixed windows: the counter resets every 30 days counted
    /// from the Unix epoch, not 30 days after a payment. Omit for no monthly limit.
    #[serde(default)]
    #[serde(rename = "perMonth", alias = "per_month_nano")]
    per_month_nano: Option<u64>,
    #[serde(default)]
    #[serde(rename = "totalBudget", alias = "total_budget_nano")]
    total_budget_nano: Option<u64>,
    /// Required to load an existing wallet or authorize policy widening.
    #[serde(default)]
    owner_token: Option<String>,
    /// Who this agent may pay. Omit for "anyone"; pass a list to restrict it.
    /// Entries may be user ids (`1234`), Psy IDs (`Psy-00001234`), shielded
    /// addresses (`0x…`), or the URL/host of an x402 seller — they are matched
    /// in canonical form, so spelling never decides whether a payment goes
    /// through. An empty list means "pay nobody" (claims still work).
    #[serde(default, alias = "allowedRecipients")]
    allowed_recipients: Option<Vec<String>>,
}
fn default_wallet_name() -> String { "Wallet".to_string() }

fn default_generate() -> String { "generate".into() }
fn default_agent() -> String { "default-agent".into() }

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct MintAgentAccountArgs {
    /// Psy config network. Omit to use the server's --network default.
    #[serde(default)]
    network: Option<String>,
    /// Capabilities as "contract_id:method_name", e.g. ["0:transfer", "0:claim"].
    /// This IS the agent's authority — anything omitted is unprovable.
    capabilities: Vec<String>,
    /// Exact number of contract calls per transaction (equality-enforced by the
    /// circuit, so this is a transaction shape, not a budget). A spend session
    /// carries 2 introspectable txs (the sd-call + the endcap), so the default
    /// 2 is the minimum for an agent that SPENDS or CLAIMS — minting with 1
    /// makes every spend fail at prove with "SD key circuit expects 1
    /// introspectable txs, but session has 2 txs" (live-verified 2026-08-15:
    /// transfer/claim/claim_batch/call_contract all rejected on a shape-1
    /// agent; the same ops on a shape-2 agent pass the shape gate).
    #[serde(default = "default_calls_per_tx")]
    calls_per_transaction: u64,
    #[serde(default = "default_agent")]
    agent_id: String,
    #[serde(default)]
    #[serde(rename = "perTransaction")]
    per_transaction_nano: Option<u64>,
    #[serde(default)]
    #[serde(rename = "perDay")]
    per_day_nano: Option<u64>,
    #[serde(default)]
    #[serde(rename = "perMonth")]
    per_month_nano: Option<u64>,
    #[serde(default)]
    #[serde(rename = "totalBudget")]
    total_budget_nano: Option<u64>,
    /// Same meaning as create_wallet's: omit for "anyone". The circuit cannot
    /// constrain recipients, so this list is the only thing that does.
    #[serde(default)]
    allowed_recipients: Option<Vec<String>>,
    /// Required when the server was started with PSY_MCP_OWNER_TOKEN set.
    #[serde(default)]
    owner_token: Option<String>,
}
fn default_calls_per_tx() -> u64 {
    // 2, not 1: a spend session carries 2 introspectable txs (sd-call + endcap),
    // and the mandate circuit enforces this by EQUALITY — an agent minted with 1
    // cannot spend or claim at all (see the field docs above).
    2
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct IssueSessionArgs {
    policy_id: String,
    #[serde(default = "default_ttl")]
    ttl_minutes: u64,
    /// Optional lifetime cap for this session token, in nano-PSY.
    #[serde(default)]
    #[serde(rename = "maxSessionTotal", alias = "max_session_total", alias = "max_session_total_nano")]
    max_session_total_nano: Option<u64>,
    /// Required when the server was started with PSY_MCP_OWNER_TOKEN set.
    #[serde(default)]
    owner_token: Option<String>,
}
fn default_ttl() -> u64 { 60 }

#[derive(Deserialize, schemars::JsonSchema)]
struct PsyGetDocArgs {
    /// One of: types, contract, variables, control, assert, struct, operators, storage.
    topic: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct PsyupNewArgs {
    /// Project name — letters, digits, `_`, `-` only.
    name: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct WriteSourceArgs {
    /// Existing project name (created by psyup_new).
    project: String,
    /// Project-relative file path, e.g. `src/main.psy`. Must stay inside the project.
    path: String,
    /// Full file contents to write (overwrites).
    source: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct PsyupBuildArgs {
    /// Existing project name.
    project: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PsyupDeployArgs {
    #[serde(default)]
    network: Option<String>,
    /// Existing project name.
    project: String,
    /// Agent spending session. Deploying is POLICY-GATED like any spend: the
    /// policy must explicitly allow the `deploy_contract` method (owner adds it
    /// via update_policy), and the deploy fee is charged against the caps.
    session: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CallContractArgs {
    #[serde(default)]
    network: Option<String>,
    /// Agent spending session. Calling is POLICY-GATED like any spend: the
    /// policy must allow `call_contract:<contract_id>` for this contract, and
    /// the call fee is charged against the caps.
    session: String,
    /// Deployed contract id — what `psyup_deploy` printed as `contract_id`.
    contract_id: u64,
    /// Method on that contract, e.g. `main` (a zero-arg pure function) or any
    /// #[contract_method] the project compiled.
    method_name: String,
    /// Method inputs as a JSON array of integers, e.g. `[860160, 5000000000]`.
    /// Omit (or pass `[]`) for a zero-argument method.
    #[serde(default)]
    inputs: Vec<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PolicyIdArgs {
    policy_id: String,
    /// Required for resume_policy when PSY_MCP_OWNER_TOKEN is set. (pause
    /// never needs it — pausing is always allowed, it only removes authority.)
    #[serde(default)]
    owner_token: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UpdatePolicyArgs {
    policy_id: String,
    /// Omit to leave the per-payment cap unchanged.
    #[serde(default)]
    #[serde(rename = "perTransaction", alias = "per_transaction_nano")]
    per_transaction_nano: Option<u64>,
    /// Omit to leave the daily cap unchanged. The day is the UTC calendar day.
    #[serde(default)]
    #[serde(rename = "perDay", alias = "per_day_nano")]
    per_day_nano: Option<u64>,
    /// 30-day cap over fixed windows (resets every 30 days counted from the
    /// Unix epoch). OMIT to leave it unchanged; pass `null` to remove
    /// it.
    #[serde(default, alias = "perMonth")]
    per_month_nano: Option<Option<u64>>,
    /// Lifetime cap. OMIT to leave it unchanged; pass `null` to remove it.
    #[serde(default, deserialize_with = "double_option", alias = "totalBudget")]
    total_budget_nano: Option<Option<u64>>,
    /// Who the agent may pay. OMIT to leave the current allow-list unchanged
    /// (so a "tighten my budget" edit can never silently widen it to anyone);
    /// pass `null` to explicitly clear it (pay anyone); pass a list to replace
    /// it.
    #[serde(default, deserialize_with = "double_option", alias = "allowedRecipients")]
    allowed_recipients: Option<Option<Vec<String>>>,
    /// Omit or empty to leave the method list unchanged.
    #[serde(default)]
    allowed_methods: Option<Vec<String>>,
    /// Limits to REMOVE, e.g. ["perMonth","totalBudget","allowedRecipients"].
    /// rmcp strips JSON `null` from parameters, so "pass null to clear" can
    /// never be distinguished from "omit" — this is the explicit way to clear.
    #[serde(default, alias = "removeLimits")]
    remove_limits: Option<Vec<String>>,
    /// Required when the server was started with PSY_MCP_OWNER_TOKEN set.
    #[serde(default)]
    owner_token: Option<String>,
}

/// Distinguishes "field absent" (`None`) from "field present and null"
/// (`Some(None)`) — the difference between "leave the allow-list alone" and
/// "clear it". `#[serde(default)]` alone collapses both to `None`.
fn double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Verify the server credential supplied internally after host approval.
/// The MCP request handler requires a configured credential for wallet
/// selection, session issuance, automatic grants, policy edits and resume.
fn owner_gate(supplied: Option<&str>) -> Result<(), String> {
    let expected = match std::env::var("PSY_MCP_OWNER_TOKEN") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(()),
    };
    let supplied = supplied.unwrap_or("");
    // Constant-time comparison — an equality that short-circuits would let a
    // caller grow a prefix byte by byte from the timing.
    let a = expected.as_bytes();
    let b = supplied.as_bytes();
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= (*a.get(i).unwrap_or(&0) ^ *b.get(i).unwrap_or(&0)) as usize;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err("wallet administration requires host approval".to_string())
    }
}

/// Every routed operation in this list can cause an on-chain write, an L1
/// write, or a payment made on the caller's behalf. Keeping the classification
/// in one place makes the router test able to prove that raw execution routes
/// are not advertised.
fn is_transaction_tool(name: &str) -> bool {
    transaction_preview::validator(name).is_some()
}

fn validate_arguments<T: serde::de::DeserializeOwned>(arguments: serde_json::Value) -> serde_json::Result<()> {
    serde_json::from_value::<T>(arguments).map(drop)
}

fn execute_schema(_operation: &str) -> Arc<rmcp::model::JsonObject> {
    let schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "confirmation_token": {
                "type": "string",
                "description": "One-time ticket from the matching preview. Opens the host approval form."
            }
        },
        "required": ["confirmation_token"]
    });
    Arc::new(schema.as_object().unwrap().clone())
}

fn prepare_schema(tool: &Tool) -> Arc<rmcp::model::JsonObject> {
    let mut schema = (*tool.input_schema).clone();
    if let Some(properties) = schema.get_mut("properties").and_then(serde_json::Value::as_object_mut) {
        properties.remove("owner_token");
    }
    if let Some(required) = schema.get_mut("required").and_then(serde_json::Value::as_array_mut) {
        required.retain(|value| value.as_str() != Some("owner_token"));
    }
    if is_transaction_tool(tool.name.as_ref()) {
        if let Some(required) = schema.get_mut("required").and_then(|v| v.as_array_mut()) {
            required.retain(|v| v.as_str() != Some("session"));
        }
        if schema.get("properties").is_some_and(|properties| properties.get("session").is_some()) {
            schema.get_mut("properties").unwrap()["policy_id"] = json!({"type":"string", "description":"Select a wallet policy for manual approval when session is omitted."});
        }
        if let Some(session) = schema.get_mut("properties").and_then(|p| p.get_mut("session")) {
            session["description"] = json!("Optional. Omit for a manually confirmed transaction.");
        }
    }
    Arc::new(schema)
}

fn redacted_transaction_summary(arguments: &rmcp::model::JsonObject) -> serde_json::Value {
    fn redact(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if key == "note" && value.is_string() {
                        use sha2::Digest;
                        *value = json!({"sha256": hex::encode(sha2::Sha256::digest(value.as_str().unwrap().as_bytes()))});
                    } else if matches!(key.as_str(), "session" | "owner_token" | "private_key" | "private_key_env") {
                        *value = serde_json::Value::String("[redacted]".to_string());
                    } else {
                        redact(value);
                    }
                }
            }
            serde_json::Value::Array(values) => values.iter_mut().for_each(redact),
            _ => {}
        }
    }

    let mut summary = serde_json::Value::Object(arguments.clone());
    redact(&mut summary);
    summary
}

fn confirmation_wrapped_tools(router: &ToolRouter<PsyWalletServer>) -> Vec<Tool> {
    let mut tools = Vec::new();
    for tool in router.list_all() {
        if !is_transaction_tool(tool.name.as_ref()) {
            let mut tool = tool;
            tool.input_schema = prepare_schema(&tool);
            tools.push(tool);
            continue;
        }

        let original_name = tool.name.to_string();
        if auto_session_method(&original_name).is_some() {
            let mut headless = tool.clone();
            headless.name = format!("auto_{original_name}").into();
            headless.description = Some(format!(
                "Execute {original_name} immediately on the explicitly authorized wallet only. Uses its internal session and policy. No per-transaction prompt."
            ).into());
            let mut schema = (*tool.input_schema).clone();
            let network_key = if original_name == "x402_fetch" { "psy_network" } else { "network" };
            if let Some(properties) = schema.get_mut("properties").and_then(|v| v.as_object_mut()) {
                properties.remove("session");
                properties.remove(network_key);
            }
            if let Some(required) = schema.get_mut("required").and_then(|v| v.as_array_mut()) {
                required.retain(|v| v.as_str() != Some("session") && v.as_str() != Some(network_key));
            }
            headless.input_schema = Arc::new(schema);
            headless.annotations = Some(rmcp::model::ToolAnnotations {
                title: Some(format!("Automatic session: {original_name}")), read_only_hint: Some(false),
                destructive_hint: Some(true), idempotent_hint: Some(false), open_world_hint: Some(true),
            });
            tools.push(headless);
        }
        let original_description = tool.description.as_deref().unwrap_or("Submit a transaction");
        tools.push(Tool {
            name: format!("prepare_{original_name}").into(),
            description: Some(
                format!(
                    "PREPARE ONLY — does not authorize, spend budget, or submit anything. Stores the exact arguments for `{original_name}` for five minutes and returns a one-time confirmation token plus the full transaction summary. {original_description}"
                )
                .into(),
            ),
            input_schema: prepare_schema(&tool),
            annotations: Some(rmcp::model::ToolAnnotations {
                title: Some(format!("Prepare {original_name}")),
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            }),
        });
        tools.push(Tool {
            name: format!("execute_{original_name}").into(),
            description: Some(format!("Open the host approval form for the saved {original_name} preview. Submit only upon approval in that form.").into()),
            input_schema: execute_schema(&original_name),
            annotations: Some(rmcp::model::ToolAnnotations {
                title: Some(format!("Execute {original_name}")),
                read_only_hint: Some(false),
                destructive_hint: Some(true),
                idempotent_hint: Some(false),
                open_world_hint: Some(true),
            }),
        });
    }
    tools
}

/// Policy creation and widening require a configured server credential.
fn owner_gate_for_widening(supplied: Option<&str>, what: &str) -> Result<(), String> {
    match std::env::var("PSY_MCP_OWNER_TOKEN") {
        Ok(v) if !v.trim().is_empty() => owner_gate(supplied)
            .map_err(|_| format!("refused: this edit {what} — policy widening requires host approval")),
        _ => Err(format!(
            "refused: this edit {what}, and this server was started WITHOUT PSY_MCP_OWNER_TOKEN, \
             restart the server with the credential configured and approve the operation in the client."
        )),
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SessionArg { session: String }

#[derive(Deserialize, schemars::JsonSchema)]
struct NetworkArgs {
    #[serde(default)]
    network: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SelectWalletArgs {
    #[serde(default)]
    network: Option<String>,
    /// Decimal user id or public pk hash returned by list_wallets.
    user: String,
    #[serde(default)]
    owner_token: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct DescribePolicyArgs {
    /// Which policy to describe. Omit when the server holds only one.
    #[serde(default)]
    policy_id: Option<String>,
    /// An agent that holds only a session token can name its policy with it.
    #[serde(default)]
    session: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SpendLogArgs {
    /// How many entries to return (1–100, default 20).
    #[serde(default)]
    limit: Option<u32>,
    /// Restrict to one policy; omit to see every agent's spends.
    #[serde(default)]
    policy_id: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TransferArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    to_user_id: u64,
    #[serde(rename = "amount")]
    amount_nano: u64,
    #[serde(default = "default_psy")]
    token: String,
}
fn default_psy() -> String { "PSY".into() }

/// One payment inside a batch.
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BatchPayment {
    /// Who to pay.
    to_user_id: u64,
    /// How much, in Nano.
    #[serde(rename = "amount")]
    amount_nano: u64,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TransferBatchArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// The payments to make. All-or-nothing: if the policy refuses any one of
    /// them, none are sent and no budget is consumed.
    payments: Vec<BatchPayment>,
    #[serde(default = "default_psy")]
    token: String,
}

#[tool_router]
impl PsyWalletServer {
    pub async fn new(wallet: WalletManager) -> Self {
        // A wallet restored at startup (PSY_MCP_KEY_FILE) is already loaded by
        // the time the engine is built, so tell the engine which identity it is
        // governing before it authorizes anything.
        let network = wallet.default_network().clone();
        let restored = wallet.current_user(&network).await.map(|u| u.user_id);
        let mut engine = PolicyEngine::load_or_new(&keystore::keystore_dir());
        if let Some(uid) = restored {
            engine.set_current_wallet(network.as_str(), uid);
        }
        Self {
            state: Arc::new(ServerState { wallet }),
            consumed_payments: Arc::new(x402_state::ConsumedPayments::load(&keystore::keystore_dir())),
            // Budgets — including the lifetime cap — survive restarts; an
            // engine that forgets its counters re-grants them on every crash
            // loop.
            policy: Arc::new(std::sync::Mutex::new(engine)),
            pending_transactions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            tool_router: Self::all_tools_router(),
        }
    }

    fn all_tools_router() -> ToolRouter<Self> {
        Self::tool_router()
            + Self::wallet_tools_router()
            + Self::claims_tools_router()
            + Self::private_tools_router()
            + Self::x402_tools_router()
    }

    // ── Contract authoring (psyup) ──────────────────────────────────────────

    #[tool(
        description = "Scaffold a new Psy-lang contract project from the official boilerplate, under the contracts root (PSY_MCP_CONTRACTS_ROOT, default ~/psy-mcp-contracts). Runs `psyup new` with the installed toolchain. Then use write_source / psyup_build to iterate."
    )]
    async fn psyup_new(&self, Parameters(a): Parameters<PsyupNewArgs>) -> Result<CallToolResult, McpError> {
        let root = match psyup::contracts_root() {
            Ok(r) => r,
            Err(e) => return err_json(e, json!({})),
        };
        if let Err(e) = std::fs::create_dir_all(&root) {
            return err_json(format!("cannot create contracts root {}: {e}", root.display()), json!({}));
        }
        let dir = match psyup::project_dir(&root, &a.name) {
            Ok(d) => d,
            Err(e) => return err_json(e, json!({})),
        };
        if dir.exists() {
            return err_json(format!("project `{}` already exists", a.name), json!({}));
        }
        match psyup::run_psyup(&["new", &a.name], &root, &[]).await {
            Ok((true, out)) => ok_json(json!({ "ok": true, "project": a.name, "path": dir.display().to_string(), "output": out })),
            Ok((false, out)) => err_json(format!("psyup new failed:\n{out}"), json!({ "output": out })),
            Err(e) => err_json(e, json!({})),
        }
    }

    #[tool(
        description = "Write (or overwrite) one source file inside an existing contract project. `path` is project-relative and must stay inside the project — traversal is refused. After writing, call psyup_build to compile."
    )]
    async fn write_source(&self, Parameters(a): Parameters<WriteSourceArgs>) -> Result<CallToolResult, McpError> {
        if let Err(e) = psyup::check_source_size(a.source.len()) {
            return err_json(e, json!({ "gate": "args" }));
        }
        let root = match psyup::contracts_root() {
            Ok(r) => r,
            Err(e) => return err_json(e, json!({})),
        };
        let dir = match psyup::project_dir(&root, &a.project) {
            Ok(d) => d,
            Err(e) => return err_json(e, json!({})),
        };
        if !dir.is_dir() {
            return err_json(
                format!("project `{}` does not exist — create it with psyup_new first", a.project),
                json!({}),
            );
        }
        // Source lives where Dargo.toml lives (dapp templates nest it under contract/).
        let cdir = match psyup::find_contract_dir(&dir) {
            Ok(c) => c,
            Err(e) => return err_json(e, json!({})),
        };
        let file = match psyup::safe_project_file(&cdir, &a.path) {
            Ok(f) => f,
            Err(e) => return err_json(e, json!({})),
        };
        if let Some(parent) = file.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return err_json(format!("cannot create {}: {e}", parent.display()), json!({}));
            }
        }
        if let Err(e) = std::fs::write(&file, &a.source) {
            return err_json(format!("cannot write {}: {e}", file.display()), json!({}));
        }
        ok_json(json!({ "ok": true, "project": a.project, "path": file.display().to_string(), "bytes": a.source.len() }))
    }

    #[tool(
        description = "Compile a contract project with the installed toolchain (`psyup build` → dargo compile). Returns the compiler output; iterate with write_source until it succeeds."
    )]
    async fn psyup_build(&self, Parameters(a): Parameters<PsyupBuildArgs>) -> Result<CallToolResult, McpError> {
        let root = match psyup::contracts_root() {
            Ok(r) => r,
            Err(e) => return err_json(e, json!({})),
        };
        let dir = match psyup::project_dir(&root, &a.project) {
            Ok(d) => d,
            Err(e) => return err_json(e, json!({})),
        };
        if !dir.is_dir() {
            return err_json(format!("project `{}` does not exist — create it with psyup_new first", a.project), json!({}));
        }
        let cdir = match psyup::find_contract_dir(&dir) {
            Ok(c) => c,
            Err(e) => return err_json(e, json!({})),
        };
        match psyup::run_psyup(&["build"], &cdir, &[]).await {
            Ok((true, out)) => ok_json(json!({ "ok": true, "project": a.project, "output": out })),
            Ok((false, out)) => err_json(format!("build failed:\n{out}"), json!({ "output": out })),
            Err(e) => err_json(e, json!({})),
        }
    }

    #[tool(
        description = "Deploy a compiled contract project to the chain (`psyup deploy` → psy_user_cli deploy-contract). POLICY-GATED like any spend: needs a valid session, the policy must allow the `deploy_contract` method (owner adds it via update_policy), and the 1 PSY deploy fee is charged against the policy caps. Signs with THIS wallet's private key."
    )]
    async fn psyup_deploy(&self, Parameters(a): Parameters<PsyupDeployArgs>) -> Result<CallToolResult, McpError> {
        let state = &self.state;
        let network = wallet_network!(state.wallet, a.network.as_deref());
        let (key_hex, key_user_id) = match state.wallet.current_user(&network).await {
            Some(u) => (u.private_key.to_string(), u.user_id),
            None => return err_json("no wallet loaded — deploy needs a wallet to pay the deploy fee", json!({})),
        };
        if let Some(user) = state.wallet.current_user(&network).await {
            self.policy.lock().unwrap().set_current_wallet(network.as_str(), user.user_id);
        }
        // Policy gate BELOW the model, same shape as transfer. The deploy fee
        // is charged as one 1 PSY spend so the daily/30-day caps bound how much
        // an agent can deploy, and the audit trail shows it like any spend.
        let auth = match self
            .authorize_wallet(&network, &a.session, SELF_RECIPIENT, CONTRACT_POLICY_CHARGE_NANO, "deploy_contract")
            .await
        {
            Ok(auth) => auth,
            Err(e) => return err_json(format!("policy denied: {e:#}"), json!({ "gate": "policy" })),
        };
        if auth.user_id != Some(key_user_id) {
            self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
            return err_json(
                "active wallet changed while deploy was being authorized; refusing to use a different key",
                json!({ "gate": "wallet" }),
            );
        }
        let root = match psyup::contracts_root() {
            Ok(r) => r,
            Err(e) => {
                self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
                return err_json(e, json!({}));
            }
        };
        let dir = match psyup::project_dir(&root, &a.project) {
            Ok(d) => d,
            Err(e) => {
                self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
                return err_json(e, json!({}));
            }
        };
        if !dir.is_dir() {
            self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
            return err_json(
                format!("project `{}` does not exist — create it with psyup_new first", a.project),
                json!({}),
            );
        }
        let cdir = match psyup::find_contract_dir(&dir) {
            Ok(c) => c,
            Err(e) => {
                self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
                return err_json(e, json!({}));
            }
        };
        match psyup::run_psyup(&["deploy"], &cdir, &[("PRIVATE_KEY", key_hex)]).await {
            Ok((true, out)) => ok_json(json!({ "ok": true, "project": a.project, "output": out })),
            Ok((false, out)) => {
                // Nothing went on chain; give the fee back.
                self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
                err_json(format!("deploy failed:\n{out}"), json!({ "output": out }))
            }
            // psyup was started and did not finish: the deploy may already be
            // on chain, so the fee stays charged.
            Err(e) if e.may_have_run() => err_json(
                format!("deploy outcome unknown: {e}"),
                json!({ "submitted": "unknown", "note": "Check whether the contract was deployed before retrying." }),
            ),
            Err(e) => {
                self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
                err_json(e, json!({}))
            }
        }
    }

    #[tool(
        description = "Call a deployed contract method on this wallet's behalf — the read/write side of psyup_deploy, which the toolset was missing: an agent could author and deploy a contract but had no way to invoke it. POLICY-GATED like any spend: needs a valid session, the policy must allow `call_contract:<contract_id>` for this exact contract (owner adds it via update_policy; a bare `call_contract` grants nothing), and the 1 PSY call fee is charged against the policy caps. Token contracts (PSY, USDT) are refused: move tokens with transfer so the amount counts against the caps. Submits a REAL proof with this wallet's key and returns the end-user-leaf-hash; a method that fails in-circuit (wrong method name, wrong arity, an assertion) refunds the fee and reports the error. `inputs` is a JSON array of integers — pass `[]` for a zero-argument method like `main`."
    )]
    async fn call_contract(&self, Parameters(a): Parameters<CallContractArgs>) -> Result<CallToolResult, McpError> {
        let state = &self.state;
        let network = wallet_network!(state.wallet, a.network.as_deref());
        if let Some(user) = state.wallet.current_user(&network).await {
            self.policy.lock().unwrap().set_current_wallet(network.as_str(), user.user_id);
        }
        // Policy gate below the model, same shape as deploy: a call is a tx on
        // the user's chain identity and is charged against the owner's caps.
        // A generic call can invoke a token's transfer with any amount, which
        // the caps never see. Token movements go through transfer instead.
        if is_token_contract(a.contract_id) {
            return err_json(
                format!("contract {} is a token contract: use transfer so the amount counts against the policy caps", a.contract_id),
                json!({ "gate": "policy" }),
            );
        }
        let method = contract_call_method(a.contract_id);
        let auth = match self
            .authorize_wallet(&network, &a.session, SELF_RECIPIENT, CONTRACT_POLICY_CHARGE_NANO, &method)
            .await
        {
            Ok(auth) => auth,
            Err(e) => return err_json(format!("policy denied: {e:#}"), json!({ "gate": "policy" })),
        };
        if state.wallet.current_user(&network).await.is_none() {
            self.policy.lock().unwrap().refund(&auth, CONTRACT_POLICY_CHARGE_NANO);
            return err_json(
                "no wallet loaded — a call needs a wallet to sign and pay the call fee",
                json!({ "gate": "wallet" }),
            );
        }
        // exec_call already retries once on a stale-state rejection (stale nonce /
        // stale start_user_leaf_hash), so a call after any recent tx survives.
        let execution = match auth.user_id {
            Some(user_id) => {
                state
                    .wallet
                    .exec_call_for(&network, user_id, a.contract_id, &a.method_name, a.inputs.clone())
                    .await
            }
            None => Err(anyhow::anyhow!("authorization did not bind a wallet identity")),
        };
        match execution {
            Ok(leaf) => ok_json(json!({
                "submitted": true, "contractId": a.contract_id, "method": a.method_name,
                "inputs": a.inputs, "endUserLeafHash": leaf,
                "note": "Call submitted with a real proof — watch the tx on the explorer.",
            })),
            Err(e) => claims_tools::spend_failure(
                "call", &e, &mut self.policy.lock().unwrap(), [(&auth, CONTRACT_POLICY_CHARGE_NANO)], json!({}),
            ),
        }
    }

    // ── Contract authoring guidance (psy_lang_docs) ───────────────────────

    #[tool(
        description = "Psy-lang contract authoring quickstart for the agent: types (Felt/u32, NOT u64), #[contract_method], the psyup_new→write_source→psyup_build→psyup_deploy flow, and the compiler errors you will hit with their fixes. Call this BEFORE writing a contract."
    )]
    async fn psy_agent_instructions(&self) -> Result<CallToolResult, McpError> {
        ok_json(json!({ "instructions": psy_lang_docs::agent_instructions() }))
    }

    #[tool(
        description = "Look up one Psy-lang syntax topic. Topics: types, contract/contract_method, variables/let, control (if/for), assert/assert_eq, struct/array, operators, storage. Returns the exact syntax, distilled from the compiler test suite."
    )]
    async fn psy_get_doc(&self, Parameters(a): Parameters<PsyGetDocArgs>) -> Result<CallToolResult, McpError> {
        match psy_lang_docs::get_doc(&a.topic) {
            Some(doc) => ok_json(json!({ "topic": a.topic, "doc": doc })),
            None => err_json(
                format!("unknown topic `{}` — try: {}", a.topic, psy_lang_docs::known_topics()),
                json!({ "topics": psy_lang_docs::known_topics() }),
            ),
        }
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ClaimableArgs {
    #[serde(default)]
    network: Option<String>,
    sender_user_id: u64,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct BalanceArgs {
    #[serde(default)]
    network: Option<String>,
    #[serde(default = "default_psy")]
    token: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ClaimAllArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// User ids that owe you public claims (discover via get_claimable).
    sender_user_ids: Vec<u64>,
    #[serde(default = "default_psy")]
    token: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PrivateTransferArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    to_shielded_address: String,
    /// Recipient's Nostr npub — how the note reaches them. Without it the note
    /// is undeliverable and the funds would be debited but unclaimable.
    recipient_npub: String,
    #[serde(rename = "amount")]
    amount_nano: u64,
    #[serde(default = "default_psy")]
    token: String,
    /// Relay to publish the note to. Omit to use this network's config.json value.
    #[serde(default)]
    relay: Option<String>,
    /// Derive and show the call without settling anything.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FaucetArgs {
    #[serde(default)]
    network: Option<String>,
    /// Faucet service endpoint. Omit to use this network's config.json value.
    #[serde(default)]
    faucet_url: Option<String>,
}

fn required_network_value(value: Option<String>, network: &NetworkId, field: &str) -> Result<String, String> {
    value.filter(|value| !value.trim().is_empty()).ok_or_else(|| {
        format!("network `{network}` has no non-empty `{field}` in config.json")
    })
}

fn network_faucet_url(wallet: &WalletManager, network: &NetworkId) -> Result<String, String> {
    required_network_value(wallet.faucet_url(network), network, "faucet_rpc_url")
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PrivateClaimArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// A specific note to claim. Omit to claim everything psy-services is
    /// holding for this wallet — it already subscribes to the relay, so no
    /// direct Nostr connection is needed here.
    #[serde(default)]
    note: Option<String>,
    #[serde(default = "default_psy")]
    token: String,
    /// psy-services endpoint; omit to use this network's config.json value.
    #[serde(default)]
    services_url: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ActivityArgs {
    #[serde(default)]
    network: Option<String>,
    /// How many entries to return (1–200, default 20).
    #[serde(default)]
    limit: Option<u32>,
    /// psy-services endpoint; omit to use this network's config.json value.
    #[serde(default)]
    services_url: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct X402FetchArgs {
    session: String,
    /// Psy config network whose wallet pays. Omit for the server default.
    #[serde(default)]
    psy_network: Option<String>,
    /// The paywalled URL to fetch.
    url: String,
    /// Refuse to pay more than this, whatever the server asks.
    #[serde(default)]
    #[serde(rename = "maxAmount")]
    max_amount_nano: Option<u64>,
    #[schemars(skip)]
    #[serde(default, rename = "maxPolicyChargeNano")]
    max_policy_charge_nano: Option<u64>,
    /// x402 network label to match; defaults to the configured Psy network.
    #[serde(default)]
    network: Option<String>,
    /// Show what would be paid without paying.
    #[serde(default)]
    dry_run: bool,
    /// The `xPayment` receipt from an earlier call that paid but was not
    /// served. When given, the request is sent with it and nothing is paid.
    #[serde(default)]
    x_payment: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct X402VerifyArgs {
    /// Psy config network whose receiving wallet is verified.
    #[serde(default)]
    psy_network: Option<String>,
    /// The X-PAYMENT header value the caller sent.
    x_payment: String,
    /// Asset the resource is priced in: PSY, USDT, or a token contract id.
    /// Required. A payment in any other asset is refused.
    #[serde(rename = "expectedAsset")]
    expected_asset: String,
    /// How long to wait for the payment to appear in the indexer before
    /// refusing (default 90 s, max 600). Settlement precedes indexing.
    #[serde(default)]
    settlement_wait_seconds: Option<u64>,
    /// Price of the resource in base units of `expectedAsset`; the payment must
    /// cover it. Required: a verifier that is not told the price cannot tell
    /// a payment from a token gesture.
    #[serde(rename = "expectedAmount")]
    expected_amount_nano: u64,
    #[serde(default)]
    services_url: Option<String>,
    /// How old (in checkpoints) a settled payment may be and still count
    /// (default 240). An old payment is a receipt, not money offered now.
    #[serde(default)]
    max_age_checkpoints: Option<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct DepositArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// Amount in the token's base units (USDT: 6 decimals; PSY: 9).
    amount_base_units: u64,
    #[serde(default = "default_usdt")]
    token: String,
    /// Psy's internal index for the source chain.
    #[serde(default)]
    source_chain_index: u32,
    // The L1 RPC URL and every contract address are OWNER configuration
    // (the selected network's config.json), never tool arguments: this
    // tool signs with the owner's L1 key, and an agent that chooses where and
    // against which contracts that key signs effectively holds the key.
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ClaimDepositArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// Path returned by `deposit`; or pass deposit_index instead.
    #[serde(default)]
    backup_path: Option<String>,
    #[serde(default)]
    deposit_index: Option<u64>,
    /// Required with deposit_index when claiming from a non-default L1.
    #[serde(default)]
    source_chain_index: Option<u32>,
    #[serde(default)]
    services_url: Option<String>,
    /// Claim again a deposit whose earlier claim was submitted but never
    /// arrived. Without it such a deposit is skipped.
    #[serde(default)]
    reclaim: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RetryDepositDeliveryArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// Recovery file written by `deposit`; or pass deposit_index instead.
    #[serde(default)]
    backup_path: Option<String>,
    #[serde(default)]
    deposit_index: Option<u64>,
    /// Required with deposit_index when retrying a non-default L1 deposit.
    #[serde(default)]
    source_chain_index: Option<u32>,
    #[serde(default)]
    services_url: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PublicClaimSpec {
    sender_user_id: u64,
    #[serde(default = "default_psy")]
    token: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PrivateNoteSpec {
    /// A `note_proof` envelope (or a whole `psy_private_payment` packet).
    note: String,
    #[serde(default = "default_psy")]
    token: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ClaimBatchArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// Public `claim` items — one per sender, any mix of PSY/USDT.
    #[serde(default)]
    public_claims: Vec<PublicClaimSpec>,
    /// Public `transfer` legs fused into the SAME proof — any mix of
    /// PSY/USDT, different recipients, all-or-nothing with the rest.
    #[serde(default)]
    transfers: Vec<TransferLegSpec>,
    /// `withdraw` legs fused into the SAME proof (burn on Psy; the relayer
    /// settles the L1 leg). Same semantics as the standalone withdraw.
    #[serde(default)]
    withdraws: Vec<WithdrawLegSpec>,
    /// Deposit indices saved by `deposit`.
    #[serde(default)]
    deposit_indices: Vec<u64>,
    /// Chain-qualified deposits. Use this instead of deposit_indices for
    /// non-default L1 chains or whenever the same local index exists on
    /// multiple chains.
    #[serde(default)]
    deposit_refs: Vec<DepositRefSpec>,
    /// Alternative to `deposit_indices`: paths returned by `deposit`.
    #[serde(default)]
    backup_paths: Vec<String>,
    /// Explicit private notes to fold in.
    #[serde(default)]
    private_notes: Vec<PrivateNoteSpec>,
    /// Also drain whatever psy-services is holding for this wallet.
    #[serde(default)]
    drain_private: bool,
    /// Token used when `drain_private` is true.
    #[serde(default = "default_psy")]
    private_token: String,
    #[serde(default)]
    services_url: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct DepositRefSpec {
    source_chain_index: u32,
    deposit_index: u64,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TransferLegSpec {
    to_user_id: u64,
    #[serde(rename = "amount")]
    amount_nano: u64,
    #[serde(default = "default_psy")]
    token: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WithdrawLegSpec {
    #[serde(rename = "amount")]
    amount_nano: u64,
    #[serde(default = "default_psy")]
    token: String,
    /// Ethereum address to receive the funds.
    l1_recipient: String,
    /// L1 ERC-20 address; defaults to the staging deployment for the token.
    #[serde(default)]
    l1_token_address: Option<String>,
    /// Psy's internal chain index for the destination (0 = the L1 it bridges
    /// to).
    #[serde(default)]
    dest_chain_index: u64,
    /// Unique per withdrawal: `0x` + exactly 64 hex digits (32 bytes), non-zero.
    /// Legacy u64 nonces are not accepted. When omitted the server draws a
    /// fresh random nonce and returns it in the result.
    #[serde(default)]
    nonce: Option<String>,
}

fn default_usdt() -> String {
    "USDT".to_string()
}

fn network_l1_rpc(wallet: &WalletManager, network: &NetworkId, chain_index: u32) -> Result<String, String> {
    required_network_value(wallet.l1_rpc_url(network, chain_index), network, &format!("l1_chains[{chain_index}].rpc_url"))
}
fn network_router(wallet: &WalletManager, network: &NetworkId, chain_index: u32) -> Result<String, String> {
    required_network_value(wallet.l1_router_address(network, chain_index), network, &format!("l1_chains[{chain_index}].contracts.Router"))
}
fn network_erc20_gateway(wallet: &WalletManager, network: &NetworkId, chain_index: u32) -> Result<String, String> {
    required_network_value(wallet.l1_erc20_gateway_address(network, chain_index), network, &format!("l1_chains[{chain_index}].contracts.ERC20Gateway"))
}
fn network_bridge(wallet: &WalletManager, network: &NetworkId, chain_index: u32) -> Result<String, String> {
    required_network_value(wallet.l1_bridge_address(network, chain_index), network, &format!("l1_chains[{chain_index}].contracts.Bridge"))
}

fn default_x402_network(psy_network: &NetworkId) -> String {
    std::env::var("PSY_MCP_X402_NETWORK").unwrap_or_else(|_| psy_network.as_str().to_string())
}

/// Bodies can be large; keep tool output readable.

/// SSRF guard for x402_fetch: the URL is agent-supplied and the response body
/// is returned into model context, so an unguarded fetch is a free read of the
/// server's network position — cloud metadata (169.254.169.254), the local
/// coordinator/prove-proxy ports, anything on the LAN. Allow only http(s) to
/// public addresses; PSY_MCP_X402_ALLOW_PRIVATE=1 opts back in for local
/// development against sellers on localhost. Redirects are refused separately
/// (Policy::none()) so a public host cannot bounce the request somewhere
/// private. Residual risk we accept: DNS answers are not pinned to the socket,
/// so a rebinding resolver defeats this — the env var is a dev switch, not a
/// sandbox.

/// Resolve a URL the agent MAY override, guarding only the override.
///
/// Every one of these arguments already had a server-side default the owner
/// configures. The threat is not the default — it is the agent CHOOSING the
/// destination: `get_activity(services_url: "http://169.254.169.254/…")` reads
/// cloud metadata, the local coordinator, the prove-proxy, or anything on the
/// LAN, and `get_activity` and `private_claim` echo the remote body straight
/// back into model context on failure.
///
/// The SSRF guard existed and was applied at exactly ONE of seven such
/// arguments (x402_fetch's url). This applies it to the rest.
///
/// The owner's OWN default is deliberately not guarded: a deployment may
/// legitimately point at a private services host, and refusing that would break
/// it for a threat that is not present — the owner is the one who set it.

/// Is a settled payment recent enough to be payment for a resource served NOW?
///
/// Extracted so the fail-closed rule is testable. Both inputs are `Option`
/// because the row may omit its checkpoint and the coordinator may be
/// unreachable — and BOTH of those used to skip the check entirely rather than
/// refuse, which let an arbitrarily old receipt buy something today.
///
/// `Ok(())` only when we positively know the payment is within `max_age`.
pub fn check_payment_age(paid_at: Option<u64>, latest: Option<u64>, max_age: u64) -> Result<(), String> {
    let Some(paid_at) = paid_at else {
        return Err("no settlement checkpoint — the payment's age cannot be established".into());
    };
    let Some(latest) = latest else {
        return Err("the chain could not be reached to establish the payment's age".into());
    };
    let age = latest.saturating_sub(paid_at);
    if age > max_age {
        return Err(format!("settled {age} checkpoints ago (limit {max_age})"));
    }
    Ok(())
}

/// The token contract a seller prices in: a known symbol, or the contract id
/// itself for a token this server has no symbol for.
pub fn expected_asset_contract(asset: &str) -> Option<u64> {
    contract_for(asset).or_else(|| asset.trim().parse().ok())
}

/// What a seller can refuse from the header alone, before asking the chain:
/// a payment to someone else, in another asset, or below the price. The error
/// is the gate name and the reason.
pub fn check_payment_claim(proof: &x402::PsyPaymentProof, me: u64, price: u64, contract: u64) -> Result<(), (&'static str, String)> {
    if proof.recipient_user_id != me {
        return Err(("recipient", format!(
            "this payment was made to Psy-{:08}, not to this wallet (Psy-{me:08})", proof.recipient_user_id)));
    }
    if proof.contract_id != contract {
        return Err(("asset", format!(
            "paid in token contract {} but the resource is priced in token contract {contract}", proof.contract_id)));
    }
    if proof.amount_nano < price {
        return Err(("amount", format!("paid {} but the resource costs {price}", proof.amount_nano)));
    }
    Ok(())
}

/// Whether a settled activity row is the claimed payment: same payer, same
/// recipient, the priced asset, and at least the claimed amount. A row that
/// lacks any of these fields does not pay.
pub fn settled_row_pays(row: &serde_json::Value, proof: &x402::PsyPaymentProof, contract: u64) -> bool {
    let number = |key: &str| row.get(key).and_then(|value| value.as_u64());
    let amount = row.get("amount").and_then(|value| value.as_str()).and_then(|text| text.parse::<u64>().ok());
    number("sender_user_id") == Some(proof.payer_user_id)
        && number("recipient_user_id") == Some(proof.recipient_user_id)
        && number("contract_id") == Some(contract)
        && amount.is_some_and(|paid| paid >= proof.amount_nano)
}

/// The identity under which a settled payment is marked used, or an error when
/// it has none.
///
/// A payment with no unique row identity cannot be enforced as one-use, and the
/// field-based match that normally selects the row does NOT require a tx_hash —
/// so this used to be skipped, letting one payment unlock any number of
/// resources.
pub fn payment_consume_key(row_tx_hash: Option<&str>) -> Result<String, String> {
    match row_tx_hash {
        Some(h) if !h.trim().is_empty() => Ok(h.to_string()),
        _ => Err("no transaction hash — the payment cannot be marked as used".into()),
    }
}

pub fn resolve_agent_url(
    supplied: Option<&str>,
    configured: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    match supplied {
        Some(u) => guard_outbound_url(u).map(|()| u.to_string()),
        None => configured(),
    }
}

pub fn guard_outbound_url(raw: &str) -> Result<(), String> {
    let url: reqwest::Url = raw.parse().map_err(|e| format!("bad URL {raw}: {e}"))?;
    match url.scheme() {
        // ws/wss for the Nostr relay override; http/https for every service URL.
        "http" | "https" | "ws" | "wss" => {}
        other => return Err(format!("refusing to reach a {other}:// URL — only http(s) and ws(s)")),
    }
    if std::env::var("PSY_MCP_X402_ALLOW_PRIVATE").map(|v| v == "1").unwrap_or(false) {
        return Ok(());
    }
    let host = url.host_str().ok_or_else(|| "URL has no host".to_string())?.to_string();
    // `host_str()` serializes an IPv6 literal WITH brackets ("[::1]"), which
    // to_socket_addrs cannot parse — so `http://[::1]:3000` never produced an
    // address to inspect and fell through to allowed. Strip them.
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port)).map_err(|e| format!("could not resolve {host}: {e}"))?;
    // FAIL CLOSED on an empty resolution. The loop below only rejects addresses
    // it actually sees, so zero addresses meant zero rejections and the guard
    // returned Ok — a name that resolves to nothing was treated as safe.
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_forbidden_destination(addr.ip()) {
            return Err(format!(
                "refusing to fetch {raw}: {host} resolves to a private/internal address ({}) — set PSY_MCP_X402_ALLOW_PRIVATE=1 only for local development",
                addr.ip()
            ));
        }
    }
    if !saw_any {
        return Err(format!(
            "refusing to reach {raw}: {host} resolved to no addresses, so it cannot be checked"
        ));
    }
    Ok(())
}

/// True when `ip` is not a public unicast address an agent-chosen URL may
/// reach: loopback, private, link-local, reserved and similar ranges.
///
/// An IPv6 address that carries an IPv4 address is also judged by that IPv4
/// address, because that is where the connection ends up.
fn is_forbidden_destination(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => is_forbidden_ipv4(ip),
        std::net::IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (first & 0xffc0) == 0xfec0 // site-local fec0::/10
                || (first == 0x2001 && ip.segments()[1] == 0x0db8) // documentation 2001:db8::/32
                || embedded_ipv4(ip).is_some_and(is_forbidden_ipv4)
        }
    }
}

fn is_forbidden_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_multicast() || ip.is_documentation()
        || a == 0 // "this network" 0.0.0.0/8, including the unspecified address
        || (a == 100 && (b & 0xc0) == 64) // shared address space (CGNAT) 100.64.0.0/10
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments 192.0.0.0/24
        || (a == 198 && (b & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || a >= 240 // reserved 240.0.0.0/4, including broadcast
}

/// The IPv4 address carried inside an IPv6 address, if it has one.
fn embedded_ipv4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = ip.segments();
    let from_words = |high: u16, low: u16| std::net::Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d.
    if s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0) {
        return Some(from_words(s[6], s[7]));
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return Some(from_words(s[6], s[7]));
    }
    // 6to4 2002::/16: the IPv4 address follows the prefix.
    if s[0] == 0x2002 {
        return Some(from_words(s[1], s[2]));
    }
    None
}

fn truncate(body: &str) -> String {
    const MAX: usize = 4000;
    if body.len() <= MAX {
        return body.to_string();
    }
    // Cut on a char boundary — a remote body with a multi-byte char straddling
    // the offset must not be able to panic the tool.
    let mut cut = MAX;
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}… [{} bytes truncated]", &body[..cut], body.len() - cut)
}

fn network_services_url(wallet: &WalletManager, network: &NetworkId) -> Result<String, String> {
    required_network_value(wallet.api_services_url(network), network, "api_services_url")
}

enum DepositMaterial {
    Ready {
        note: crate::wallet::DepositNote,
        proof: serde_json::Value,
    },
    /// A claim was submitted for this deposit earlier. Not proof of a claim.
    ClaimSubmitted {
        note: crate::wallet::DepositNote,
    },
}

/// Replace the pre-broadcast index guess with the index from the deposit's
/// own DepositRecorded event, and move the note to its index-named file.
async fn confirm_deposit_index(
    l1: &crate::l1::L1Client,
    bridge: alloy_primitives::Address,
    note: &mut crate::wallet::DepositNote,
    dir: &std::path::Path,
) -> Result<(), (String, serde_json::Value)> {
    let Some(tx_hash) = note.l1_tx_hash.clone() else {
        return Err((
            "this deposit was never broadcast (no L1 transaction recorded); nothing to claim".to_string(),
            json!({ "gate": "unsubmitted" }),
        ));
    };
    let receipt = match l1.receipt(&tx_hash).await {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            return Err((
                format!("deposit transaction {tx_hash} is not mined yet; retry shortly and do not deposit again"),
                json!({ "gate": "unmined", "l1TxHash": tx_hash }),
            ))
        }
        Err(e) => return Err((format!("could not read the deposit receipt: {e:#}"), json!({ "gate": "l1", "l1TxHash": tx_hash }))),
    };
    if receipt.get("status").and_then(|s| s.as_str()) != Some("0x1") {
        return Err((
            format!("deposit transaction {tx_hash} reverted on L1; nothing was deposited"),
            json!({ "gate": "reverted", "l1TxHash": tx_hash }),
        ));
    }
    let index = crate::l1::deposit_index_from_receipt(&receipt, bridge, &note.commitment_bytes())
        .map_err(|e| (format!("{e:#}"), json!({ "gate": "receipt", "l1TxHash": tx_hash })))?;
    note.expected_deposit_index = index;
    note.index_confirmed = true;
    note.persist(dir)
        .map_err(|e| (format!("could not record the confirmed deposit index: {e:#}"), json!({ "gate": "persist", "depositIndex": index })))?;
    Ok(())
}

/// The bridge's `provedDepositCount()`. A failed read is an error of its own:
/// reporting it as zero would tell the caller the deposit is still being
/// proved when nothing is known about it.
async fn read_proved_deposit_count(
    l1: &crate::l1::L1Client,
    bridge: alloy_primitives::Address,
) -> Result<u64, (String, serde_json::Value)> {
    l1.call_u64(bridge, "provedDepositCount()").await.map_err(|e| {
        (
            format!("could not read the bridge's proved deposit count from L1: {e:#}; retry shortly"),
            json!({ "gate": "l1" }),
        )
    })
}

/// Load a persisted deposit note and its services merkle proof, or explain
/// why it is not claimable yet. Shared by `claim_deposit` and `claim_batch`.
async fn load_claimable_deposit(
    wallet: &WalletManager,
    network: &str,
    backup_path: Option<String>,
    deposit_index: Option<u64>,
    source_chain_index: Option<u32>,
    services_url: Option<&str>,
    reclaim: bool,
) -> Result<DepositMaterial, (String, serde_json::Value)> {
    let dir = crate::keystore::keystore_dir();
    let path = match backup_path {
        Some(p) => std::path::PathBuf::from(p),
        None => match deposit_index {
            Some(i) => {
                let chain_index = source_chain_index.unwrap_or(0);
                let scoped = crate::wallet::DepositNote::path_in(&dir, network, chain_index, i)
                    .map_err(|e| (format!("{e:#}"), json!({ "gate": "network" })))?;
                if scoped.exists() || chain_index != 0 {
                    scoped
                } else {
                    crate::wallet::DepositNote::legacy_path_in(&dir, network, i)
                        .map_err(|e| (format!("{e:#}"), json!({ "gate": "network" })))?
                }
            }
            None => {
                return Err((
                    "pass backup_path or deposit_index (both are in deposit's output)".to_string(),
                    json!({ "gate": "args" }),
                ))
            }
        },
    };
    let (mut note, _) =
        crate::wallet::DepositNote::load_following(&path).map_err(|e| (format!("{e:#}"), json!({ "gate": "load" })))?;
    match note.network.as_deref() {
        Some(saved) if saved != network => {
            return Err((
                format!("deposit backup belongs to network `{saved}`, not `{network}`"),
                json!({ "gate": "network", "backupNetwork": saved, "network": network }),
            ));
        }
        None => note.network = Some(network.to_string()),
        _ => {}
    }
    if note.skip_claim(reclaim) {
        return Ok(DepositMaterial::ClaimSubmitted { note });
    }

    let network_id = NetworkId::new(network).map_err(|e| (format!("{e:#}"), json!({ "gate": "network" })))?;
    let services = resolve_agent_url(services_url, || network_services_url(wallet, &network_id)).map_err(|e| (e, json!({ "gate": "url" })))?;
    // proved_deposit_count is read from the L1 bridge and passed through
    // HONESTLY. Inflating it past reality makes the service build a proof
    // over a tree the chain does not have yet — which then fails at the
    // claim itself with an opaque error instead of a retryable "not yet".
    let bridge_value = network_bridge(wallet, &network_id, note.source_chain_index)
        .map_err(|e| (e, json!({ "gate": "config", "sourceChainIndex": note.source_chain_index })))?;
    let bridge: alloy_primitives::Address = bridge_value.parse().map_err(|e| {
        (
            format!("network `{network_id}` has an invalid `l1_bridge_address`: {e}"),
            json!({ "gate": "config", "field": "l1_bridge_address" }),
        )
    })?;
    // Read the proved count keylessly — this is a plain eth_call; it needs no
    // signer. The old from_env-or-0 here made every keyless claim read a fake 0
    // and report "relayer still working" long after the chain proved the deposit.
    let l1_rpc = network_l1_rpc(wallet, &network_id, note.source_chain_index)
        .map_err(|e| (e, json!({ "gate": "config", "sourceChainIndex": note.source_chain_index })))?;
    let l1 = crate::l1::L1Client::read_only(l1_rpc);
    if !note.index_confirmed {
        confirm_deposit_index(&l1, bridge, &mut note, &dir).await?;
    }
    let proved = read_proved_deposit_count(&l1, bridge).await?;
    if proved <= note.expected_deposit_index {
        return Err((
            format!(
                "deposit {} is not proved on Psy yet (bridge has proved {} deposits) — the relayer is still working; retry shortly",
                note.expected_deposit_index, proved
            ),
            json!({ "gate": "unproved", "depositIndex": note.expected_deposit_index, "provedCount": proved }),
        ));
    }
    let url = format!(
        "{}/api/v1/bridge/deposit-claim-proof?deposit_index={}&source_chain_index={}&proved_deposit_count={}",
        services.trim_end_matches('/'),
        note.expected_deposit_index,
        note.source_chain_index,
        proved,
    );
    let body: serde_json::Value = services_http::get_json(&url)
        .await
        .map_err(|e| (format!("psy-services request failed: {e:#}"), json!({ "gate": "services" })))?;
    let data = body.get("data").cloned().unwrap_or(json!({}));
    if data.get("found").and_then(|f| f.as_bool()) != Some(true) {
        return Err((
            format!(
                "the deposit is not claimable yet (reason: {}) — the relayer may still be proving it",
                data.get("reason").and_then(|r| r.as_str()).unwrap_or("unknown")
            ),
            json!({ "gate": "unproved", "depositIndex": note.expected_deposit_index }),
        ));
    }
    Ok(DepositMaterial::Ready { note, proof: data })
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WithdrawArgs {
    #[serde(default)]
    network: Option<String>,
    session: String,
    /// Ethereum address to receive the funds.
    l1_recipient: String,
    #[serde(rename = "amount")]
    amount_nano: u64,
    #[serde(default = "default_psy")]
    token: String,
    /// L1 ERC-20 address; defaults to the staging deployment for the token.
    #[serde(default)]
    l1_token_address: Option<String>,
    /// Psy's internal chain index for the destination (0 = the L1 it bridges to).
    #[serde(default)]
    dest_chain_index: u64,
    /// Unique per withdrawal: `0x` + exactly 64 hex digits (32 bytes), non-zero.
    /// Legacy u64 nonces are not accepted. When omitted the server draws a
    /// fresh random nonce and returns it in the result.
    #[serde(default)]
    nonce: Option<String>,
}

fn network_l1_token(wallet: &WalletManager, network: &NetworkId, chain_index: u32, token: &str) -> Option<String> {
    wallet.l1_token_address(network, chain_index, token)
}

/// Slot holding the note-tree root in the token contract's state.
const NOTE_ROOT_SLOT: u64 = 2_147_483_649;

struct McpStartup {
    wallet: Shared<oneshot::Receiver<Arc<PsyWalletServer>>>,
}

impl ServerHandler for McpStartup {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            server_info: Implementation {
                name: "psy-wallet".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            instructions: Some(
                "Psy wallet over MCP. Real client-side ZK proving via WalletSession. \
                 Only explicitly authorized auto_* payments and claims may run headlessly. Ordinary transactions require prepare_* followed by execute_*; \
                 For an execution request, pass the ticket directly to execute_* to open the host approval form. This form is the only confirmation. For a preview-only request stop after prepare_*. Create/load a \
                 wallet and spend under its policy. For a manual transaction omit session to use the selected wallet policy for that one operation. The automatic operations list governs execution without confirmation only. \
                 Amounts are in Nano (1 PSY = 1e9 Nano)."
                    .into(),
            ),
            ..Default::default()
        }
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParam>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(confirmation_wrapped_tools(&PsyWalletServer::all_tools_router())))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParam,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        match tokio::time::timeout(Duration::from_secs(5), self.wallet.clone()).await {
            Ok(Ok(server)) => server.call_tool(request, context).await,
            Ok(Err(_)) => err_json("Wallet initialization failed. Check server logs.", json!({"submitted": false})),
            Err(_) => err_json("Wallet is initializing. Retry shortly.", json!({"submitted": false})),
        }
    }
}

impl PsyWalletServer {
    async fn call_tool(
        &self,
        request: CallToolRequestParam,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let requested_name = request.name.to_string();
        let mut request = request;
        let args = request.arguments.get_or_insert_with(Default::default);
        if args.contains_key("owner_token") {
            return err_json("Owner credentials are read locally", json!({"submitted": false}));
        }
        if requested_name == "prepare_create_wallet" && args.get("private_key_env").and_then(|v| v.as_str())
            .is_some_and(|v| matches!(v.to_ascii_uppercase().as_str(), "PSY_MCP_OWNER_TOKEN" | "PSY_MCP_L1_KEY")) {
            return err_json("Reserved environment variable", json!({"submitted": false}));
        }
        let headless = requested_name.strip_prefix("auto_").filter(|op| auto_session_method(op).is_some());
        // Never queue a payment across a change in the active wallet or grant.
        // Pause and disconnect must remain available while proving.
        let _wallet_operation = if headless.is_some() || requested_name.strip_prefix("execute_").is_some_and(is_transaction_tool) || matches!(requested_name.as_str(),
            "select_wallet" | "authorize_auto_session")
        {
            let lock = self.policy.lock().unwrap().wallet_operation.clone();
            match lock.try_lock_owned() {
                Ok(guard) => Some(guard),
                Err(_) => return err_json("wallet operation in progress", json!({"submitted": false})),
            }
        } else { None };
        if matches!(requested_name.as_str(), "issue_session" | "select_wallet" | "update_policy" | "resume_policy") {
            let mut details = json!(args);
            let validated = match requested_name.as_str() {
                "issue_session" => validate_arguments::<IssueSessionArgs>(details.clone()),
                "select_wallet" => validate_arguments::<SelectWalletArgs>(details.clone()),
                "update_policy" => validate_arguments::<UpdatePolicyArgs>(details.clone()),
                _ => validate_arguments::<PolicyIdArgs>(details.clone()),
            };
            if let Err(e) = validated {
                return err_json(e, json!({"gate": "args", "submitted": false}));
            }
            let Some(credential) = std::env::var("PSY_MCP_OWNER_TOKEN").ok().filter(|v| !v.trim().is_empty()) else {
                return err_json("Owner credential is not configured on the server", json!({"submitted": false}));
            };
            if requested_name == "select_wallet" {
                let network = wallet_network!(self.state.wallet, details["network"].as_str());
                match self.state.wallet.has_user(&network, details["user"].as_str().unwrap()).await {
                    Ok(true) => {}
                    Ok(false) => return err_json("selected wallet is not loaded", json!({"gate":"wallet","submitted":false})),
                    Err(e) => return err_json(e, json!({"gate":"wallet","submitted":false})),
                }
            } else {
                let policy = self.policy.lock().unwrap().describe(details["policy_id"].as_str().unwrap());
                let policy = match policy {
                    Ok(policy) => policy,
                    Err(e) => return err_json(e, json!({"gate":"policy","submitted":false})),
                };
                if requested_name == "issue_session" && (!policy.active || details["ttl_minutes"].as_u64() == Some(0)) {
                    return err_json("session requires an active policy and positive TTL", json!({"gate":"policy","submitted":false}));
                }
                if requested_name == "update_policy" {
                    // Tell the owner what the edit loosens before asking: the raw
                    // arguments alone do not show it (a null there removes a cap).
                    let edit = match serde_json::from_value::<UpdatePolicyArgs>(details.clone()) {
                        Ok(edit) => edit,
                        Err(e) => return err_json(e, json!({"gate": "args", "submitted": false})),
                    };
                    let widens = self.policy.lock().unwrap().update_widens(
                        &edit.policy_id, edit.per_transaction_nano, edit.per_day_nano, edit.per_month_nano,
                        edit.total_budget_nano, &edit.allowed_recipients, &edit.allowed_methods.clone().unwrap_or_default(),
                    );
                    let widens = match widens {
                        Ok(widens) => widens,
                        Err(e) => return err_json(format!("{e:#}"), json!({"gate": "args", "submitted": false})),
                    };
                    details["effect"] = json!(owner_approval::policy_update_effect(
                        widens.as_deref(), edit.remove_limits.as_deref().unwrap_or_default()));
                }
            }
            if let Err(reason) = owner_approval::confirm(&requested_name, &details).await {
                return err_json(reason, json!({"submitted": false}));
            }
            args.insert("owner_token".into(), credential.into());
        }
        if let Some(operation) = headless {
            let Some(wallet) = self.policy.lock().unwrap().auto_session_for(operation) else {
                return err_json("no live automatic session for this operation", json!({"submitted": false}));
            };
            let network = wallet_network!(self.state.wallet, Some(wallet.network.as_str()));
            let user = self.state.wallet.current_user(&network).await;
            if !user.is_some_and(|u| u.user_id == wallet.user_id && u.supports_headless_transactions()) {
                return err_json("authorized wallet is not selected", json!({"submitted": false}));
            }
            let mut args = request.arguments.unwrap_or_default();
            let network_key = if operation == "x402_fetch" { "psy_network" } else { "network" };
            if args.contains_key("session") || args.contains_key(network_key) || args.contains_key("owner_token") {
                return err_json("the grant fixes the wallet network and session", json!({"submitted": false}));
            }
            args.insert(network_key.into(), wallet.network.into());
            args.insert("session".into(), wallet.session.into());
            let call = CallToolRequestParam { name: operation.to_owned().into(), arguments: Some(args) };
            let tool_context = rmcp::handler::server::tool::ToolCallContext::new(self, call, context);
            return self.tool_router.call(tool_context).await;
        }

        if let Some(operation) = requested_name.strip_prefix("prepare_") {
            let Some(validate) = transaction_preview::validator(operation) else {
                return err_json("unknown transaction preparation tool", json!({ "tool": requested_name }));
            };
            // Transaction preparation requires a configured owner credential.
            if !std::env::var("PSY_MCP_OWNER_TOKEN").is_ok_and(|v| !v.trim().is_empty()) {
                return err_json("transactions disabled by server configuration", json!({ "gate": "owner-config", "submitted": false }));
            }
            let mut arguments = request.arguments.unwrap_or_default();
            // Never include owner credentials in a ticket or its preview.
            arguments.remove("owner_token");
            if ["userId", "policyId", "feeNanoPsy", "amountUnit", "totalNanoPsy", "baseFeeNanoPsy", "daFeePerModifiedSlotNanoPsy", "maxPolicyChargeNano"].iter().any(|key| arguments.contains_key(*key)) {
                return err_json("Preview details are supplied by the server", json!({"submitted": false}));
            }
            let requires_policy = !matches!(operation, "create_wallet" | "mint_agent_account" | "claim_faucet");
            if !requires_policy && arguments.contains_key("session") {
                return err_json("This operation does not accept a session", json!({"gate":"args","submitted":false}));
            }
            let needs_session = requires_policy && !arguments.contains_key("session");
            let explicit_policy = arguments.remove("policy_id");
            if explicit_policy.as_ref().is_some_and(|id| !needs_session || !id.is_string()) {
                return err_json("policy_id requires a string and a manual transaction without session", json!({"gate":"args","submitted":false}));
            }
            let mut input = serde_json::Value::Object(arguments.clone());
            if needs_session {
                // Only the execution handler requires a token. Validate the remaining fields before issuing a ticket.
                input["session"] = json!("");
            }
            let charges = match validate(input) {
                Ok(charges) => charges,
                Err(e) => return err_json(e, json!({"gate":"args", "submitted":false})),
            };
            let network_key = if operation == "x402_fetch" { "psy_network" } else { "network" };
            if arguments.get(network_key).is_some_and(|v| !v.is_null() && !v.is_string()) {
                return err_json("Invalid wallet network", json!({"submitted": false}));
            }
            let network = match self.state.wallet.resolve_network(arguments.get(network_key).and_then(|v| v.as_str())) {
                Ok(network) => network,
                Err(e) => return err_json(e, json!({"gate": "network", "submitted": false})),
            };
            arguments.insert(network_key.into(), network.as_str().into());
            let user_id = self.state.wallet.current_user(&network).await.map(|user| user.user_id);
            let mut transaction_policy = None;
            let mut policy_id = None;
            if operation == "claim_faucet" && user_id.is_none() {
                return err_json("Select a wallet first", json!({"gate":"wallet","submitted":false}));
            }
            if requires_policy {
                let Some(user_id) = user_id else {
                    return err_json("Select a wallet first", json!({"submitted": false}));
                };
                let session = arguments.get("session").and_then(|v| v.as_str());
                let id = match self.policy.lock().unwrap().transaction_policy(network.as_str(), user_id, &charges,
                    explicit_policy.as_ref().and_then(|v| v.as_str()), session) {
                    Ok(id) => id,
                    Err(e) => return err_json(e, json!({"gate":"policy","submitted":false})),
                };
                if needs_session { transaction_policy = Some(id.clone()); }
                policy_id = Some(id);
            }
            if matches!(operation, "transfer" | "withdraw" | "private_transfer" | "transfer_batch" | "claim_all" | "private_claim" | "deposit") {
                let default = if operation == "deposit" { "USDT" } else { "PSY" };
                arguments.entry("token").or_insert(json!(default));
            }
            if operation == "withdraw" {
                arguments.entry("dest_chain_index").or_insert(json!(0));
            }
            if matches!(operation, "create_wallet" | "mint_agent_account") {
                if operation == "mint_agent_account" || !arguments.contains_key("per_transaction_nano") {
                    arguments.entry("perTransaction").or_insert(json!(5_000_000_000u64));
                }
                if operation == "mint_agent_account" || !arguments.contains_key("per_day_nano") {
                    arguments.entry("perDay").or_insert(json!(50_000_000_000u64));
                }
                if operation == "create_wallet" {
                    arguments.entry("mode").or_insert(json!(default_generate()));
                    arguments.entry("name").or_insert(json!(default_wallet_name()));
                }
            }
            if operation == "x402_fetch" {
                arguments.entry("network").or_insert(json!(default_x402_network(&network)));
                if let Some(id) = &policy_id {
                    let policy = match self.policy.lock().unwrap().describe(id) {
                        Ok(policy) => policy,
                        Err(e) => return err_json(e, json!({"submitted": false})),
                    };
                    arguments.insert("maxPolicyChargeNano".into(), json!(policy.per_transaction_nano));
                }
            }
            let mut random = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut random);
            let token = hex::encode(random);
            let expires_at = Instant::now() + TRANSACTION_CONFIRMATION_TTL;
            let mut summary = redacted_transaction_summary(&arguments);
            if let Some(user_id) = user_id {
                summary["userId"] = json!(user_id);
            }
            if let Some(policy_id) = &policy_id {
                summary["policyId"] = json!(policy_id);
            }
            if let Some(effect) = owner_approval::spend_summary(&charges) {
                summary["effect"] = json!(effect);
            }
            if let Some(source) = arguments.get("private_key_env") {
                summary["private_key_env"] = source.clone();
            }
            if matches!(operation, "transfer" | "withdraw" | "transfer_batch" | "claim_all" |
                "claim_batch" | "psyup_deploy" | "call_contract") {
                summary["baseFeeNanoPsy"] = json!(psy_config::GUTA_FEE);
                summary["daFeePerModifiedSlotNanoPsy"] = json!(psy_config::DA_FEE);
            }
            if matches!(operation, "transfer" | "withdraw") {
                let token = arguments.get("token").and_then(|v| v.as_str()).unwrap_or("PSY");
                summary["token"] = json!(token);
                summary["amountUnit"] = json!("token base units");
            }
            let next = format!("For execution, call execute_{operation} with the ticket to open the host approval form. For a preview-only request, stop here.");
            let mut pending = self.pending_transactions.lock().unwrap();
            let now = Instant::now();
            pending.retain(|_, item| item.expires_at > now);
            pending.insert(
                token.clone(),
                PendingTransaction {
                    user_id,
                    summary: summary.clone(),
                    transaction_policy,
                    charges,
                    operation: operation.to_string(),
                    arguments,
                    expires_at,
                },
            );
            drop(pending);
            return ok_json(json!({
                "status": "prepared",
                "submitted": false,
                "operation": operation,
                "confirmation_token": token,
                "expiresInSeconds": TRANSACTION_CONFIRMATION_TTL.as_secs(),
                "transaction": summary,
                "next": next,
            }));
        }

        if let Some(operation) = requested_name.strip_prefix("execute_") {
            if !is_transaction_tool(operation) || !self.tool_router.has_route(operation) {
                return err_json("unknown transaction execution tool", json!({ "tool": requested_name }));
            }
            let mut arguments = request.arguments.unwrap_or_default();
            let confirmation_token = arguments
                .remove("confirmation_token")
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default();
            if !arguments.is_empty() {
                return err_json(
                    "transaction fields are fixed by prepare and cannot be changed at execution",
                    json!({ "gate": "confirmation", "submitted": false }),
                );
            }
            let pending = {
                let mut pending_transactions = self.pending_transactions.lock().unwrap();
                let Some(candidate) = pending_transactions.get(&confirmation_token) else {
                    return err_json(
                        "unknown or already-consumed confirmation token",
                        json!({ "gate": "confirmation", "submitted": false }),
                    );
                };
                if candidate.operation != operation {
                    return err_json(
                        format!("confirmation token is for {}, not {operation}", candidate.operation),
                        json!({ "gate": "confirmation", "submitted": false }),
                    );
                }
                if candidate.expires_at <= Instant::now() {
                    pending_transactions.remove(&confirmation_token);
                    return err_json(
                        "confirmation token expired; prepare the transaction again",
                        json!({ "gate": "confirmation", "submitted": false }),
                    );
                }
                candidate.clone()
            };
            let network_key = if operation == "x402_fetch" { "psy_network" } else { "network" };
            let network = match self.state.wallet.resolve_network(pending.arguments.get(network_key).and_then(|v| v.as_str())) {
                Ok(network) => network,
                Err(e) => return err_json(e, json!({"gate": "network", "submitted": false})),
            };
            if self.state.wallet.current_user(&network).await.map(|u| u.user_id) != pending.user_id {
                return err_json("The previewed wallet is no longer selected", json!({"submitted": false}));
            }
            if let Some(user_id) = pending.user_id.filter(|_| !pending.charges.is_empty()) {
                let session = pending.arguments.get("session").and_then(|v| v.as_str());
                if let Err(e) = self.policy.lock().unwrap().transaction_policy(network.as_str(), user_id,
                    &pending.charges, pending.transaction_policy.as_deref(), session) {
                    return err_json(e, json!({"gate":"policy","submitted":false}));
                }
            }
            let approval = owner_approval::confirm_after(operation, &pending.summary, || {
                let ticket = self.pending_transactions.lock().unwrap().remove(&confirmation_token);
                if !ticket.is_some_and(|ticket| ticket.expires_at > Instant::now()) {
                    return Err("confirmation ticket expired or already consumed".into());
                }
                Ok(())
            }).await;
            if let Err(reason) = approval {
                return err_json(reason, json!({"submitted": false}));
            }
            if pending.expires_at <= Instant::now() {
                return err_json("confirmation token expired; prepare the transaction again",
                    json!({ "gate": "confirmation", "submitted": false }));
            }
            let mut original_arguments = pending.arguments;
            let mut temporary_session = None;
            if let Some(policy_id) = pending.transaction_policy {
                let charge = original_arguments.get("amount").and_then(|v| v.as_u64()).and_then(|v|
                    nano_equivalent(original_arguments.get("token").and_then(|v| v.as_str()).unwrap_or("PSY"), v));

                let mut policy = self.policy.lock().unwrap();
                let session = match policy.issue_session(&policy_id, 1, charge) {
                    Ok((session, _)) => session,
                    Err(e) => return err_json(e.to_string(), json!({"submitted": false})),
                };
                original_arguments.insert("session".into(), session.clone().into());
                temporary_session = Some(session);
            }
            if matches!(operation, "create_wallet" | "mint_agent_account") {
                let Ok(credential) = std::env::var("PSY_MCP_OWNER_TOKEN") else {
                    return err_json("Owner credential is not configured on the server", json!({"submitted": false}));
                };
                original_arguments.insert("owner_token".into(), credential.into());
            }
            let original_request = CallToolRequestParam {
                name: pending.operation.into(),
                arguments: Some(original_arguments),
            };
            let tool_context = rmcp::handler::server::tool::ToolCallContext::new(self, original_request, context);
            let result = self.tool_router.call(tool_context).await;
            if let Some(session) = temporary_session { self.policy.lock().unwrap().revoke(&session); }
            return result;
        }

        if is_transaction_tool(&requested_name) {
            return err_json(
                format!("direct `{requested_name}` execution is disabled; call prepare_{requested_name} first"),
                json!({ "gate": "confirmation", "submitted": false }),
            );
        }

        let tool_context = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        self.tool_router.call(tool_context).await
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).with_ansi(false).init();

    let mut config_path = std::env::var("PSY_CONFIG").unwrap_or_else(|_| "config.json".into());
    let mut network = std::env::var("PSY_MCP_NETWORK").ok().filter(|v| !v.trim().is_empty());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = args.next().ok_or_else(|| anyhow::anyhow!("--config requires a path"))?,
            "--network" => network = Some(args.next().ok_or_else(|| anyhow::anyhow!("--network requires a name"))?),
            "-h" | "--help" => {
                eprintln!(
                    "Usage: psy-mcp-server [--config <path>] [--network <name>]\n\n\
                     Environment: PSY_CONFIG, PSY_MCP_NETWORK, PSY_MCP_OWNER_TOKEN \
                     (configure on the server to enable transaction preparation and execution)"
                );
                return Ok(());
            }
            other => anyhow::bail!("unknown argument `{other}` (use --help)"),
        }
    }
    let (socket, transport) = tokio::io::duplex(1024 * 1024);
    let (input, output) = tokio::io::split(transport);
    tokio::select! {
        result = owner_approval::run(socket) => result,
        result = serve(input, output, initialize_wallet(config_path, network)) => result,
    }
}

async fn serve(
    input: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    output: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
    initialize: impl Future<Output = anyhow::Result<PsyWalletServer>> + Send + 'static,
) -> anyhow::Result<()> {
    let (sender, wallet) = oneshot::channel();
    let service = McpStartup { wallet: wallet.shared() }.serve(mcp_stdio(input, output).await?).await?;
    // rmcp has received notifications/initialized. Restore once while discovery proceeds.
    let task = tokio::spawn(async move {
        match initialize.await {
            Ok(server) => { let _ = sender.send(Arc::new(server)); }
            Err(error) => tracing::error!("Wallet initialization failed: {error:#}"),
        }
    });
    service.waiting().await?;
    task.abort();
    Ok(())
}

// rmcp 0.2 expects initialize first. Decline discovery so clients that
// support both protocols can continue on this same stream.
async fn mcp_stdio(
    input: impl tokio::io::AsyncRead + Unpin,
    mut output: impl tokio::io::AsyncWrite + Unpin,
) -> std::io::Result<(impl tokio::io::AsyncRead + Unpin, impl tokio::io::AsyncWrite + Unpin)> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let mut input = BufReader::new(input);
    let mut first = Vec::new();
    (&mut input).take(1024 * 1024).read_until(b'\n', &mut first).await?;
    if let Ok(message) = serde_json::from_slice::<serde_json::Value>(&first) {
        let id = &message["id"];
        if message["jsonrpc"] == "2.0" && message["method"] == "server/discover" && (id.is_string() || id.is_i64()) {
            let response = json!({"jsonrpc":"2.0", "id":id, "error":{"code":-32601,"message":"Method not found"}});
            output.write_all(format!("{response}\n").as_bytes()).await?;
            output.flush().await?;
            first.clear();
        }
    }
    Ok((std::io::Cursor::new(first).chain(input), output))
}

async fn initialize_wallet(config_path: String, network: Option<String>) -> anyhow::Result<PsyWalletServer> {
    tracing::info!("loading Psy config from {config_path}");
    let wallet = WalletManager::from_config(&config_path, network.as_deref()).await?;
    tracing::info!("using default Psy network {}", wallet.default_network());

    match tokio::time::timeout(Duration::from_secs(30), startup::restore_wallets(&wallet)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!("wallet restoration failed; MCP will continue without the affected wallets: {error:#}"),
        Err(_) => tracing::warn!("wallet restoration exceeded 30 seconds; MCP will continue in degraded mode"),
    }
    if std::env::var("PSY_MCP_OWNER_TOKEN").map(|v| v.trim().is_empty()).unwrap_or(true) {
        tracing::warn!(
            "PSY_MCP_OWNER_TOKEN is not set. Transaction preparation, wallet selection, session issuance, policy edits and policy resumption are disabled."
        );
    }
    Ok(PsyWalletServer::new(wallet).await)
}

#[cfg(test)]
mod router_tests {
    use super::{confirmation_wrapped_tools, is_transaction_tool, redacted_transaction_summary, PsyWalletServer};

    #[tokio::test]
    async fn list_tools_during_wallet_initialization() {
        use serde_json::{json, Value};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        async fn list_tools(discover: bool) -> Value {
            let (client, server) = tokio::io::duplex(8192);
            let (input, output) = tokio::io::split(server);
            let (started, mut startup) = tokio::sync::oneshot::channel();
            let service = tokio::spawn(super::serve(input, output, async move {
                started.send(()).unwrap();
                std::future::pending().await
            }));
            let (input, mut output) = tokio::io::split(client);
            let mut lines = BufReader::new(input).lines();
            if discover {
                output.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server/discover\"}\n").await.unwrap();
                let response: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(response["id"], 0);
                assert_eq!(response["error"]["code"], -32601);
            }
            let version = if discover { "2025-06-18" } else { "2024-11-05" };
            let request = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":version,"capabilities":{},"clientInfo":{"name":"test","version":"1"}
            }});
            output.write_all(format!("{request}\n").as_bytes()).await.unwrap();
            let response: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(response["id"], 1);
            assert!(response["result"]["capabilities"]["tools"].is_object());
            assert_eq!(response["result"]["protocolVersion"], if discover { "2025-03-26" } else { version });
            assert_eq!(startup.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty));
            output.write_all(concat!(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#, "\n",
            ).as_bytes()).await.unwrap();
            let response: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(response["id"], 2);
            let mut tools = response["result"]["tools"].as_array().unwrap().clone();
            assert!(tools.iter().any(|tool| tool["name"] == "list_wallets"));
            tools.sort_by_key(|tool| tool["name"].as_str().unwrap().to_owned());
            startup.await.unwrap();
            drop(lines);
            drop(output);
            service.await.unwrap().unwrap();
            Value::Array(tools)
        }

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            assert_eq!(list_tools(false).await, list_tools(true).await);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn withdrawal_ticket_survives_unavailable_approval() {
        use super::*;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let wallet = wallet::private_transfer_fixture::wallet("");
        let ticket = PendingTransaction {
            user_id: Some(42),
            summary: json!({"userId":42,"amount":1}),
            transaction_policy: Some("test-policy".into()),
            charges: vec![],
            operation: "withdraw".into(),
            arguments: json!({"network":"relay-test","amount":1}).as_object().unwrap().clone(),
            expires_at: Instant::now() + TRANSACTION_CONFIRMATION_TTL,
        };
        let server = PsyWalletServer {
            state: Arc::new(ServerState { wallet }),
            consumed_payments: Arc::new(x402_state::ConsumedPayments::load(dir.path())),
            policy: Arc::new(std::sync::Mutex::new(PolicyEngine::new())),
            pending_transactions: Arc::new(std::sync::Mutex::new(HashMap::from([("ticket".into(), ticket)]))),
            tool_router: PsyWalletServer::all_tools_router(),
        };
        let (client, transport) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(transport);
        let service = tokio::spawn(serve(reader, writer, async { Ok(server) }));
        let (reader, mut writer) = tokio::io::split(client);
        let mut replies = BufReader::new(reader).lines();
        let initialize = json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}
        }});
        writer.write_all(format!("{initialize}\n").as_bytes()).await.unwrap();
        replies.next_line().await.unwrap().unwrap();
        writer.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
        for id in 1..=2 {
            let call = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
                "name":"execute_withdraw","arguments":{"confirmation_token":"ticket"}
            }});
            writer.write_all(format!("{call}\n").as_bytes()).await.unwrap();
            let reply: serde_json::Value = serde_json::from_str(&replies.next_line().await.unwrap().unwrap()).unwrap();
            let result: serde_json::Value = serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(result["error"], "Client approval unavailable");
            assert_eq!(result["submitted"], false);
        }
        drop(writer);
        drop(replies);
        service.await.unwrap().unwrap();
    }

    #[test]
    fn every_domain_router_is_merged() {
        let router = PsyWalletServer::tool_router()
            + PsyWalletServer::wallet_tools_router()
            + PsyWalletServer::claims_tools_router()
            + PsyWalletServer::private_tools_router()
            + PsyWalletServer::x402_tools_router();
        let names = router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(names.len(), 44);
        for required in ["create_wallet", "get_balance", "private_transfer", "x402_fetch", "x402_verify",
            "authorize_auto_session", "auto_session_status", "revoke_auto_session"] {
            assert!(names.contains(required), "missing tool route {required}");
        }
    }

    #[test]
    fn every_transaction_route_is_replaced_by_prepare_and_execute() {
        let router = PsyWalletServer::tool_router()
            + PsyWalletServer::wallet_tools_router()
            + PsyWalletServer::claims_tools_router()
            + PsyWalletServer::private_tools_router()
            + PsyWalletServer::x402_tools_router();
        let raw_transaction_names = router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .filter(|name| is_transaction_tool(name))
            .collect::<Vec<_>>();
        assert_eq!(raw_transaction_names.len(), 16, "update the confirmation classification when transaction tools change");

        let exposed = confirmation_wrapped_tools(&router)
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect::<std::collections::HashSet<_>>();
        for name in raw_transaction_names {
            assert!(!exposed.contains(&name), "raw transaction route leaked: {name}");
            assert!(exposed.contains(&format!("prepare_{name}")));
            assert!(exposed.contains(&format!("execute_{name}")));
        }
    }

    #[test]
    fn prepared_summary_keeps_full_recipient_but_redacts_credentials() {
        let arguments = serde_json::json!({
            "session": "agent-secret",
            "owner_token": "owner-secret",
            "l1_recipient": "0x92e0920000000000000000000000000000001234",
            "amount": 50_000_000_000u64
        })
        .as_object()
        .unwrap()
        .clone();
        let summary = redacted_transaction_summary(&arguments);
        assert_eq!(summary["session"], "[redacted]");
        assert_eq!(summary["owner_token"], "[redacted]");
        assert_eq!(summary["l1_recipient"], "0x92e0920000000000000000000000000000001234");
        assert_eq!(summary["amount"], 50_000_000_000u64);
    }
}

#[cfg(test)]
mod url_guard_tests {
    use super::{guard_outbound_url, is_forbidden_destination, resolve_agent_url};

    // The SSRF guard existed and was applied at exactly ONE of seven
    // agent-supplied URL arguments. The other six let the agent choose the
    // destination — and get_activity and private_claim echo the remote body
    // straight back into model context on failure, which turns "reach an
    // internal host" into "read an internal host".

    fn default_url() -> Result<String, String> {
        Ok("https://services-stg.psy-protocol.xyz".to_string())
    }

    #[test]
    fn an_agent_override_pointing_at_cloud_metadata_is_refused() {
        let err = resolve_agent_url(Some("http://169.254.169.254/latest/meta-data/"), default_url)
            .expect_err("link-local metadata must be refused");
        assert!(!err.is_empty());
    }

    #[test]
    fn an_agent_override_pointing_at_loopback_is_refused() {
        // The local coordinator, realm and prove-proxy all live here.
        for u in [
            "http://127.0.0.1:1337",
            "http://localhost:9998/psy_get_circuits_data",
            "http://[::1]:3000",
        ] {
            assert!(resolve_agent_url(Some(u), default_url).is_err(), "loopback must be refused: {u}",);
        }
    }

    #[test]
    fn a_non_http_scheme_is_refused() {
        for u in ["file:///etc/passwd", "gopher://x/", "ftp://x/"] {
            assert!(resolve_agent_url(Some(u), default_url).is_err(), "{u}");
        }
    }

    #[test]
    fn websocket_schemes_are_allowed_because_the_relay_override_needs_them() {
        // A public IP literal, not a hostname: the guard resolves the host,
        // and these tests must not depend on external DNS.
        assert!(guard_outbound_url("wss://1.1.1.1").is_ok());
    }

    #[test]
    fn a_public_https_override_is_allowed() {
        let got = resolve_agent_url(Some("https://1.1.1.1"), default_url)
            .expect("a public host is a legitimate override");
        assert_eq!(got, "https://1.1.1.1");
    }

    #[test]
    fn the_owners_OWN_default_is_never_guarded() {
        // A deployment may legitimately point at a private services host. The
        // threat is the AGENT choosing the destination, not the owner — and
        // refusing the owner's own config would break the deployment for a
        // threat that is not present.
        let got = resolve_agent_url(None, || Ok("http://127.0.0.1:3000".to_string()))
            .expect("the owner's default must pass untouched");
        assert_eq!(got, "http://127.0.0.1:3000");
    }

    #[test]
    fn a_malformed_url_is_refused_rather_than_fetched() {
        assert!(resolve_agent_url(Some("not a url"), default_url).is_err());
        assert!(resolve_agent_url(Some(""), default_url).is_err());
    }

    #[test]
    fn non_public_addresses_are_forbidden_destinations() {
        for ip in [
            // IPv4: loopback, private, link-local, "this network", shared
            // address space, protocol assignments, benchmarking,
            // documentation, multicast, reserved, broadcast.
            "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
            "169.254.169.254", "0.0.0.0", "0.1.2.3", "100.64.0.1", "100.127.255.255", "192.0.0.1",
            "198.18.0.1", "198.19.255.255", "192.0.2.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
            "239.255.255.255", "240.0.0.1", "255.255.255.255",
            // IPv6: loopback, unspecified, multicast, unique local,
            // link-local, site-local, documentation.
            "::1", "::", "ff02::1", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "2001:db8::1",
            // IPv4 carried inside IPv6: mapped, compatible, NAT64, 6to4.
            "::ffff:0.0.0.0", "::ffff:100.64.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
            "::ffff:198.18.0.1", "::ffff:240.0.0.1", "::127.0.0.1", "::10.0.0.1", "64:ff9b::7f00:1",
            "64:ff9b::a00:1", "2002:7f00:1::", "2002:a00:1::1", "2002:c0a8:101::",
        ] {
            let parsed: std::net::IpAddr = ip.parse().unwrap_or_else(|e| panic!("{ip}: {e}"));
            assert!(is_forbidden_destination(parsed), "{ip} must be refused");
        }
    }

    #[test]
    fn public_addresses_are_allowed_destinations() {
        for ip in [
            "1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.1", "172.32.0.1", "198.17.255.255", "198.20.0.1",
            "223.255.255.255", "2606:4700:4700::1111", "2001:4860:4860::8888",
            // A public IPv4 address stays public in its IPv6 forms.
            "::ffff:1.1.1.1", "64:ff9b::808:808", "2002:808:808::1",
        ] {
            let parsed: std::net::IpAddr = ip.parse().unwrap_or_else(|e| panic!("{ip}: {e}"));
            assert!(!is_forbidden_destination(parsed), "{ip} must be allowed");
        }
    }

    #[test]
    fn a_mapped_unspecified_address_in_a_url_is_refused() {
        // `::ffff:0.0.0.0` reaches the local host on Linux.
        for u in ["http://[::ffff:0.0.0.0]:8080/", "http://[::ffff:100.64.0.1]/", "http://0.1.2.3/", "http://[64:ff9b::7f00:1]/"] {
            assert!(guard_outbound_url(u).is_err(), "{u}");
        }
    }
}

#[cfg(test)]
mod proved_count_tests {
    use super::read_proved_deposit_count;
    use crate::l1::tests::{rpc_err, rpc_ok, spawn_json_rpc_fixture};
    use crate::l1::L1Client;

    fn bridge() -> alloy_primitives::Address {
        "0x00000000000000000000000000000000000000b2".parse().unwrap()
    }

    #[tokio::test]
    async fn the_proved_count_is_read_from_the_bridge() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_ok(serde_json::json!(format!("0x{:064x}", 7))));
        assert_eq!(read_proved_deposit_count(&L1Client::read_only(url), bridge()).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn a_failed_read_is_reported_as_a_failed_read_not_as_zero_proved() {
        let failing: [fn() -> serde_json::Value; 2] =
            [|| rpc_err("header not found"), || rpc_ok(serde_json::json!("0x"))];
        for answer in failing {
            let (url, _) = spawn_json_rpc_fixture(move |_| answer());
            let (message, extra) = read_proved_deposit_count(&L1Client::read_only(url), bridge())
                .await
                .expect_err("a failed read must not read as a count");
            assert!(message.contains("could not read"), "{message}");
            assert!(!message.contains("relayer"), "a read failure says nothing about the relayer: {message}");
            assert_eq!(extra["gate"], "l1");
        }
    }
}

#[cfg(test)]
mod x402_verify_gate_tests {
    use super::{check_payment_age, check_payment_claim, payment_consume_key, settled_row_pays, validate_arguments, X402VerifyArgs};
    use crate::x402::PsyPaymentProof;
    use serde_json::json;

    fn claim(amount: u64, contract: u64) -> PsyPaymentProof {
        PsyPaymentProof { tx_hash: "aa".into(), payer_user_id: 7, recipient_user_id: 9, amount_nano: amount, contract_id: contract, resource: None }
    }

    fn row(contract: u64, amount: &str) -> serde_json::Value {
        json!({"kind": "public_transfer", "sender_user_id": 7, "recipient_user_id": 9, "contract_id": contract,
            "amount": amount, "checkpoint_id": 100, "tx_hash": "bb"})
    }

    #[test]
    fn the_seller_must_state_a_price_and_its_asset() {
        assert!(validate_arguments::<X402VerifyArgs>(json!({"x_payment": "x", "expectedAmount": 5, "expectedAsset": "PSY"})).is_ok());
        let missing = validate_arguments::<X402VerifyArgs>(json!({"x_payment": "x", "expectedAsset": "PSY"})).unwrap_err().to_string();
        assert!(missing.contains("expectedAmount"), "{missing}");
        let missing = validate_arguments::<X402VerifyArgs>(json!({"x_payment": "x", "expectedAmount": 5})).unwrap_err().to_string();
        assert!(missing.contains("expectedAsset"), "{missing}");
    }

    #[test]
    fn the_priced_asset_is_a_known_symbol_or_a_contract_id() {
        use super::{expected_asset_contract, CONTRACT_PSY, CONTRACT_USDT};
        assert_eq!(expected_asset_contract("PSY"), Some(CONTRACT_PSY));
        assert_eq!(expected_asset_contract("usdt"), Some(CONTRACT_USDT));
        assert_eq!(expected_asset_contract("USDT_P"), Some(CONTRACT_USDT));
        assert_eq!(expected_asset_contract("17"), Some(17));
        assert_eq!(expected_asset_contract("DOGE"), None);
        assert_eq!(expected_asset_contract(""), None);
    }

    #[test]
    fn a_misspelled_price_is_refused_not_ignored() {
        // `expected_amount` used to be dropped silently, which left the price
        // unchecked and accepted any amount.
        for wrong in ["expected_amount", "expectedAmountNano", "price"] {
            let args = json!({"x_payment": "x", "expectedAmount": 5, "expectedAsset": "PSY", wrong: 5});
            assert!(validate_arguments::<X402VerifyArgs>(args).is_err(), "{wrong} must be refused");
        }
    }

    #[test]
    fn a_claim_in_another_asset_is_refused() {
        let (gate, reason) = check_payment_claim(&claim(1_000_000_000, 1), 9, 1_000_000_000, 0).unwrap_err();
        assert_eq!(gate, "asset");
        assert!(reason.contains("contract 1") && reason.contains("contract 0"), "{reason}");
        assert!(check_payment_claim(&claim(1_000_000_000, 0), 9, 1_000_000_000, 0).is_ok());
    }

    #[test]
    fn a_claim_to_another_wallet_or_below_the_price_is_refused() {
        assert_eq!(check_payment_claim(&claim(5, 0), 8, 5, 0).unwrap_err().0, "recipient");
        assert_eq!(check_payment_claim(&claim(4, 0), 9, 5, 0).unwrap_err().0, "amount");
    }

    #[test]
    fn a_settled_row_in_another_asset_does_not_pay() {
        // 1,000,000 base units of a 6-decimal token is not 1,000,000 Nano PSY.
        assert!(settled_row_pays(&row(0, "1000000"), &claim(1_000_000, 0), 0));
        assert!(!settled_row_pays(&row(1, "1000000"), &claim(1_000_000, 0), 0));
    }

    #[test]
    fn a_settled_row_must_carry_every_matched_field() {
        let paid = claim(10, 0);
        assert!(settled_row_pays(&row(0, "10"), &paid, 0));
        assert!(settled_row_pays(&row(0, "11"), &paid, 0), "overpaying still pays");
        assert!(!settled_row_pays(&row(0, "9"), &paid, 0));
        for missing in ["contract_id", "amount", "sender_user_id", "recipient_user_id"] {
            let mut incomplete = row(0, "10");
            incomplete.as_object_mut().unwrap().remove(missing);
            assert!(!settled_row_pays(&incomplete, &paid, 0), "a row without {missing} must not pay");
        }
        let mut other_payer = row(0, "10");
        other_payer["sender_user_id"] = json!(8);
        assert!(!settled_row_pays(&other_payer, &paid, 0));
    }

    // Both of these gates were written as `if let ... { check }` with NO else,
    // so the check was SKIPPED whenever its input was missing — the classic
    // fail-open shape: "reject what I recognise as bad" instead of "permit only
    // what I recognise as good".

    #[test]
    fn a_recent_payment_passes() {
        assert!(check_payment_age(Some(1000), Some(1100), 240).is_ok());
    }

    #[test]
    fn an_old_payment_is_refused() {
        let err = check_payment_age(Some(1000), Some(2000), 240).unwrap_err();
        assert!(err.contains("1000 checkpoints ago"), "{err}");
    }

    #[test]
    fn a_row_with_NO_checkpoint_is_refused_not_skipped() {
        // Used to skip the age gate entirely: an arbitrarily old receipt then
        // bought a resource served today.
        let err = check_payment_age(None, Some(2000), 240).unwrap_err();
        assert!(err.contains("cannot be established"), "{err}");
    }

    #[test]
    fn an_unreachable_chain_is_refused_not_skipped() {
        // A coordinator outage must not become "accept anything".
        let err = check_payment_age(Some(1), None, 240).unwrap_err();
        assert!(err.contains("could not be reached"), "{err}");
    }

    #[test]
    fn exactly_at_the_limit_is_still_accepted() {
        assert!(check_payment_age(Some(1000), Some(1240), 240).is_ok());
        assert!(check_payment_age(Some(1000), Some(1241), 240).is_err());
    }

    #[test]
    fn a_clock_that_runs_backwards_does_not_underflow_into_acceptance() {
        // saturating_sub: a paid_at ahead of latest yields age 0, not a huge
        // wrapped number — and 0 is within any limit, which is the safe read.
        assert!(check_payment_age(Some(5000), Some(1000), 240).is_ok());
    }

    #[test]
    fn a_payment_with_a_hash_can_be_consumed() {
        assert_eq!(payment_consume_key(Some("0xabc")).unwrap(), "0xabc");
    }

    #[test]
    fn a_payment_with_NO_hash_is_refused_not_silently_unconsumed() {
        // The field-based match does not require a tx_hash, so this row shape
        // is reachable — and it used to unlock resources without ever being
        // marked used.
        assert!(payment_consume_key(None).is_err());
        assert!(payment_consume_key(Some("")).is_err());
        assert!(payment_consume_key(Some("   ")).is_err());
    }
}
