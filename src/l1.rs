//! Minimal Ethereum L1 client for the deposit flow: sign EIP-1559 locally,
//! broadcast over plain JSON-RPC, wait for the receipt.
//!
//! Custody is deliberate and narrow: the L1 key comes from `PSY_MCP_L1_KEY`,
//! provisioned by the OWNER at server start. It is never a tool argument, so it
//! never passes through the model's context — the agent can trigger a deposit
//! but can never see or exfiltrate the key that funds it.
//!
//! The signing recipe mirrors the CLI reference (psy_user_cli deposit.rs):
//! chain id → nonce → estimateGas ×1.2 → feeHistory → TxEip1559 → sign →
//! EIP-2718 encode → eth_sendRawTransaction → poll the receipt.

use anyhow::{anyhow, bail, Context, Result};
use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, TxKind, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;

/// Selector for `Router.deposit(address,uint256,bytes32,bytes32)` — the same
/// constant the CLI uses; a wrong selector burns gas on a revert.
const DEPOSIT_SELECTOR: [u8; 4] = [0x7d, 0xcc, 0x9f, 0x07];

pub struct L1Client {
    signer: PrivateKeySigner,
    pub rpc_url: String,
    /// The chain id the configuration names for `rpc_url`. Only a client
    /// that has one may sign.
    expected_chain_id: Option<u64>,
}

/// Largest JSON-RPC response accepted from an L1 node. The calls made here
/// return a word, a fee history or one receipt.
const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// POST one JSON-RPC request and return the decoded reply, error object or
/// not. The shared client bounds the wait and follows no redirect.
async fn post_json_rpc(url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let response = crate::services_http::client()?
        .post(url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("L1 rpc {url} unreachable"))?;
    anyhow::ensure!(
        !response.status().is_redirection(),
        "L1 rpc {url} answered HTTP {} (a redirect); configure the final RPC URL directly",
        response.status().as_u16()
    );
    crate::services_http::read_json_capped(response, MAX_RPC_RESPONSE_BYTES)
        .await
        .context("L1 rpc returned no usable JSON")
}

async fn rpc(url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
    let resp = post_json_rpc(url, method, params).await?;
    if let Some(err) = resp.get("error") {
        bail!("{method}: {err}");
    }
    resp.get("result")
        .cloned()
        .ok_or_else(|| anyhow!("{method}: no result"))
}

/// JSON-RPC errors that mean the node validated the transaction and refused
/// it. Anything else (internal errors, timeouts, client-specific duplicate
/// wording) leaves the outcome open.
fn is_definite_rejection(err: &str) -> bool {
    let err = err.to_ascii_lowercase();
    [
        "nonce too low",
        "replacement transaction underpriced",
        "transaction underpriced",
        "insufficient funds",
        "intrinsic gas too low",
        "exceeds block gas limit",
        "max fee per gas less than block base fee",
        "invalid sender",
    ]
    .iter()
    .any(|needle| err.contains(needle))
}

enum RpcOutcome {
    Result(serde_json::Value),
    /// The node answered with a JSON-RPC error.
    Rejected(String),
    /// No usable answer: transport failure or a malformed body.
    Unreachable(anyhow::Error),
}

async fn rpc_call(url: &str, method: &str, params: serde_json::Value) -> RpcOutcome {
    let resp = match post_json_rpc(url, method, params).await {
        Ok(resp) => resp,
        Err(e) => return RpcOutcome::Unreachable(e),
    };
    if let Some(err) = resp.get("error") {
        return RpcOutcome::Rejected(err.to_string());
    }
    match resp.get("result") {
        Some(result) => RpcOutcome::Result(result.clone()),
        None => RpcOutcome::Unreachable(anyhow!("{method}: no result")),
    }
}

/// A JSON-RPC quantity (`0x` + hex digits) that fits in a u64.
fn hex_u64(v: &serde_json::Value) -> Result<u64> {
    let s = v.as_str().ok_or_else(|| anyhow!("expected a hex quantity, got {v}"))?;
    let digits = s.strip_prefix("0x").ok_or_else(|| anyhow!("quantity `{s}` is not 0x-prefixed"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("quantity `{s}` is not hex");
    }
    u64::from_str_radix(digits, 16).map_err(|e| anyhow!("quantity `{s}` does not fit in 64 bits: {e}"))
}

/// The chain id to sign for: the configured one, and only when the RPC
/// serves that chain. A transaction signed for whatever chain the RPC
/// reports would move funds on a chain the configuration never named.
fn signing_chain_id(configured: Option<u64>, rpc_chain_id: u64) -> Result<u64> {
    match configured {
        Some(expected) if expected == rpc_chain_id => Ok(expected),
        Some(expected) => bail!(
            "L1 rpc serves chain id {rpc_chain_id} but the config says chain id {expected} — \
             refusing to sign for the wrong chain; nothing was sent"
        ),
        None => bail!("this L1 client is read-only (it has no configured chain id) and cannot sign"),
    }
}

fn abi_word_addr(addr: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(addr.as_slice());
    w
}

impl L1Client {
    /// Build from `PSY_MCP_L1_KEY` (owner-provisioned). Absent key is a clear,
    /// actionable error — not a fallback to some bundled key.
    /// Keyless read-only client — the proved-count check in claim_deposit needs
    /// ONLY an eth_call; requiring PSY_MCP_L1_KEY there made every keyless
    /// claim read a fake 0 and report "relayer still working" while the chain
    /// had long proved the deposit (live-verified 2026-08-17, idx53: ~40 min
    /// of misleading polls, instant claim once the key was present).
    pub fn read_only(rpc_url: String) -> Self {
        Self {
            signer: PrivateKeySigner::from_bytes(&[1u8; 32].into()).expect("constant key"),
            rpc_url,
            expected_chain_id: None,
        }
    }

    /// The signing client for the chain the configuration calls
    /// `expected_chain_id`; it refuses to sign when `rpc_url` serves another.
    pub fn from_env(rpc_url: String, expected_chain_id: u64) -> Result<Self> {
        let key = std::env::var("PSY_MCP_L1_KEY").map_err(|_| {
            anyhow!(
                "no L1 signer: set PSY_MCP_L1_KEY (an Ethereum private key holding gas + tokens) \
                 in the server's environment. It is owner-provisioned on purpose — the agent \
                 cannot supply or read it."
            )
        })?;
        let signer: PrivateKeySigner =
            key.trim().parse().context("PSY_MCP_L1_KEY is not a valid private key")?;
        Ok(Self { signer, rpc_url, expected_chain_id: Some(expected_chain_id) })
    }

    pub fn address(&self) -> Address {
        self.signer.address()
    }

    pub async fn chain_id(&self) -> Result<u64> {
        hex_u64(&rpc(&self.rpc_url, "eth_chainId", serde_json::json!([])).await?)
    }

    /// The configured chain id, after checking that the RPC serves it.
    pub async fn verify_chain(&self) -> Result<u64> {
        signing_chain_id(self.expected_chain_id, self.chain_id().await?)
    }

    /// ERC20 `allowance(owner, spender)`.
    pub async fn erc20_allowance(&self, token: Address, spender: Address) -> Result<U256> {
        let mut data = keccak256(b"allowance(address,address)")[..4].to_vec();
        data.extend_from_slice(&abi_word_addr(self.address()));
        data.extend_from_slice(&abi_word_addr(spender));
        let out = rpc(
            &self.rpc_url,
            "eth_call",
            serde_json::json!([{ "to": format!("{token}"), "data": format!("0x{}", hex::encode(data)) }, "latest"]),
        )
        .await?;
        decode_uint_word(&out)
    }

    /// ERC20 `balanceOf(us)`.
    pub async fn erc20_balance(&self, token: Address) -> Result<U256> {
        let mut data = keccak256(b"balanceOf(address)")[..4].to_vec();
        data.extend_from_slice(&abi_word_addr(self.address()));
        let out = rpc(
            &self.rpc_url,
            "eth_call",
            serde_json::json!([{ "to": format!("{token}"), "data": format!("0x{}", hex::encode(data)) }, "latest"]),
        )
        .await?;
        decode_uint_word(&out)
    }

    /// A contract view returning one uint (e.g. `pendingDepositCount()`).
    pub async fn call_u64(&self, to: Address, signature: &str) -> Result<u64> {
        let data = &keccak256(signature.as_bytes())[..4];
        let out = rpc(
            &self.rpc_url,
            "eth_call",
            serde_json::json!([{ "to": format!("{to}"), "data": format!("0x{}", hex::encode(data)) }, "latest"]),
        )
        .await?;
        let value = decode_uint_word(&out)?;
        u64::try_from(value).map_err(|_| anyhow!("{signature} returned {value}, which does not fit in 64 bits"))
    }

    /// `claimedNullifiers(bytes32)` on the destination Bridge. `nullifier` is
    /// the 32-byte mapping key exactly as passed; the withdrawal flow passes
    /// the keccak claim identity over the 35 slot words (see
    /// `crate::wallet::reserve_withdrawal_nonce`).
    /// True means that key is already consumed.
    pub async fn is_withdrawal_claimed(&self, bridge: Address, nullifier: &[u8; 32]) -> Result<bool> {
        let mut data = keccak256(b"claimedNullifiers(bytes32)")[..4].to_vec();
        data.extend_from_slice(nullifier);
        let out = rpc(
            &self.rpc_url,
            "eth_call",
            serde_json::json!([{ "to": format!("{bridge}"), "data": format!("0x{}", hex::encode(data)) }, "latest"]),
        )
        .await?;
        decode_bool_word(&out)
    }

    pub fn encode_approve(spender: Address, amount: U256) -> Vec<u8> {
        let mut data = keccak256(b"approve(address,uint256)")[..4].to_vec();
        data.extend_from_slice(&abi_word_addr(spender));
        data.extend_from_slice(&amount.to_be_bytes::<32>());
        data
    }

    pub fn encode_deposit(
        token: Address,
        amount: U256,
        shield_address: [u8; 32],
        note_commitment: [u8; 32],
    ) -> Vec<u8> {
        let mut data = DEPOSIT_SELECTOR.to_vec();
        data.extend_from_slice(&abi_word_addr(token));
        data.extend_from_slice(&amount.to_be_bytes::<32>());
        data.extend_from_slice(&shield_address);
        data.extend_from_slice(&note_commitment);
        data
    }

    /// Sign, broadcast, and wait for a successful receipt. A reverted receipt
    /// is an error — "it mined" is not "it worked".
    pub async fn send(&self, to: Address, data: Vec<u8>, value: U256) -> Result<String> {
        self.send_with_receipt(to, data, value)
            .await
            .map(|(hash, _)| hash)
            .map_err(SendFailure::into_error)
    }

    /// `send`, returning the receipt and, on failure, whether the transaction
    /// may still land. Only `SendFailure::is_unresolved` failures leave the
    /// outcome open; a caller must not refund or resend those.
    pub async fn send_with_receipt(
        &self,
        to: Address,
        data: Vec<u8>,
        value: U256,
    ) -> std::result::Result<(String, serde_json::Value), SendFailure> {
        self.send_recorded(to, data, value, |_| Ok(())).await
    }

    /// `send_with_receipt`, calling `record` with the transaction hash after
    /// signing and before broadcast. A caller that must find the transaction
    /// again after a crash saves the hash there; if `record` fails nothing is
    /// sent.
    pub async fn send_recorded(
        &self,
        to: Address,
        data: Vec<u8>,
        value: U256,
        record: impl FnOnce(&str) -> Result<()>,
    ) -> std::result::Result<(String, serde_json::Value), SendFailure> {
        let from = format!("{}", self.address());
        let not_sent = |error: anyhow::Error| SendFailure { tx_hash: None, reverted: false, error };
        let chain_id = self.verify_chain().await.map_err(not_sent)?;
        let nonce = rpc(&self.rpc_url, "eth_getTransactionCount", serde_json::json!([from, "pending"]))
            .await
            .and_then(|v| hex_u64(&v))
            .map_err(not_sent)?;
        let gas_est = rpc(
            &self.rpc_url,
            "eth_estimateGas",
            serde_json::json!([{
                "from": from, "to": format!("{to}"),
                "data": format!("0x{}", hex::encode(&data)),
                "value": format!("0x{value:x}"),
            }]),
        )
        .await
        .context("estimateGas failed — the call would revert; nothing was sent")
        .and_then(|v| hex_u64(&v))
        .map_err(not_sent)?;
        let gas_limit = (gas_est as f64 * 1.2) as u64;

        let fees = rpc(&self.rpc_url, "eth_feeHistory", serde_json::json!([1, "latest", [50.0]]))
            .await
            .map_err(not_sent)?;
        let base = u128::from_str_radix(
            fees["baseFeePerGas"][0].as_str().unwrap_or("0x3b9aca00").trim_start_matches("0x"),
            16,
        )
        .unwrap_or(1_000_000_000);
        let tip = u128::from_str_radix(
            fees["reward"][0][0].as_str().unwrap_or("0x59682f00").trim_start_matches("0x"),
            16,
        )
        .unwrap_or(1_500_000_000)
        .max(1_000_000);

        let tx = TxEip1559 {
            chain_id,
            nonce,
            max_fee_per_gas: base * 2 + tip,
            max_priority_fee_per_gas: tip,
            gas_limit,
            to: TxKind::Call(to),
            value,
            input: data.into(),
            access_list: Default::default(),
        };
        let sig = self
            .signer
            .sign_hash_sync(&tx.signature_hash())
            .map_err(|e| not_sent(e.into()))?;
        let signed = tx.into_signed(sig);
        // Known before broadcast: a send that errors may still have reached
        // the mempool, and the hash is the only way to find out later.
        let tx_hash = format!("{:#x}", signed.hash());
        let unresolved = |error: anyhow::Error| SendFailure { tx_hash: Some(tx_hash.clone()), reverted: false, error };
        let mut encoded = Vec::new();
        signed.encode_2718(&mut encoded);
        let raw = format!("0x{}", hex::encode(encoded)); // full hex — never strip; leading zero bytes matter
        record(&tx_hash).map_err(not_sent)?;
        match rpc_call(&self.rpc_url, "eth_sendRawTransaction", serde_json::json!([raw])).await {
            RpcOutcome::Result(returned) => {
                if let Some(hash) = returned.as_str() {
                    if !hash.eq_ignore_ascii_case(&tx_hash) {
                        return Err(unresolved(anyhow!("node returned tx hash {hash}, expected {tx_hash}")));
                    }
                }
            }
            // Only a validation refusal proves this transaction cannot land.
            RpcOutcome::Rejected(err) if is_definite_rejection(&err) => {
                return Err(not_sent(anyhow!("eth_sendRawTransaction rejected {tx_hash}: {err}")));
            }
            // A duplicate ("already known") means it is in the pool; other
            // errors (internal error, timeout) prove nothing. Keep waiting.
            RpcOutcome::Rejected(_) => {}
            // No answer: it may have been accepted.
            RpcOutcome::Unreachable(e) => return Err(unresolved(e)),
        }

        // Wait for the receipt; a deposit whose fate is unknown must not be
        // reported as sent-and-done.
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            match self.receipt(&tx_hash).await {
                Ok(Some(receipt)) => {
                    let status = receipt.get("status").and_then(|s| s.as_str()).unwrap_or("0x0");
                    if status == "0x1" {
                        return Ok((tx_hash, receipt));
                    }
                    return Err(SendFailure {
                        tx_hash: Some(tx_hash.clone()),
                        reverted: true,
                        error: anyhow!("transaction {tx_hash} REVERTED on L1"),
                    });
                }
                Ok(None) | Err(_) => continue,
            }
        }
        Err(unresolved(anyhow!(
            "transaction {tx_hash} was broadcast but no receipt appeared within 5 minutes — check it before retrying, do NOT resend blindly"
        )))
    }

    /// The receipt of `tx_hash`, or None while it is not mined.
    pub async fn receipt(&self, tx_hash: &str) -> Result<Option<serde_json::Value>> {
        let receipt = rpc(&self.rpc_url, "eth_getTransactionReceipt", serde_json::json!([tx_hash])).await?;
        Ok(if receipt.is_null() { None } else { Some(receipt) })
    }
}

/// Why `send_with_receipt` did not return a successful receipt.
#[derive(Debug)]
pub struct SendFailure {
    /// Set once the transaction was signed and handed to the node.
    pub tx_hash: Option<String>,
    /// The transaction mined and reverted: nothing moved.
    pub reverted: bool,
    pub error: anyhow::Error,
}

impl SendFailure {
    /// The transaction may have landed or may still land.
    pub fn is_unresolved(&self) -> bool {
        self.tx_hash.is_some() && !self.reverted
    }

    pub fn into_error(self) -> anyhow::Error {
        self.error
    }
}

/// `DepositRecorded(uint32 indexed index, bytes32 shieldAddress, address indexed token,
/// bytes32 l2TokenContractId, uint256 amount, uint8 chainIndex, bytes32 noteCommitment,
/// bytes32 leafHash)`, emitted by the L1 bridge.
const DEPOSIT_RECORDED_SIGNATURE: &[u8] =
    b"DepositRecorded(uint32,bytes32,address,bytes32,uint256,uint8,bytes32,bytes32)";

/// The bridge's index for the deposit carrying `note_commitment`, read from
/// the DepositRecorded event in `receipt`. The count read before broadcast is
/// only a guess: any deposit mined first takes that index.
pub fn deposit_index_from_receipt(receipt: &serde_json::Value, bridge: Address, note_commitment: &[u8; 32]) -> Result<u64> {
    let topic0 = format!("0x{}", hex::encode(keccak256(DEPOSIT_RECORDED_SIGNATURE)));
    let commitment = hex::encode(note_commitment);
    let bridge = format!("{bridge:#x}");
    let logs = receipt
        .get("logs")
        .and_then(|l| l.as_array())
        .ok_or_else(|| anyhow!("receipt has no logs"))?;
    let mut found = Vec::new();
    for log in logs {
        let address = log.get("address").and_then(|a| a.as_str()).unwrap_or("");
        if !address.eq_ignore_ascii_case(&bridge) {
            continue;
        }
        let topics: Vec<&str> = log
            .get("topics")
            .and_then(|t| t.as_array())
            .map(|t| t.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        if topics.len() != 3 || !topics[0].eq_ignore_ascii_case(&topic0) {
            continue;
        }
        let data = log.get("data").and_then(|d| d.as_str()).unwrap_or("");
        let data = data.strip_prefix("0x").unwrap_or(data);
        // Non-indexed words: shieldAddress, l2TokenContractId, amount,
        // chainIndex, noteCommitment, leafHash.
        if data.len() != 6 * 64 || !data[4 * 64..5 * 64].eq_ignore_ascii_case(&commitment) {
            continue;
        }
        let index = U256::from_str_radix(topics[1].trim_start_matches("0x"), 16)
            .map_err(|e| anyhow!("DepositRecorded index is not hex: {e}"))?;
        found.push(u64::try_from(index).map_err(|_| anyhow!("DepositRecorded index {index} exceeds u64"))?);
    }
    match found.as_slice() {
        [index] => Ok(*index),
        [] => bail!("receipt has no DepositRecorded event from bridge {bridge} for this note commitment"),
        _ => bail!("receipt has {} DepositRecorded events for one note commitment", found.len()),
    }
}

/// Strict decoder for an eth_call result that is one uint: `0x` + exactly 64
/// hex digits. Anything else is an error, never zero: an empty `0x` is what
/// a call to an address with no code returns, and reading it as a zero
/// balance or allowance would hide the wrong address.
fn decode_uint_word(v: &serde_json::Value) -> Result<U256> {
    let s = v.as_str().ok_or_else(|| anyhow!("eth_call returned {v}, not a hex word"))?;
    let raw = s.strip_prefix("0x").ok_or_else(|| anyhow!("eth_call result `{s}` is not 0x-prefixed"))?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("eth_call result `{s}` is not a 32-byte word");
    }
    U256::from_str_radix(raw, 16).map_err(|e| anyhow!("eth_call result `{s}` is not hex: {e}"))
}

/// Strict bool-word decoder for one-word eth_call results: `0x` + exactly 64
/// hex digits encoding 0 or 1. A malformed response must refuse the burn,
/// never read as "unclaimed".
fn decode_bool_word(v: &serde_json::Value) -> Result<bool> {
    let s = v.as_str().ok_or_else(|| anyhow!("eth_call returned {v}, not a hex bool word"))?;
    let raw = s.strip_prefix("0x").ok_or_else(|| anyhow!("eth_call bool word `{s}` is not 0x-prefixed"))?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("eth_call bool word `{s}` is not a 32-byte word");
    }
    let word = U256::from_str_radix(raw, 16).map_err(|e| anyhow!("eth_call bool word `{s}` is not hex: {e}"))?;
    if word.is_zero() {
        return Ok(false);
    }
    if word == U256::from(1u8) {
        return Ok(true);
    }
    bail!("eth_call bool word is {word}, not 0 or 1");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    pub(crate) fn rpc_ok(result: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result })
    }

    pub(crate) fn rpc_err(message: &str) -> serde_json::Value {
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32000, "message": message } })
    }

    /// Minimal JSON-RPC HTTP fixture: std TcpListener, one request per
    /// connection (responses are `Connection: close`, so reqwest never reuses
    /// the socket), no test-only server dependency. The responder sees each
    /// parsed request body; the counter counts handled requests.
    pub(crate) fn spawn_json_rpc_fixture(
        respond: impl Fn(serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let responder = std::sync::Arc::new(respond);
        let count_for_server = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => head.push(byte[0]),
                    }
                }
                let content_length = String::from_utf8_lossy(&head)
                    .split("\r\n")
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; content_length];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                count_for_server.fetch_add(1, Ordering::SeqCst);
                let request: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let response = serde_json::to_vec(&responder(request)).expect("fixture response serializes");
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response.len()
                    )
                    .as_bytes(),
                );
                let _ = stream.write_all(&response);
            }
        });
        (url, count)
    }

    fn test_bridge() -> Address {
        "0x00000000000000000000000000000000000000b2".parse().unwrap()
    }

    /// Only `0x` + 64 hex digits encoding exactly 0 or 1 decode — every other
    /// shape is an error, never a default.
    #[test]
    fn decode_bool_word_accepts_only_canonical_zero_and_one() {
        assert!(!decode_bool_word(&serde_json::json!(format!("0x{}", "0".repeat(64)))).unwrap());
        assert!(decode_bool_word(&serde_json::json!(format!("0x{}1", "0".repeat(63)))).unwrap());
        let bads = [
            serde_json::json!("0x"),
            serde_json::json!(format!("0x{}1", "0".repeat(62))),  // 63 digits
            serde_json::json!(format!("0x{}1", "0".repeat(64))),  // 65 digits
            serde_json::json!(format!("0x{}2", "0".repeat(63))),  // not a bool
            serde_json::json!(format!("0x{}", "g".repeat(64))),   // not hex
            serde_json::json!("0".repeat(64)),                     // missing 0x
            serde_json::json!(null),
            serde_json::json!(1u8),
            serde_json::json!({}),
        ];
        for bad in &bads {
            assert!(decode_bool_word(bad).is_err(), "{bad} must be refused");
        }
    }

    fn word(value: u64) -> serde_json::Value {
        serde_json::json!(format!("0x{value:064x}"))
    }

    /// Values that are not one 32-byte hex word.
    fn malformed_words() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!("0x"),                              // a call to an address with no code
            serde_json::json!(""),
            serde_json::json!("0x5"),                             // not a full word
            serde_json::json!(format!("0x{}", "0".repeat(63))),
            serde_json::json!(format!("0x{}", "0".repeat(65))),
            serde_json::json!(format!("0x{}", "g".repeat(64))),   // not hex
            serde_json::json!("0".repeat(64)),                    // missing 0x
            serde_json::json!(null),
            serde_json::json!(5u8),
            serde_json::json!({}),
        ]
    }

    #[test]
    fn a_uint_word_decodes_only_from_a_full_hex_word() {
        assert_eq!(decode_uint_word(&word(0)).unwrap(), U256::ZERO);
        assert_eq!(decode_uint_word(&word(1_000_000)).unwrap(), U256::from(1_000_000u64));
        assert_eq!(decode_uint_word(&serde_json::json!(format!("0x{}", "f".repeat(64)))).unwrap(), U256::MAX);
        for bad in malformed_words() {
            assert!(decode_uint_word(&bad).is_err(), "{bad} must be an error, not zero");
        }
    }

    #[test]
    fn a_quantity_decodes_only_from_prefixed_hex() {
        assert_eq!(hex_u64(&serde_json::json!("0x0")).unwrap(), 0);
        assert_eq!(hex_u64(&serde_json::json!("0x1")).unwrap(), 1);
        assert_eq!(hex_u64(&serde_json::json!("0xaa36a7")).unwrap(), 11_155_111);
        assert_eq!(hex_u64(&serde_json::json!("0xffffffffffffffff")).unwrap(), u64::MAX);
        let bads = [
            serde_json::json!("0x"),
            serde_json::json!(""),
            serde_json::json!("1"),                    // missing 0x
            serde_json::json!("0x+1"),
            serde_json::json!("0x0x1"),
            serde_json::json!("0xzz"),
            serde_json::json!("0x10000000000000000"), // exceeds u64
            serde_json::json!(null),
            serde_json::json!(1u8),
        ];
        for bad in &bads {
            assert!(hex_u64(bad).is_err(), "{bad} must be an error");
        }
    }

    #[tokio::test]
    async fn token_reads_decode_a_valid_word() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_ok(word(42)));
        let client = L1Client::read_only(url);
        assert_eq!(client.erc20_balance(test_bridge()).await.unwrap(), U256::from(42u64));
        assert_eq!(client.erc20_allowance(test_bridge(), test_bridge()).await.unwrap(), U256::from(42u64));
        assert_eq!(client.call_u64(test_bridge(), "provedDepositCount()").await.unwrap(), 42);
    }

    #[tokio::test]
    async fn a_malformed_token_read_is_an_error_not_zero() {
        for bad in malformed_words() {
            let shown = bad.to_string();
            let (url, _) = spawn_json_rpc_fixture(move |_| rpc_ok(bad.clone()));
            let client = L1Client::read_only(url);
            assert!(client.erc20_balance(test_bridge()).await.is_err(), "balance {shown}");
            assert!(client.erc20_allowance(test_bridge(), test_bridge()).await.is_err(), "allowance {shown}");
            assert!(client.call_u64(test_bridge(), "provedDepositCount()").await.is_err(), "count {shown}");
        }
    }

    #[tokio::test]
    async fn a_failed_token_read_is_an_error_not_zero() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_err("execution reverted"));
        let client = L1Client::read_only(url);
        assert!(client.erc20_balance(test_bridge()).await.is_err());
        assert!(client.erc20_allowance(test_bridge(), test_bridge()).await.is_err());
        assert!(client.call_u64(test_bridge(), "provedDepositCount()").await.is_err());
    }

    #[tokio::test]
    async fn a_count_wider_than_u64_is_an_error() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_ok(serde_json::json!(format!("0x{}", "f".repeat(64)))));
        assert!(L1Client::read_only(url).call_u64(test_bridge(), "provedDepositCount()").await.is_err());
    }

    #[tokio::test]
    async fn the_claimed_nullifier_call_sends_the_selector_and_the_passed_word() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen_for_fixture = seen.clone();
        // The withdrawal flow passes the keccak claim identity as the L1 key.
        let mut nonce = [0u8; 32];
        nonce[31] = 0x02;
        let (url, _) = spawn_json_rpc_fixture(move |req| {
            *seen_for_fixture.lock().unwrap() = Some(req);
            rpc_ok(serde_json::json!(format!("0x{}1", "0".repeat(63))))
        });
        let claimed = L1Client::read_only(url)
            .is_withdrawal_claimed(test_bridge(), &nonce)
            .await
            .unwrap();
        assert!(claimed);
        let req = seen.lock().unwrap().take().expect("the fixture saw the eth_call");
        assert_eq!(req["method"], "eth_call");
        assert_eq!(
            req["params"][0]["to"].as_str().unwrap().parse::<Address>().unwrap(),
            test_bridge(),
            "the call must go to the configured destination bridge"
        );
        let raw = req["params"][0]["data"].as_str().unwrap().strip_prefix("0x").unwrap();
        let expected_selector = hex::encode(&keccak256(b"claimedNullifiers(bytes32)")[..4]);
        assert_eq!(&raw[..8], expected_selector, "selector is the computed keccak of claimedNullifiers(bytes32)");
        assert_eq!(&raw[8..], hex::encode(nonce), "the mapping key is exactly the word passed, bit-verbatim");
    }

    #[tokio::test]
    async fn a_malformed_bool_word_fails_closed() {
        for result in ["0x", "not-hex", "0xzz"] {
            let value = serde_json::json!(result);
            let (url, _) = spawn_json_rpc_fixture(move |_| rpc_ok(value.clone()));
            assert!(
                L1Client::read_only(url).is_withdrawal_claimed(test_bridge(), &[1u8; 32]).await.is_err(),
                "`{result}` must fail closed, never read as unclaimed"
            );
        }
    }

    #[tokio::test]
    async fn an_rpc_error_response_is_an_error_not_unclaimed() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_err("execution reverted"));
        assert!(
            L1Client::read_only(url).is_withdrawal_claimed(test_bridge(), &[1u8; 32]).await.is_err(),
            "a JSON-RPC error must refuse the burn, not read as unclaimed"
        );
    }

    fn deposit_log(address: Address, index: u32, commitment: [u8; 32]) -> serde_json::Value {
        let topic0 = format!("0x{}", hex::encode(keccak256(DEPOSIT_RECORDED_SIGNATURE)));
        let mut data = String::from("0x");
        for word in 0..6 {
            data.push_str(&if word == 4 { hex::encode(commitment) } else { format!("{:064x}", word + 1) });
        }
        serde_json::json!({
            "address": format!("{address:#x}"),
            "topics": [topic0, format!("0x{index:064x}"), format!("0x{:064x}", 7)],
            "data": data,
        })
    }

    #[test]
    fn deposit_index_comes_from_the_matching_bridge_event() {
        let bridge = test_bridge();
        let other = Address::repeat_byte(0x22);
        let ours = [0xabu8; 32];
        let theirs = [0xcdu8; 32];
        let receipt = serde_json::json!({ "logs": [
            deposit_log(other, 5, ours),
            deposit_log(bridge, 9, theirs),
            deposit_log(bridge, 12, ours),
        ]});
        assert_eq!(deposit_index_from_receipt(&receipt, bridge, &ours).unwrap(), 12);
        assert!(deposit_index_from_receipt(&receipt, bridge, &[0x11u8; 32]).is_err());
        let twice = serde_json::json!({ "logs": [deposit_log(bridge, 1, ours), deposit_log(bridge, 2, ours)] });
        assert!(deposit_index_from_receipt(&twice, bridge, &ours).is_err());
    }

    #[test]
    fn only_a_signed_but_unmined_send_is_unresolved() {
        let failure = |tx_hash: Option<&str>, reverted| SendFailure {
            tx_hash: tx_hash.map(str::to_string),
            reverted,
            error: anyhow!("x"),
        };
        assert!(!failure(None, false).is_unresolved());
        assert!(failure(Some("0x1"), false).is_unresolved());
        assert!(!failure(Some("0x1"), true).is_unresolved());
    }

    #[tokio::test]
    async fn a_node_rejection_is_distinct_from_no_answer() {
        let (url, _) = spawn_json_rpc_fixture(|req| {
            if req["params"][0] == "reject" { rpc_err("nonce too low") } else { rpc_ok(serde_json::json!("0xabc")) }
        });
        assert!(matches!(rpc_call(&url, "eth_sendRawTransaction", serde_json::json!(["reject"])).await, RpcOutcome::Rejected(e) if e.contains("nonce too low")));
        assert!(matches!(rpc_call(&url, "eth_sendRawTransaction", serde_json::json!(["ok"])).await, RpcOutcome::Result(_)));
        // Nothing listens on port 9: no answer at all.
        assert!(matches!(rpc_call("http://127.0.0.1:9", "eth_sendRawTransaction", serde_json::json!([])).await, RpcOutcome::Unreachable(_)));
    }

    #[tokio::test]
    async fn an_oversized_rpc_response_is_refused() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_ok(serde_json::json!("f".repeat(MAX_RPC_RESPONSE_BYTES))));
        let Err(err) = rpc(&url, "eth_call", serde_json::json!([])).await else {
            panic!("an over-limit response must be refused");
        };
        assert!(format!("{err:#}").contains("byte limit"), "{err:#}");
        assert!(matches!(rpc_call(&url, "eth_sendRawTransaction", serde_json::json!([])).await, RpcOutcome::Unreachable(_)));
    }

    #[test]
    fn signing_requires_the_configured_chain() {
        assert_eq!(signing_chain_id(Some(11_155_111), 11_155_111).unwrap(), 11_155_111);
        let err = signing_chain_id(Some(1), 5).expect_err("a mismatch must be refused").to_string();
        assert!(err.contains("chain id 5") && err.contains("chain id 1"), "{err}");
        assert!(signing_chain_id(None, 1).is_err(), "a client with no configured chain must not sign");
    }

    fn signing_client(rpc_url: String, expected_chain_id: u64) -> L1Client {
        L1Client {
            signer: PrivateKeySigner::from_bytes(&[7u8; 32].into()).unwrap(),
            rpc_url,
            expected_chain_id: Some(expected_chain_id),
        }
    }

    /// A node on chain id 5 that accepts every other call, recording the
    /// methods it is asked for.
    fn spawn_chain_5_node() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let methods = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = methods.clone();
        let (url, _) = spawn_json_rpc_fixture(move |req| {
            let method = req["method"].as_str().unwrap_or_default().to_string();
            seen.lock().unwrap().push(method.clone());
            match method.as_str() {
                "eth_chainId" => rpc_ok(serde_json::json!("0x5")),
                "eth_feeHistory" => rpc_ok(serde_json::json!({ "baseFeePerGas": ["0x1"], "reward": [["0x1"]] })),
                _ => rpc_ok(serde_json::json!("0x5208")),
            }
        });
        (url, methods)
    }

    #[tokio::test]
    async fn a_send_on_the_wrong_chain_is_refused_before_signing() {
        let (url, methods) = spawn_chain_5_node();
        let mut recorded = false;
        let failure = signing_client(url, 1)
            .send_recorded(test_bridge(), vec![1, 2, 3], U256::ZERO, |_| {
                recorded = true;
                Ok(())
            })
            .await
            .expect_err("the rpc serves chain 5 while the config says chain 1");
        assert!(!failure.is_unresolved(), "nothing was signed or sent");
        assert!(failure.tx_hash.is_none());
        assert!(!recorded, "no transaction hash exists to record");
        let message = format!("{:#}", failure.error);
        assert!(message.contains("chain id 5") && message.contains("chain id 1"), "{message}");
        assert_eq!(*methods.lock().unwrap(), ["eth_chainId"], "the send stops at the chain check");
    }

    #[tokio::test]
    async fn a_send_on_the_configured_chain_goes_on_to_broadcast() {
        let (url, methods) = spawn_chain_5_node();
        // The node answers the broadcast with a hash that is not ours, which
        // ends the send without waiting for a receipt.
        let failure = signing_client(url, 5)
            .send_recorded(test_bridge(), vec![1, 2, 3], U256::ZERO, |_| Ok(()))
            .await
            .expect_err("the fixture returns a foreign transaction hash");
        assert!(failure.is_unresolved());
        assert!(methods.lock().unwrap().iter().any(|m| m == "eth_sendRawTransaction"));
    }

    #[tokio::test]
    async fn a_read_only_client_cannot_send() {
        let (url, methods) = spawn_chain_5_node();
        let failure = L1Client::read_only(url)
            .send_recorded(test_bridge(), vec![], U256::ZERO, |_| Ok(()))
            .await
            .expect_err("a read-only client has no configured chain to sign for");
        assert!(!failure.is_unresolved());
        assert!(!methods.lock().unwrap().iter().any(|m| m == "eth_sendRawTransaction"));
    }

    #[test]
    fn only_validation_refusals_count_as_not_sent() {
        assert!(is_definite_rejection(r#"{"code":-32000,"message":"nonce too low"}"#));
        assert!(is_definite_rejection("Replacement transaction underpriced"));
        assert!(is_definite_rejection("insufficient funds for gas * price + value"));
        for open in ["already known", "known transaction", "internal error", "request timed out", "header not found"] {
            assert!(!is_definite_rejection(open), "{open}");
        }
    }
}
