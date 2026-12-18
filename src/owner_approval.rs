//! Host form approvals for privileged stdio calls. rmcp 0.2 handles the tools protocol.
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

type Decision = (String, oneshot::Sender<Result<(), &'static str>>);
static HOST: OnceLock<mpsc::Sender<Value>> = OnceLock::new();
static PENDING: Mutex<Option<Decision>> = Mutex::new(None);

/// Nano (9 decimals) as a short PSY amount.
fn psy(nano: u64) -> String {
    let text = format!("{}.{:09}", nano / 1_000_000_000, nano % 1_000_000_000);
    format!("{} PSY", text.trim_end_matches('0').trim_end_matches('.'))
}

/// One line saying what a set of policy charges pays out: how many payments,
/// their combined policy charge, and who receives them. Legs that pay nobody
/// (claims, deposits to the wallet itself) are left out; `None` means the
/// operation pays out nothing.
pub fn spend_summary(charges: &[crate::policy::PolicyCharge]) -> Option<String> {
    let payments: Vec<_> = charges
        .iter()
        .filter(|leg| leg.amount > 0 && leg.recipient.as_deref().is_some_and(|to| to != crate::SELF_RECIPIENT))
        .collect();
    if payments.is_empty() {
        return None;
    }
    let total = payments.iter().fold(0u64, |sum, leg| sum.saturating_add(leg.amount));
    let mut recipients: Vec<String> = Vec::new();
    for leg in &payments {
        let to = leg.recipient.as_deref().unwrap_or_default();
        let name = to.parse::<u64>().map(|id| format!("Psy-{id:08}")).unwrap_or_else(|_| to.to_string());
        if !recipients.contains(&name) {
            recipients.push(name);
        }
    }
    let shown = recipients.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    let rest = recipients.len().saturating_sub(3);
    let more = if rest > 0 { format!(" and {rest} more") } else { String::new() };
    let noun = if payments.len() == 1 { "payment" } else { "payments" };
    Some(format!("{} {noun}, policy charge {}, to {shown}{more}", payments.len(), psy(total)))
}

/// The effect line for a policy edit. `widens` is the engine's own account of
/// which limits the edit loosens; `removes` are the limits named for removal,
/// which the engine applies after the edit.
pub fn policy_update_effect(widens: Option<&str>, removes: &[String]) -> String {
    let mut effects: Vec<String> = widens.map(str::to_owned).into_iter().collect();
    if !removes.is_empty() {
        effects.push(format!("removes limits {}", removes.join(", ")));
    }
    if effects.is_empty() {
        "no limit is widened".to_owned()
    } else {
        format!("WIDENS: {}", effects.join("; "))
    }
}

/// Put the decision on the first line for hosts that collapse multiline messages.
/// `details["effect"]` is the server's own statement of what the approval does
/// and follows the operation name directly.
fn approval_message(name: &str, details: &Value) -> String {
    let operation = match name {
        "claim_faucet" => "Claim test PSY from the faucet",
        "transfer" => "Public transfer",
        "private_transfer" => "Private transfer",
        "transfer_batch" => "Batch transfer",
        "withdraw" => "Withdraw to L1",
        "deposit" => "Deposit from L1",
        "claim_all" => "Claim incoming payments",
        "private_claim" => "Claim private notes",
        "claim_deposit" => "Claim a deposit",
        "retry_deposit_delivery" => "Retry deposit delivery",
        "claim_batch" => "Run a mixed batch",
        "create_wallet" if details["mode"] == "load" => "Import a wallet",
        "create_wallet" => "Create a wallet",
        "mint_agent_account" => "Create an agent account",
        "psyup_deploy" => "Deploy a contract",
        "call_contract" => "Call a contract",
        "x402_fetch" => "Pay for a web resource",
        "authorize_auto_session" => "Allow automatic operations",
        "issue_session" => "Issue a wallet session",
        "select_wallet" => "Select a wallet",
        "resume_policy" => "Resume a wallet policy",
        "update_policy" => "Change wallet policy",
        _ => name,
    };
    let mut parts = vec![operation.to_owned()];
    if let Some(effect) = details["effect"].as_str() {
        parts.push(effect.to_owned());
    }
    if matches!(name, "private_transfer" | "x402_fetch") && details["dry_run"] == true {
        parts.push("preview only".to_owned());
    }
    match name {
        "authorize_auto_session" | "issue_session" => {
            if let Some(operations) = details["operations"].as_array() {
                let names: Vec<_> = operations.iter().filter_map(Value::as_str).collect();
                parts.push(names.join(", "));
            }
            if let Some(ttl) = details.get("ttl_minutes") {
                parts.push(format!("{ttl} minutes"));
            }
            if let Some(cap) = details.get("maxSessionTotal") {
                parts.push(format!("up to {cap} Nano"));
            }
        }
        "select_wallet" => {
            if let Some(user) = details.get("user") {
                parts.push(format!("target {user}"));
            }
        }
        "x402_fetch" => {
            if let Some(url) = details.get("url") {
                parts.push(format!("{url}"));
            }
        }
        "transfer_batch" => {
            if let Some(payments) = details["payments"].as_array() {
                parts.push(format!("{} payments", payments.len()));
            }
        }
        "call_contract" => {
            if let Some(contract) = details["contract_id"].as_u64() {
                parts.push(format!("contract {contract}"));
            }
            if let Some(method) = details.get("method_name").filter(|method| method.is_string()) {
                parts.push(format!("method {method}"));
            }
        }
        "psyup_deploy" => {
            if let Some(project) = details.get("project").filter(|project| project.is_string()) {
                parts.push(format!("project {project}"));
            }
        }
        "create_wallet" | "mint_agent_account" => {
            if details["mode"] == "load" {
                parts.push("an existing policy for this wallet is kept; otherwise it gets".to_owned());
            }
            if let (Some(each), Some(day)) = (details["perTransaction"].as_u64(), details["perDay"].as_u64()) {
                parts.push(format!("{} per payment", psy(each)));
                parts.push(format!("{} per day", psy(day)));
                parts.push(details["perMonth"].as_u64().map_or("no 30-day cap".to_owned(), |cap| format!("{} per 30 days", psy(cap))));
                parts.push(details["totalBudget"].as_u64().map_or("no lifetime cap".to_owned(), |cap| format!("{} lifetime", psy(cap))));
                parts.push(match details["allowed_recipients"].as_array() {
                    Some(list) => format!("{} allowed recipient(s)", list.len()),
                    None => "any recipient".to_owned(),
                });
            }
        }
        _ => {}
    }
    let amount = match name {
        "transfer" | "private_transfer" | "withdraw" => details["amount"].as_u64(),
        "deposit" => details["amount_base_units"].as_u64(),
        _ => None,
    };
    if let (Some(amount), Some(token)) = (amount, details["token"].as_str()) {
        let decimals = match token.to_ascii_uppercase().as_str() {
            "PSY" => Some(9),
            "USDT" | "USDT_P" => Some(6),
            _ => None,
        };
        if let Some(decimals) = decimals {
            let scale = 10u64.pow(decimals);
            let decimal = format!("{}.{:0width$}", amount / scale, amount % scale, width = decimals as usize);
            parts.push(format!("{} {}", decimal.trim_end_matches('0').trim_end_matches('.'), token.to_ascii_uppercase()));
        }
    }
    match name {
        "transfer" => {
            if let Some(to) = details["to_user_id"].as_u64() {
                parts.push(format!("to Psy-{to:08}"));
            }
        }
        "withdraw" | "private_transfer" => {
            let key = if name == "withdraw" { "l1_recipient" } else { "to_shielded_address" };
            if let Some(to) = details[key].as_str() {
                parts.push(format!("to {}", json!(to)));
            }
        }
        _ => {}
    }
    let network_key = if name == "x402_fetch" { "psy_network" } else { "network" };
    let transaction = super::is_transaction_tool(name);
    if let Some(network) = details[network_key].as_str().filter(|_| transaction || matches!(name, "select_wallet" | "authorize_auto_session")) {
        parts.push(format!("network {}", json!(network)));
    }
    let wallet = if name == "authorize_auto_session" { &details["user_id"] } else { &details["userId"] };
    if let Some(user) = wallet.as_u64().filter(|_| transaction || name == "authorize_auto_session") {
        parts.push(format!("wallet Psy-{user:08}"));
    }
    format!("{}\n{details}", parts.join(" | "))
}

pub async fn confirm(name: &str, details: &Value) -> Result<(), String> {
    confirm_after(name, details, || Ok(())).await
}

pub async fn confirm_after(name: &str, details: &Value, before_prompt: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let host = HOST.get().ok_or("Client approval unavailable")?;
    let id = format!("owner-{:032x}", rand::random::<u128>());
    let (reply, decision) = oneshot::channel();
    {
        let mut pending = PENDING.lock().unwrap();
        if pending.is_some() { return Err("Another owner approval is pending".into()); }
        *pending = Some((id.clone(), reply));
    }
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let mut p = PENDING.lock().unwrap();
            if p.as_ref().is_some_and(|v| v.0 == self.0) { p.take(); }
        }
    }
    let _cleanup = Cleanup(id.clone());
    before_prompt()?;
    let prompt = approval_message(name, details);

    host.send(json!({"jsonrpc":"2.0","id":id,"method":"elicitation/create","params":{
        "message":prompt,"requestedSchema":{"type":"object","properties":{}}}}))
        .await.map_err(|_| "Client disconnected")?;
    match tokio::time::timeout(Duration::from_secs(60), decision).await {
        Ok(Ok(result)) => result.map_err(String::from),
        Ok(Err(_)) => Err("Client disconnected during approval".into()),
        Err(_) => Err("Client approval timed out".into()),
    }
}

async fn write(writer: &mut (impl AsyncWrite + Unpin), message: &Value) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn run(socket: tokio::io::DuplexStream) -> anyhow::Result<()> {
    struct Disconnect;
    impl Drop for Disconnect {
        fn drop(&mut self) {
            PENDING.lock().unwrap().take();
        }
    }
    let _disconnect = Disconnect;
    let (read, mut writer) = tokio::io::split(socket);
    let mut server = BufReader::new(read).lines();
    let mut host = BufReader::new(tokio::io::stdin()).lines();
    let mut output = tokio::io::stdout();
    let (sender, mut prompts) = mpsc::channel(1);
    let mut init = None;
    loop {
        tokio::select! {
            line = host.next_line() => {
                let Some(line) = line? else { break };
                if line.trim().is_empty() { continue; }
                let mut msg: Value = match serde_json::from_str(&line) {
                    Ok(message) => message,
                    Err(_) => {
                        write(&mut output, &json!({"jsonrpc":"2.0","id":null,
                            "error":{"code":-32700,"message":"Parse error"}})).await?;
                        continue;
                    }
                };
                if msg.get("method").is_none() {
                    let mut p = PENDING.lock().unwrap();
                    if p.as_ref().is_some_and(|v| msg["id"].as_str() == Some(&v.0)) {
                        let accepted = match (msg.get("error"), msg["result"]["action"].as_str(), msg["result"].get("content")) {
                            (Some(_), _, _) => Err("Client returned an approval protocol error"),
                            (None, Some("accept"), None) => Ok(()),
                            (None, Some("accept"), Some(Value::Object(fields))) if fields.is_empty() => Ok(()),
                            (None, Some("decline"), _) => Err("Client declined approval"),
                            (None, Some("cancel"), _) => Err("Client cancelled approval"),
                            _ => Err("Client returned an invalid approval response"),
                        };
                        let _ = p.take().unwrap().1.send(accepted);
                        continue;
                    }
                }
                if msg["method"] == "initialize" && init.is_none() {
                    let version = msg["params"]["protocolVersion"].clone();
                    let elicit = &msg["params"]["capabilities"]["elicitation"];
                    if matches!(version.as_str(), Some("2025-06-18" | "2025-11-25"))
                        && elicit.as_object().is_some_and(|v| v.is_empty() || v.contains_key("form")) {
                        init = Some((msg["id"].clone(), version));
                        msg["params"]["protocolVersion"] = json!("2024-11-05");
                    }
                }
                write(&mut writer, &msg).await?;
            }
            line = server.next_line() => {
                let Some(line) = line? else { break };
                let mut msg: Value = serde_json::from_str(&line)?;
                if let Some((id, version)) = &init {
                    if msg["id"] == *id && msg["result"].get("protocolVersion").is_some() {
                        msg["result"]["protocolVersion"] = version.clone();
                        let _ = HOST.set(sender.clone());
                    }
                }
                write(&mut output, &msg).await?;
            }
            Some(msg) = prompts.recv() => write(&mut output, &msg).await?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{approval_message, spend_summary};
    use crate::policy::PolicyCharge;
    use serde_json::json;

    fn headline(name: &str, details: serde_json::Value) -> String {
        approval_message(name, &details).lines().next().unwrap().to_string()
    }

    fn charge(method: &str, recipient: &str, amount: u64) -> PolicyCharge {
        PolicyCharge { method: method.into(), recipient: Some(recipient.into()), amount }
    }

    #[test]
    fn automatic_approval_names_each_operation_on_the_first_line() {
        let line = headline("authorize_auto_session", json!({"operations": ["claim_all", "private_transfer"], "maxSessionTotal": 25}));
        assert!(line.contains("claim_all, private_transfer"));
        assert!(line.contains("25 Nano"));
    }

    #[test]
    fn every_operation_has_an_english_headline() {
        for name in ["claim_faucet", "transfer", "private_transfer", "transfer_batch", "withdraw", "deposit", "claim_all",
            "private_claim", "claim_deposit", "retry_deposit_delivery", "claim_batch", "create_wallet", "mint_agent_account",
            "psyup_deploy", "call_contract", "x402_fetch", "authorize_auto_session", "issue_session", "select_wallet",
            "resume_policy", "update_policy"] {
            let line = headline(name, json!({"network": "testnet", "userId": 7, "mode": "load"}));
            assert!(line.is_ascii(), "{name}: {line}");
            assert!(!line.starts_with(name), "{name} needs a readable label: {line}");
        }
    }

    #[test]
    fn the_stated_effect_is_on_the_first_line() {
        let line = headline("update_policy", json!({"policy_id": "p1",
            "effect": "WIDENS: removes the allow-list of 2 approved recipient(s), letting it pay anyone"}));
        assert!(line.starts_with("Change wallet policy"), "{line}");
        assert!(line.contains("removes the allow-list of 2 approved recipient(s)"), "{line}");
    }

    #[test]
    fn a_batch_is_summarised_by_count_charge_and_recipients() {
        let legs = [charge("claim", crate::SELF_RECIPIENT, 0), charge("transfer", "7", 1_000_000_000),
            charge("transfer", "8", 2_500_000_000), charge("withdraw", "0xabc", 500_000_000)];
        assert_eq!(spend_summary(&legs).unwrap(),
            "3 payments, policy charge 4 PSY, to Psy-00000007, Psy-00000008, 0xabc");
    }

    #[test]
    fn a_long_batch_names_the_first_recipients_and_counts_the_rest() {
        let legs: Vec<_> = (1..=6).map(|id| charge("transfer", &id.to_string(), 1_500_000_000)).collect();
        assert_eq!(spend_summary(&legs).unwrap(),
            "6 payments, policy charge 9 PSY, to Psy-00000001, Psy-00000002, Psy-00000003 and 3 more");
    }

    #[test]
    fn inbound_only_operations_have_no_spend_summary() {
        assert_eq!(spend_summary(&[charge("claim", crate::SELF_RECIPIENT, 0)]), None);
    }

    #[test]
    fn a_policy_edit_says_whether_it_widens_and_what_it_removes() {
        use super::policy_update_effect;
        assert_eq!(policy_update_effect(None, &[]), "no limit is widened");
        assert_eq!(policy_update_effect(Some("raises the daily cap from 1 PSY to 9 PSY"), &[]),
            "WIDENS: raises the daily cap from 1 PSY to 9 PSY");
        assert_eq!(policy_update_effect(None, &["perMonth".into(), "allowedRecipients".into()]),
            "WIDENS: removes limits perMonth, allowedRecipients");
        assert_eq!(policy_update_effect(Some("raises the daily cap from 1 PSY to 9 PSY"), &["totalBudget".into()]),
            "WIDENS: raises the daily cap from 1 PSY to 9 PSY; removes limits totalBudget");
    }

    #[test]
    fn a_contract_call_names_the_contract_and_method() {
        let line = headline("call_contract", json!({"contract_id": 12, "method_name": "mint", "network": "testnet", "userId": 7}));
        assert!(line.contains("contract 12") && line.contains("method \"mint\""), "{line}");
    }

    #[test]
    fn wallet_creation_states_the_limits_it_grants() {
        let line = headline("create_wallet", json!({"mode": "generate", "perTransaction": 5_000_000_000u64, "perDay": 50_000_000_000u64}));
        assert!(line.contains("5 PSY per payment") && line.contains("50 PSY per day"), "{line}");
        assert!(line.contains("no 30-day cap") && line.contains("no lifetime cap") && line.contains("any recipient"), "{line}");
        let line = headline("create_wallet", json!({"mode": "load", "perTransaction": 5_000_000_000u64, "perDay": 50_000_000_000u64,
            "perMonth": 100_000_000_000u64, "totalBudget": 200_000_000_000u64, "allowed_recipients": ["7", "8"]}));
        assert!(line.contains("100 PSY per 30 days") && line.contains("200 PSY lifetime") && line.contains("2 allowed recipient(s)"), "{line}");
        assert!(line.contains("an existing policy for this wallet is kept"), "{line}");
    }
}
