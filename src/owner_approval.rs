//! Host form approvals for privileged stdio calls. rmcp 0.2 handles the tools protocol.
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

type Decision = (String, oneshot::Sender<Result<(), &'static str>>);
static HOST: OnceLock<mpsc::Sender<Value>> = OnceLock::new();
static PENDING: Mutex<Option<Decision>> = Mutex::new(None);

/// Put the decision on the first line for hosts that collapse multiline messages.
fn approval_message(name: &str, details: &Value) -> String {
    let operation = match name {
        "claim_faucet" => "领取测试 PSY（水龙头）",
        "transfer" => "公开转账",
        "private_transfer" => "私密转账",
        "transfer_batch" => "批量转账",
        "withdraw" => "提现到 L1",
        "deposit" => "从 L1 存入",
        "claim_all" => "领取待收款项",
        "private_claim" => "领取私密款项",
        "claim_deposit" => "领取存款",
        "retry_deposit_delivery" => "重试存款投递",
        "claim_batch" => "执行批量交易",
        "create_wallet" if details["mode"] == "load" => "导入钱包",
        "create_wallet" => "创建钱包",
        "mint_agent_account" => "创建代理账户",
        "psyup_deploy" => "部署合约",
        "call_contract" => "调用合约",
        "x402_fetch" => "访问付费资源",
        "authorize_auto_session" => "开启自动授权",
        "issue_session" => "签发钱包会话",
        "select_wallet" => "选择钱包",
        "resume_policy" => "恢复钱包策略",
        "update_policy" => "修改钱包策略",
        _ => name,
    };
    let mut parts = vec![operation.to_owned()];
    if matches!(name, "private_transfer" | "x402_fetch") && details["dry_run"] == true {
        parts.push("仅预览".to_owned());
    }
    match name {
        "authorize_auto_session" | "issue_session" => {
            if let Some(operations) = details["operations"].as_array() {
                let names: Vec<_> = operations.iter().filter_map(Value::as_str).collect();
                parts.push(names.join("、"));
            }
            if let Some(ttl) = details.get("ttl_minutes") {
                parts.push(format!("{ttl} 分钟"));
            }
            if let Some(cap) = details.get("maxSessionTotal") {
                parts.push(format!("上限 {cap} Nano"));
            }
        }
        "select_wallet" => {
            if let Some(user) = details.get("user") {
                parts.push(format!("目标 {user}"));
            }
        }
        "x402_fetch" => {
            if let Some(url) = details.get("url") {
                parts.push(format!("{url}"));
            }
        }
        "transfer_batch" => {
            if let Some(payments) = details["payments"].as_array() {
                parts.push(format!("{} 笔", payments.len()));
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
                parts.push(format!("→ Psy-{to:08}"));
            }
        }
        "withdraw" | "private_transfer" => {
            let key = if name == "withdraw" { "l1_recipient" } else { "to_shielded_address" };
            if let Some(to) = details[key].as_str() {
                parts.push(format!("→ {}", json!(to)));
            }
        }
        _ => {}
    }
    let network_key = if name == "x402_fetch" { "psy_network" } else { "network" };
    let transaction = super::is_transaction_tool(name);
    if let Some(network) = details[network_key].as_str().filter(|_| transaction || matches!(name, "select_wallet" | "authorize_auto_session")) {
        parts.push(format!("网络 {}", json!(network)));
    }
    let wallet = if name == "authorize_auto_session" { &details["user_id"] } else { &details["userId"] };
    if let Some(user) = wallet.as_u64().filter(|_| transaction || name == "authorize_auto_session") {
        parts.push(format!("钱包 Psy-{user:08}"));
    }
    format!("{}\n{details}", parts.join(" · "))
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
    #[test]
    fn automatic_approval_names_each_operation_on_the_first_line() {
        let details = serde_json::json!({"operations": ["claim_all", "private_transfer"], "maxSessionTotal": 25});
        let message = super::approval_message("authorize_auto_session", &details);
        let headline = message.lines().next().unwrap();
        assert!(headline.contains("claim_all、private_transfer"));
        assert!(headline.contains("25 Nano"));
    }
}
