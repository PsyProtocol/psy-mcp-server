//! Decode a manual operation with the execution handler's argument type before asking the owner.
use super::*;
use anyhow::{ensure, Result};
use serde_json::{from_value, Value};

use policy::PolicyCharge;

impl PolicyCharge {
    fn wallet(method: &str, amount: u64) -> Self {
        Self { method: method.into(), recipient: Some(SELF_RECIPIENT.into()), amount }
    }

    fn payment(method: &str, recipient: String, token: &str, amount: u64) -> Result<Self> {
        ensure!(amount > 0, "payment amount must be positive");
        let amount = nano_equivalent(token, amount).ok_or_else(|| anyhow::anyhow!("unsupported token or amount"))?;
        Ok(Self { method: method.into(), recipient: Some(recipient), amount })
    }
}

fn withdrawal(recipient: String, token: &str, amount: u64, index: u64, address: Option<&str>, nonce: Option<&str>) -> Result<PolicyCharge> {
    u32::try_from(index).map_err(|_| anyhow::anyhow!("destination chain index exceeds u32"))?;
    wallet::evm_addr_to_u32x8_be(&recipient)?;
    if let Some(address) = address { wallet::evm_addr_to_u32x8_be(address)?; }
    if let Some(nonce) = nonce { wallet::parse_withdraw_nonce(nonce)?; }
    PolicyCharge::payment("withdraw", recipient, token, amount)
}

/// Validate URLs without contacting the host during prepare. Execution checks DNS at use time.
fn validate_url(raw: &str, schemes: &[&str]) -> Result<()> {
    let url = reqwest::Url::parse(raw)?;
    ensure!(schemes.contains(&url.scheme()), "unsupported URL scheme");
    let host = url.host_str().ok_or_else(|| anyhow::anyhow!("missing URL host"))?;
    if host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
        guard_outbound_url(raw).map_err(anyhow::Error::msg)?;
    } else if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") || host.trim_end_matches('.').ends_with(".localhost") {
        ensure!(std::env::var("PSY_MCP_X402_ALLOW_PRIVATE").as_deref() == Ok("1"), "private host is disabled");
    }
    Ok(())
}

type Validate = fn(Value) -> Result<Vec<PolicyCharge>>;

pub(super) fn validator(operation: &str) -> Option<Validate> {
    Some(match operation {
        "create_wallet" => |v| {
            let a: CreateWalletArgs = from_value(v)?;
            ensure!(matches!(a.mode.as_str(), "load" | "generate"), "mode must be load or generate");
            ensure!(a.mode != "load" || a.key_file.is_some() || a.private_key_env.is_some(), "load requires key_file or private_key_env");
            ensure!(!a.name.trim().is_empty() && a.name.chars().count() <= 64 && !a.name.chars().any(char::is_control),
                "name must be 1 to 64 characters and contain no control characters");
            ensure!(a.sign_type.is_none() || a.fingerprint.is_none(), "pass sign_type or fingerprint, not both");
            ensure!(a.key_file.is_none() || (a.sign_type.is_none() && a.fingerprint.is_none()), "key_file already records its fingerprint");
            Ok(vec![])
        },
        "mint_agent_account" => |v| {
            let a: MintAgentAccountArgs = from_value(v)?;
            agent_account::parse_capability_requests(&a.capabilities)?;
            Ok(vec![])
        },
        "claim_faucet" => |v| { from_value::<FaucetArgs>(v)?; Ok(vec![]) },
        "psyup_deploy" => |v| {
            from_value::<PsyupDeployArgs>(v)?;
            Ok(vec![PolicyCharge::wallet("deploy_contract", CONTRACT_POLICY_CHARGE_NANO)])
        },
        "call_contract" => |v| {
            let a: CallContractArgs = from_value(v)?;
            ensure!(!is_token_contract(a.contract_id), "use a token transfer for this contract");
            Ok(vec![PolicyCharge::wallet(&contract_call_method(a.contract_id), CONTRACT_POLICY_CHARGE_NANO)])
        },
        "transfer" => |v| {
            let a: TransferArgs = from_value(v)?;
            Ok(vec![PolicyCharge::payment("transfer", a.to_user_id.to_string(), &a.token, a.amount_nano)?])
        },
        "private_transfer" => |v| {
            let a: PrivateTransferArgs = from_value(v)?;
            wallet::parse_shield_elements_hex_pub(a.to_shielded_address.trim().trim_start_matches("0x").trim_start_matches("0X"))?;
            if !a.dry_run {
                nostr::PublicKey::parse(&a.recipient_npub)?;
                if let Some(relay) = &a.relay { validate_url(relay, &["ws", "wss"])?; }
            }
            Ok(vec![PolicyCharge::payment("private_transfer", a.to_shielded_address, &a.token, a.amount_nano)?])
        },
        "withdraw" => |v| {
            let a: WithdrawArgs = from_value(v)?;
            Ok(vec![withdrawal(a.l1_recipient, &a.token, a.amount_nano, a.dest_chain_index, a.l1_token_address.as_deref(), a.nonce.as_deref())?])
        },
        "deposit" => |v| {
            let a: DepositArgs = from_value(v)?;
            Ok(vec![PolicyCharge::payment("deposit", SELF_RECIPIENT.into(), &a.token, a.amount_base_units)?])
        },
        "transfer_batch" => |v| {
            let a: TransferBatchArgs = from_value(v)?;
            ensure!((1..=policy::MAX_BATCH_PAYMENTS).contains(&a.payments.len()), "invalid batch payment count");
            a.payments.into_iter().map(|p| PolicyCharge::payment("transfer", p.to_user_id.to_string(), &a.token, p.amount_nano)).collect()
        },
        "claim_batch" => |v| {
            let a: ClaimBatchArgs = from_value(v)?;
            // One approval must not spend through an open-ended list of legs.
            ensure!(a.transfers.len() + a.withdraws.len() <= policy::MAX_BATCH_PAYMENTS,
                "a batch carries at most {} payments (transfers plus withdrawals)", policy::MAX_BATCH_PAYMENTS);
            let mut legs = Vec::new();
            if !a.public_claims.is_empty() { legs.push(PolicyCharge::wallet("claim", 0)); }
            if !a.backup_paths.is_empty() || !a.deposit_indices.is_empty() || !a.deposit_refs.is_empty() {
                legs.push(PolicyCharge::wallet("claim_deposit", 0));
            }
            if !a.private_notes.is_empty() || a.drain_private { legs.push(PolicyCharge::wallet("private_claim", 0)); }
            for p in a.transfers {
                legs.push(PolicyCharge::payment("transfer", p.to_user_id.to_string(), &p.token, p.amount_nano)?);
            }
            for p in a.withdraws {
                legs.push(withdrawal(p.l1_recipient, &p.token, p.amount_nano, p.dest_chain_index, p.l1_token_address.as_deref(), p.nonce.as_deref())?);
            }
            ensure!(!legs.is_empty(), "nothing to claim");
            Ok(legs)
        },
        "claim_all" => |v| {
            let a: ClaimAllArgs = from_value(v)?;
            ensure!(contract_for(&a.token).is_some(), "unknown claim token");
            ensure!(!a.sender_user_ids.is_empty(), "supply at least one sender");
            Ok(vec![PolicyCharge::wallet("claim", 0)])
        },
        "claim_deposit" => |v| {
            let a: ClaimDepositArgs = from_value(v)?;
            ensure!(a.backup_path.is_some() || a.deposit_index.is_some(), "supply backup_path or deposit_index");
            Ok(vec![PolicyCharge::wallet("claim_deposit", 0)])
        },
        "retry_deposit_delivery" => |v| {
            let a: RetryDepositDeliveryArgs = from_value(v)?;
            ensure!(a.backup_path.is_some() || a.deposit_index.is_some(), "supply backup_path or deposit_index");
            Ok(vec![PolicyCharge::wallet("retry_deposit_delivery", 0)])
        },
        "private_claim" => |v| {
            let a: PrivateClaimArgs = from_value(v)?;
            ensure!(contract_for(&a.token).is_some(), "unknown claim token");
            if let Some(note) = a.note { wallet::IncomingPrivateNote::parse(&note)?; }
            Ok(vec![PolicyCharge::wallet("private_claim", 0)])
        },
        "x402_fetch" => |v| {
            let a: X402FetchArgs = from_value(v)?;
            validate_url(&a.url, &["http", "https"])?;
            // The seller supplies the recipient and price after issuing its challenge.
            Ok(vec![PolicyCharge { method: "x402_fetch".into(), recipient: None, amount: 0 }])
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mixed_batch_carries_at_most_the_batch_payment_limit() {
        let transfer = |id: u64| serde_json::json!({"to_user_id": id, "amount": 1, "token": "PSY"});
        let batch = |count: u64| serde_json::json!({"session": "", "transfers": (1..=count).map(transfer).collect::<Vec<_>>()});
        let validate = validator("claim_batch").unwrap();
        assert_eq!(validate(batch(policy::MAX_BATCH_PAYMENTS as u64)).unwrap().len(), policy::MAX_BATCH_PAYMENTS);
        let refused = validate(batch(policy::MAX_BATCH_PAYMENTS as u64 + 1)).map(|legs| legs.len()).unwrap_err().to_string();
        assert!(refused.contains("at most"), "{refused}");
    }

    #[test]
    fn valid_manual_arguments_decode_for_every_transaction() {
        let address = "0x1111111111111111111111111111111111111111";
        for (op, args) in [
            ("create_wallet", json!({})), ("mint_agent_account", json!({"capabilities":["0:claim"]})),
            ("claim_faucet", json!({})), ("psyup_deploy", json!({"session":"","project":"sample"})),
            ("call_contract", json!({"session":"","contract_id":42,"method_name":"main"})),
            ("transfer", json!({"session":"","to_user_id":42,"amount":1})),
            ("private_transfer", json!({"session":"","amount":1,"to_shielded_address":"00".repeat(32),
                "recipient_npub":nostr::Keys::generate().public_key().to_hex()})),
            ("withdraw", json!({"session":"","amount":1,"l1_recipient":address})),
            ("deposit", json!({"session":"","amount_base_units":1})),
            ("transfer_batch", json!({"session":"","payments":[{"amount":1,"to_user_id":42}]})),
            ("claim_batch", json!({"session":"","public_claims":[{"sender_user_id":42}]})),
            ("claim_all", json!({"session":"","sender_user_ids":[42]})),
            ("claim_deposit", json!({"session":"","deposit_index":0})),
            ("retry_deposit_delivery", json!({"session":"","deposit_index":0})),
            ("private_claim", json!({"session":""})),
            ("x402_fetch", json!({"session":"","url":"https://seller.example/pay"})),
        ] {
            if let Err(e) = validator(op).unwrap()(args) { panic!("{op}: {e:#}"); }
        }
    }

    /// A preview that is refused must show up in the owner's blocked list;
    /// otherwise prepare answers "is this recipient allowed?" unobserved.
    #[test]
    fn a_refused_preview_is_recorded_as_a_blocked_attempt() {
        let mut engine = PolicyEngine::new();
        engine.set_current_wallet("localhost", 42);
        let policy = engine.create_policy("test",
            Limits { per_transaction: 5_000, per_day: 10_000, per_month: None, total_budget: None },
            Some(vec!["7".into()]), vec!["transfer".into()]);
        let legs = |to: u64| validator("transfer").unwrap()(json!({"session":"", "to_user_id": to, "amount": 1})).unwrap();

        assert!(engine.transaction_policy("localhost", 42, &legs(7), None, None).is_ok());
        assert!(engine.denied_log(10, None).is_empty(), "an allowed preview records nothing");

        assert!(engine.transaction_policy("localhost", 42, &legs(8), None, None).is_err());
        let blocked = engine.denied_log(10, None);
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].policy_id, policy);
        assert_eq!(blocked[0].recipient, "8");
        assert_eq!(blocked[0].method, "transfer");
        assert!(blocked[0].reason.contains("allowlist"), "{}", blocked[0].reason);

        assert!(engine.transaction_policy("localhost", 42, &legs(9), Some(&policy), None).is_err());
        assert_eq!(engine.denied_log(10, None).len(), 2, "a refusal by the named policy is recorded too");
    }

    /// One policy refusing is not a refusal when another permits the payment.
    #[test]
    fn a_preview_another_policy_permits_records_nothing() {
        let mut engine = PolicyEngine::new();
        engine.set_current_wallet("localhost", 42);
        let create = |engine: &mut PolicyEngine, recipient: &str| engine.create_policy("test",
            Limits { per_transaction: 5_000, per_day: 10_000, per_month: None, total_budget: None },
            Some(vec![recipient.into()]), vec!["transfer".into()]);
        create(&mut engine, "8");
        let eligible = create(&mut engine, "7");
        let legs = validator("transfer").unwrap()(json!({"session":"", "to_user_id": 7, "amount": 1})).unwrap();
        assert_eq!(engine.transaction_policy("localhost", 42, &legs, None, None).unwrap(), eligible);
        assert!(engine.denied_log(10, None).is_empty());
    }

    #[test]
    fn preview_selects_the_policy_that_can_pay_the_entire_batch() {
        let mut engine = PolicyEngine::new();
        engine.set_current_wallet("localhost", 42);
        let create = |engine: &mut PolicyEngine, recipient: &str, day| engine.create_policy("test",
            Limits { per_transaction: 5_000, per_day: day, per_month: None, total_budget: None },
            Some(vec![recipient.into()]), vec!["transfer".into()]);
        let other = create(&mut engine, "8", 10_000);
        create(&mut engine, "7", 5_000);
        let eligible = create(&mut engine, "7", 10_000);
        let legs = validator("transfer_batch").unwrap()(json!({"session":"", "token":"USDT",
            "payments":[{"to_user_id":7,"amount":4},{"to_user_id":7,"amount":3}]})).unwrap();
        let select = |engine: &mut PolicyEngine, id, token| engine.transaction_policy("localhost", 42, &legs, id, token);
        assert_eq!(select(&mut engine, None, None).unwrap(), eligible);
        assert!(select(&mut engine, Some(&other), None).is_err());
        create(&mut engine, "7", 8_000);
        assert!(select(&mut engine, None, None).is_err());
        assert_eq!(select(&mut engine, Some(&eligible), None).unwrap(), eligible);
        let (session, _) = engine.issue_session(&eligible, 1, Some(6_999)).unwrap();
        assert!(select(&mut engine, None, Some(&session)).is_err());
        assert!(select(&mut engine, None, Some("invalid")).is_err());
        assert_eq!(engine.budget(&session).unwrap().spent_total, 0);
    }
}
