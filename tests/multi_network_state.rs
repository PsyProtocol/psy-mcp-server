//! Multi-network state must never collide even when chain-local identifiers
//! (user id, deposit index, or note commitment) are identical.

#[allow(dead_code, unused_imports)]
#[path = "../src/agent_account.rs"]
mod agent_account;
#[allow(dead_code, unused_imports)]
#[path = "../src/keystore.rs"]
mod keystore;
#[allow(dead_code, unused_imports)]
#[path = "../src/l1.rs"]
mod l1;
#[allow(dead_code, unused_imports)]
#[path = "../src/network.rs"]
mod network;
#[allow(dead_code, unused_imports)]
#[path = "../src/policy.rs"]
mod policy;
#[allow(dead_code, unused_imports)]
#[path = "../src/services_http.rs"]
mod services_http;
#[allow(dead_code, unused_imports)]
#[path = "../src/wallet.rs"]
mod wallet;

use policy::{Limits, PolicyEngine};

fn temp_root() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("psy-mcp-multi-network-{}", rand::random::<u64>()))
}

#[test]
fn identical_claim_ids_are_persisted_in_different_network_subtrees() {
    let root = temp_root();
    let make_deposit = |network: &str| wallet::DepositNote {
        network: Some(network.to_string()),
        note_secret: [1, 2, 3, 4],
        nullifier_secret: [5, 6, 7, 8],
        shield_address_hex: "0000000000000001:0000000000000002:0000000000000003:0000000000000004".into(),
        l1_token_address: "0x0000000000000000000000000000000000000001".into(),
        l2_token_contract_id: 0,
        amount_base_units: 10,
        source_chain_index: 1,
        expected_deposit_index: 42,
        index_confirmed: true,
        l1_tx_hash: None,
        claimed: false,
        claim_end_cap: None,
        delivered: false,
        deposit_proof_json: None,
        nostr_event_ids: Vec::new(),
    };

    let a = make_deposit("network-a").persist(&root).unwrap();
    let b = make_deposit("network-b").persist(&root).unwrap();
    assert_ne!(a, b);
    assert!(a.ends_with("networks/network-a/deposits/1/deposit-42.json"));
    assert!(b.ends_with("networks/network-b/deposits/1/deposit-42.json"));

    let commitment = [9, 10, 11, 12];
    let note_a = wallet::PrivateNoteRecovery::path_in(&root, "network-a", &commitment).unwrap();
    let note_b = wallet::PrivateNoteRecovery::path_in(&root, "network-b", &commitment).unwrap();
    assert_ne!(note_a, note_b);
    assert!(note_a.starts_with(root.join("networks/network-a/private-notes")));
    assert!(note_b.starts_with(root.join("networks/network-b/private-notes")));

    let _ = std::fs::remove_dir_all(root);
}

fn unconfirmed_deposit(note_secret: [u64; 4]) -> wallet::DepositNote {
    wallet::DepositNote {
        network: Some("network-a".to_string()),
        note_secret,
        nullifier_secret: [5, 6, 7, 8],
        shield_address_hex: "0000000000000001:0000000000000002:0000000000000003:0000000000000004".into(),
        l1_token_address: "0x0000000000000000000000000000000000000001".into(),
        l2_token_contract_id: 0,
        amount_base_units: 10,
        source_chain_index: 0,
        expected_deposit_index: 42,
        index_confirmed: false,
        l1_tx_hash: None,
        claimed: false,
        claim_end_cap: None,
        delivered: false,
        deposit_proof_json: None,
        nostr_event_ids: Vec::new(),
    }
}

#[test]
fn deposits_that_guessed_the_same_index_keep_separate_secrets() {
    let root = temp_root();
    let first = unconfirmed_deposit([1, 2, 3, 4]);
    let second = unconfirmed_deposit([1, 2, 3, 9]);
    let first_pending = first.persist(&root).unwrap();
    let second_pending = second.persist(&root).unwrap();
    assert_ne!(first_pending, second_pending, "the guessed index must not name the file");
    assert!(first_pending.file_name().unwrap().to_str().unwrap().starts_with("pending-"));

    // Each receipt names a different real index; both notes survive.
    let mut first = first;
    first.index_confirmed = true;
    first.expected_deposit_index = 43;
    let first_final = first.persist(&root).unwrap();
    assert!(first_final.ends_with("networks/network-a/deposits/0/deposit-43.json"));
    assert!(!first_pending.exists(), "the pending copy is removed once the index is confirmed");
    assert!(second_pending.exists());

    // Re-persisting the same note is allowed.
    first.delivered = true;
    assert_eq!(first.persist(&root).unwrap(), first_final);

    // The old pending path still leads to the confirmed note.
    let (followed, followed_path) = wallet::DepositNote::load_following(&first_pending).unwrap();
    assert_eq!(followed_path, first_final);
    assert!(followed.delivered);

    // A confirmed index held by an older note (a reset chain) moves the older
    // note aside instead of overwriting or wedging.
    let mut second = second;
    second.index_confirmed = true;
    second.expected_deposit_index = 43;
    let second_final = second.persist(&root).unwrap();
    assert_eq!(second_final, first_final);
    assert_eq!(wallet::DepositNote::load(&second_final).unwrap().note_secret, [1, 2, 3, 9]);
    let aside: Vec<_> = std::fs::read_dir(first_final.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_str().unwrap().contains(".superseded-"))
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(wallet::DepositNote::load(&aside[0]).unwrap().note_secret, [1, 2, 3, 4]);
    assert!(!second_pending.exists());

    // Two pending notes can never share a file.
    let mut clash = unconfirmed_deposit([7, 7, 7, 7]);
    let clash_path = clash.persist(&root).unwrap();
    clash.note_secret = [8, 8, 8, 8];
    std::fs::copy(&clash_path, clash.storage_path(&root).unwrap()).unwrap();
    assert!(clash.persist(&root).is_err());

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn notes_written_before_index_confirmation_keep_their_location() {
    let json = r#"{"network":"network-a","note_secret":[1,2,3,4],"nullifier_secret":[5,6,7,8],
        "shield_address_hex":"0000000000000001:0000000000000002:0000000000000003:0000000000000004",
        "l1_token_address":"0x0000000000000000000000000000000000000001","l2_token_contract_id":0,
        "amount_base_units":10,"source_chain_index":0,"expected_deposit_index":42,"l1_tx_hash":"0x1",
        "claimed":false}"#;
    let note: wallet::DepositNote = serde_json::from_str(json).unwrap();
    assert!(note.index_confirmed);
    let root = temp_root();
    assert!(note.persist(&root).unwrap().ends_with("deposits/0/deposit-42.json"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn spend_and_denied_logs_retain_their_network() {
    let limits = Limits {
        per_transaction: 100,
        per_day: 100,
        per_month: None,
        total_budget: None,
    };
    let mut engine = PolicyEngine::new();

    engine.set_current_wallet("network-a", 7);
    let policy_a = engine.create_policy("a", limits.clone(), None, vec!["transfer".into()]);
    let (token_a, _) = engine.issue_session(&policy_a, 60, None).unwrap();
    engine.authorize(&token_a, "8", 1, "transfer").unwrap();

    engine.set_current_wallet("network-b", 7);
    let policy_b = engine.create_policy("b", limits, None, vec!["transfer".into()]);
    let (token_b, _) = engine.issue_session(&policy_b, 60, None).unwrap();
    engine.authorize(&token_b, "8", 1, "transfer").unwrap();
    let _ = engine.authorize(&token_b, "8", 101, "transfer");

    let spends = engine.spend_log(10, None);
    // Logs are returned newest first.
    assert_eq!(
        spends.iter().map(|r| r.network.as_deref()).collect::<Vec<_>>(),
        vec![Some("network-b"), Some("network-a")]
    );
    let denied = engine.denied_log(10, None);
    assert_eq!(denied.last().and_then(|r| r.network.as_deref()), Some("network-b"));
}

#[test]
fn wallet_backup_discovery_finds_all_root_wallet_files() {
    let root = temp_root();
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("wallet-testnet-a.json"), "{}").unwrap();
    std::fs::write(root.join("wallet-testnet-b.json"), "{}").unwrap();
    std::fs::write(root.join("policies.json"), "{}").unwrap();
    std::fs::write(root.join("nested/wallet-mainnet-c.json"), "{}").unwrap();

    let found = keystore::discover_key_files_in(&root).unwrap();
    let names = found
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["wallet-testnet-a.json", "wallet-testnet-b.json"]);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn active_wallets_survive_restart_and_are_partitioned_by_network() {
    let root = temp_root();
    keystore::persist_active_wallet_in(&root, "network-a", "pk-a").unwrap();
    keystore::persist_active_wallet_in(&root, "network-b", "pk-b").unwrap();

    let restored = keystore::load_active_wallets_in(&root).unwrap();
    assert_eq!(restored.get("network-a").map(String::as_str), Some("pk-a"));
    assert_eq!(restored.get("network-b").map(String::as_str), Some("pk-b"));

    keystore::persist_active_wallet_in(&root, "network-a", "pk-a-2").unwrap();
    let restored = keystore::load_active_wallets_in(&root).unwrap();
    assert_eq!(restored.get("network-a").map(String::as_str), Some("pk-a-2"));
    assert_eq!(restored.get("network-b").map(String::as_str), Some("pk-b"));

    std::fs::remove_dir_all(root).unwrap();
}
