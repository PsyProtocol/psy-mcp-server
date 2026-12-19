use super::*;
use crate::wallet_network;

/// How long one faucet claim may take, from connecting to the last byte of
/// the reply. A claim can take much longer than an ordinary read.
const FAUCET_TIMEOUT: Duration = Duration::from_secs(120);

/// Largest faucet reply accepted; a real one is a few hundred bytes.
const MAX_FAUCET_RESPONSE_BYTES: usize = 1024 * 1024;

/// POST one JSON-RPC request to the faucet and return its JSON reply.
///
/// The URL can be chosen by the agent and only that URL's host passed the
/// outbound guard, so a redirect is reported as an error and never followed.
async fn post_faucet(url: &str, body: &serde_json::Value, timeout: Duration) -> Result<serde_json::Value, String> {
    let client = crate::services_http::client().map_err(|e| format!("{e:#}"))?;
    let resp = client.post(url).json(body).timeout(timeout).send().await.map_err(|e| {
        if e.is_timeout() {
            format!("faucet at {url} did not answer within {}s", timeout.as_secs_f32())
        } else {
            format!("faucet service unreachable at {url}: {e:#}")
        }
    })?;
    if resp.status().is_redirection() {
        return Err(format!(
            "faucet at {url} answered HTTP {} (a redirect), which is not followed; pass the final faucet URL",
            resp.status().as_u16()
        ));
    }
    crate::services_http::read_json_capped(resp, MAX_FAUCET_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("faucet at {url} sent no usable reply: {e:#}"))
}

#[tool_router(router = private_tools_router, vis = "pub(crate)")]
impl PsyWalletServer {
    #[tool(
        description = "Fund this wallet from the network's faucet service. Asks the hosted faucet to send test PSY to the loaded user; the grant then arrives as a claimable, so follow with claim_all from the returned operator id. Read-only on the agent's side — it spends nothing and needs no session."
    )]
    async fn claim_faucet(&self, Parameters(a): Parameters<FaucetArgs>) -> Result<CallToolResult, McpError> {
        let state = &self.state;
        let network = wallet_network!(state.wallet, a.network.as_deref());
        let user = match state.wallet.current_user(&network).await {
            Some(u) => u,
            None => return err_json("no wallet loaded — call create_wallet first".to_string(), json!({ "gate": "wallet" })),
        };
        let url = match resolve_agent_url(a.faucet_url.as_deref(), || network_faucet_url(&state.wallet, &network)) {
            Ok(u) => u,
            Err(e) => return err_json(e, json!({ "gate": "url" })),
        };
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "psy_claim_faucet",
            "params": [{ "recipient_user_id": user.user_id }],
        });
        let parsed = match post_faucet(&url, &body, FAUCET_TIMEOUT).await {
            Ok(v) => v,
            Err(e) => return err_json(e, json!({ "gate": "faucet" })),
        };
        if let Some(err) = parsed.get("error") {
            return err_json(format!("faucet refused: {err}"), json!({ "gate": "faucet" }));
        }
        let result = parsed.get("result").cloned().unwrap_or(json!({}));
        // The grant lands as a claimable from the operator, not as balance —
        // surface the operator id so the caller knows what to claim_all from.
        ok_json(json!({
            "status": "ok",
            "recipientUserId": user.user_id,
            "operatorUserId": result.get("operator_user_id"),
            "amount": result.get("amount"),
            "txHash": result.get("tx_hash"),
            "alreadySubmitted": result.get("already_submitted"),
            "next": "The grant arrives as a claimable — call claim_all with sender_user_ids=[operatorUserId] once it settles.",
        }))
    }

    #[tool(
        description = "Send a private transfer to a shielded address: settles on chain, proves the note's inclusion, and delivers the gift-wrapped note to the recipient over Nostr so they can claim it. Requires the recipient's npub — without delivery the funds are debited but unclaimable. Set dry_run=true to derive the note and inspect the exact call without settling."
    )]
    async fn private_transfer(&self, Parameters(a): Parameters<PrivateTransferArgs>) -> Result<CallToolResult, McpError> {
        let state = &self.state;
        let network = wallet_network!(state.wallet, a.network.as_deref());
        if let Some(user) = state.wallet.current_user(&network).await {
            self.policy.lock().unwrap().set_current_wallet(network.as_str(), user.user_id);
        }
        // Policy gate below the model (this spends, so gate at the amount).
        let Some(charge) = nano_equivalent(&a.token, a.amount_nano) else {
            return err_json(
                format!("unknown token {}: refusing to guess its scale for the policy gate", a.token),
                json!({ "gate": "args" }),
            );
        };
        if a.amount_nano == 0 {
            // A zero note can never be claimed and would fail in-circuit.
            return err_json("a private transfer of 0 is a no-op — pass a positive amount", json!({ "gate": "args" }));
        }
        let auth = match self
            .authorize_wallet(&network, &a.session, &a.to_shielded_address, charge, "private_transfer")
            .await
        {
            Ok(auth) => auth,
            Err(e) => return err_json(format!("policy denied: {e:#}"), json!({ "gate": "policy" })),
        };
        let Some(contract) = contract_for(&a.token) else {
            // Refund: the authorization above already committed the spend, and
            // nothing moved. Every sibling does this (transfer, transfer_batch,
            // withdraw); this branch was the one that did not, so an agent
            // looping private_transfer with a bogus token drained the daily,
            // 30-day and lifetime budgets without sending anything — and left a
            // spend-log row that read as a completed payment.
            self.policy.lock().unwrap().refund(&auth, charge);
            return err_json(format!("unknown token {}", a.token), json!({ "gate": "args" }));
        };

        if a.dry_run {
            // A dry run spends nothing — the authorization above proved the
            // policy WOULD allow it; give the headroom straight back.
            self.policy.lock().unwrap().refund(&auth, charge);
            return match state
                .wallet
                .prepare_private_transfer(&network, &a.to_shielded_address, a.amount_nano, contract)
                .await
            {
                Ok(p) => ok_json(json!({
                    "dryRun": true, "submitted": false,
                    "toShielded": a.to_shielded_address, "amount": a.amount_nano, "token": a.token,
                    "noteCommitment": p.note_commitment, "callInputs": p.call_inputs,
                })),
                Err(e) => err_json(format!("prepare failed: {e:#}"), json!({ "gate": "prepare" })),
            };
        }

        // The relay must follow the NETWORK, not a hardcoded staging default:
        // a note delivered to the wrong network's relay is unclaimable. An
        // explicit `relay` argument still wins (it goes through the same
        // SSRF guard); otherwise use only the network's configured relay.
        let relays = match a.relay.as_deref() {
            Some(explicit) => match guard_outbound_url(explicit) {
                Ok(()) => vec![explicit.to_string()],
                Err(e) => {
                    self.policy.lock().unwrap().refund(&auth, charge);
                    return err_json(e, json!({ "gate": "url" }));
                }
            },
            None => {
                match state.wallet.nostr_relay(&network) {
                    Some(configured) => vec![configured],
                    None => {
                        self.policy.lock().unwrap().refund(&auth, charge);
                        return err_json(
                            format!("network `{network}` has no non-empty `nostr_relay_url` in config.json"),
                            json!({ "gate": "config", "field": "nostr_relay_url" }),
                        );
                    }
                }
            }
        };
        if nostr::PublicKey::parse(&a.recipient_npub).is_err() {
            self.policy.lock().unwrap().refund(&auth, charge);
            return err_json("invalid recipient npub / hex pubkey", json!({"gate":"args","submitted":false}));
        }
        // Prepare, persist the recovery material, and only THEN settle. A note
        // that settles but is not delivered is debited-and-unclaimable, and
        // the secrets that recover it must already be on the owner's disk —
        // never in a tool result (the agent can read those) and never only in
        // the model's context (which gets compacted away).
        let prepared = match state
            .wallet
            .prepare_private_transfer(&network, &a.to_shielded_address, a.amount_nano, contract)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                self.policy.lock().unwrap().refund(&auth, charge);
                return err_json(format!("prepare failed: {e:#}"), json!({ "gate": "prepare" }));
            }
        };
        let dir = crate::keystore::keystore_dir();
        let mut recovery = crate::wallet::PrivateNoteRecovery {
            network: Some(network.as_str().to_string()),
            note_secret: prepared.note_secret,
            nullifier_secret: prepared.nullifier_secret,
            note_commitment: prepared.note_commitment,
            recipient_shielded_hex: a.to_shielded_address.clone(),
            recipient_npub: a.recipient_npub.clone(),
            amount_nano: a.amount_nano,
            contract_id: contract,
            tx_hash: None,
            checkpoint_id: None,
            note_proof_json: None,
            delivered: false,
        };
        let recovery_path = match recovery.persist(&dir) {
            Ok(p) => p,
            Err(e) => {
                self.policy.lock().unwrap().refund(&auth, charge);
                return err_json(
                    format!("refusing to transfer: the recovery material could not be persisted ({e:#})"),
                    json!({ "gate": "persist" }),
                );
            }
        };
        tracing::info!("private-note recovery material persisted at {} (owner-side)", recovery_path.display());
        let settlement = match auth.user_id {
            Some(user_id) => {
                state
                    .wallet
                    .settle_private_transfer_for(&network, user_id, prepared, NOTE_ROOT_SLOT, |leaf_hash| {
                        recovery.tx_hash = Some(leaf_hash.to_owned());
                        recovery.persist(&dir).map(|_| ())
                    })
                    .await
            }
            None => Err(anyhow::anyhow!("authorization did not bind a wallet identity")),
        };
        let settled = match settlement {
            Ok(s) => s,
            Err(e) => return private_transfer_failure(e, &mut recovery, &dir, &mut self.policy.lock().unwrap(), &auth, charge),
        };
        recovery.checkpoint_id = Some(settled.checkpoint_id);
        recovery.note_proof_json = Some(settled.note_proof_json.clone());
        let _ = recovery.persist(&dir);

        // The current wallet protocol requires a signed proof event paired with
        // an encrypted secrets event under one backup_id. A relay ACK alone is
        // not delivery unless both events were accepted.
        let normalized_note_proof = match crate::wallet::normalize_private_note_proof_envelope(&settled.note_proof_json, contract) {
            Ok(proof) => proof,
            Err(e) => {
                return err_json(
                    format!("settled on chain but the proof packet could not be normalized for wallet delivery: {e:#}"),
                    json!({ "gate": "deliver", "submitted": true, "txHash": settled.leaf_hash,
                        "note": "Do NOT call private_transfer again. Re-deliver the saved recovery record after fixing the proof packet." }),
                );
            }
        };
        recovery.note_proof_json = Some(normalized_note_proof.clone());
        let _ = recovery.persist(&dir);
        let events = match crate::nostr_delivery::build_private_transfer_events(
            &a.recipient_npub,
            a.amount_nano,
            contract,
            &settled.leaf_hash,
            &recovery.note_commitment,
            &normalized_note_proof,
            &recovery.nullifier_secret,
            &recovery.note_secret,
            &settled.prepared.owner,
            &settled.nullifier_hash,
        ) {
            Ok(w) => w,
            Err(e) => {
                return err_json(
                    format!("settled on chain but the note could not be wrapped for delivery: {e:#}"),
                    json!({ "gate": "deliver", "submitted": true, "txHash": settled.leaf_hash,
                        "note": "The funds are debited and the recovery material is safe on the server host (owner-side; path in the server log). Do NOT call private_transfer again: that would submit and debit a second payment. Re-deliver this saved recovery record instead." }),
                )
            }
        };

        let mut failures = Vec::new();
        for relay in &relays {
            match crate::nostr_delivery::publish_events(relay, &events).await {
                Ok(event_ids) => {
                    recovery.delivered = true;
                    let _ = recovery.persist(&dir);
                    return ok_json(json!({
                        "status": "ok", "submitted": true, "delivered": true,
                        "toShielded": a.to_shielded_address, "amount": a.amount_nano, "token": a.token,
                        "txHash": settled.leaf_hash, "checkpointId": settled.checkpoint_id,
                        "nostrEventIds": event_ids, "chunks": events.len(), "relay": relay,
                        "relayAttempts": failures.len() + 1,
                        "note": "Settled and delivered. The recipient can now claim it.",
                    }));
                }
                Err(e) => failures.push(format!("{relay}: {e:#}")),
            }
        }
        err_json(
            format!(
                "settled on chain but Nostr delivery failed on all relays: {}. The recipient cannot claim until the note reaches them.",
                failures.join("; ")
            ),
            json!({ "gate": "deliver", "submitted": true, "txHash": settled.leaf_hash,
                    "relays": relays,
                    "note": "The funds are debited and the recovery material is safe on the server host (owner-side; path in the server log)." }),
        )
    }
}


fn private_transfer_failure(
    error: anyhow::Error, recovery: &mut wallet::PrivateNoteRecovery, dir: &std::path::Path,
    policy: &mut PolicyEngine, auth: &policy::Authorization, charge: u64,
) -> Result<CallToolResult, McpError> {
    if let Some(hash) = &recovery.tx_hash {
        return err_json(format!("private transfer submitted; proof or recovery update failed: {error:#}"),
            json!({"gate":"settlement","submitted":true,"txHash":hash,"note":"Recover the existing note. Do not send again."}));
    }
    if let Some(submission) = error.downcast_ref::<psy_prover::session::EndCapSubmissionError>() {
        recovery.tx_hash = Some(submission.end_user_leaf_hash.to_string());
        if let Err(e) = recovery.persist(dir) {
            tracing::warn!("could not save the uncertain private transfer hash: {e:#}");
        }
        return err_json(format!("private transfer submission outcome is unknown: {error:#}"),
            json!({"gate":"execute","submitted":"unknown","txHash":recovery.tx_hash,"note":"Check inclusion before retrying."}));
    }
    policy.refund(auth, charge);
    err_json(format!("private transfer failed: {error:#}"), json!({"gate":"execute","submitted":false}))
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1::tests::{rpc_ok, spawn_json_rpc_fixture};
    use std::sync::atomic::Ordering;

    /// A listener that reads each request head and then runs `answer` on the
    /// connection. Returns its base URL.
    fn spawn_raw_http(answer: impl Fn(std::net::TcpStream) + Send + 'static) -> String {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
        let url = format!("http://{}", listener.local_addr().unwrap());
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
                answer(stream);
            }
        });
        url
    }

    fn faucet_request() -> serde_json::Value {
        json!({ "jsonrpc": "2.0", "id": 1, "method": "psy_claim_faucet", "params": [{ "recipient_user_id": 7 }] })
    }

    #[tokio::test]
    async fn a_faucet_reply_is_returned_as_json() {
        let (url, calls) = spawn_json_rpc_fixture(|_| rpc_ok(json!({ "operator_user_id": 3 })));
        let reply = post_faucet(&url, &faucet_request(), Duration::from_secs(5)).await.unwrap();
        assert_eq!(reply["result"]["operator_user_id"], 3);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_faucet_redirect_is_an_error_and_is_not_followed() {
        use std::io::Write;
        // Only the first host passed the outbound guard; the redirect target
        // stands in for an internal service.
        let (internal, internal_calls) = spawn_json_rpc_fixture(|_| rpc_ok(json!({ "operator_user_id": 3 })));
        let redirector = spawn_raw_http(move |mut stream| {
            let _ = stream.write_all(
                format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {internal}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        });
        let err = post_faucet(&redirector, &faucet_request(), Duration::from_secs(5))
            .await
            .expect_err("a redirect must be refused");
        assert!(err.contains("307") && err.contains("redirect"), "{err}");
        assert_eq!(internal_calls.load(Ordering::SeqCst), 0, "the redirect target must not be contacted");
    }

    #[tokio::test]
    async fn an_oversized_faucet_reply_is_refused() {
        let (url, _) = spawn_json_rpc_fixture(|_| rpc_ok(json!("f".repeat(MAX_FAUCET_RESPONSE_BYTES))));
        let Err(err) = post_faucet(&url, &faucet_request(), Duration::from_secs(5)).await else {
            panic!("an over-limit reply must be refused");
        };
        assert!(err.contains("byte limit"), "{err}");
    }

    #[tokio::test]
    async fn a_faucet_that_never_answers_times_out() {
        // Holds each connection open without answering, far longer than the
        // limit under test.
        let silent = spawn_raw_http(|stream| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(3));
                drop(stream);
            });
        });
        let started = Instant::now();
        let err = post_faucet(&silent, &faucet_request(), Duration::from_millis(200))
            .await
            .expect_err("a silent faucet must not hold the call");
        assert!(started.elapsed() < Duration::from_secs(2), "returned after {:?}", started.elapsed());
        assert!(err.contains("did not answer"), "{err}");
    }

    #[test]
    fn private_transfer_failure_preserves_submitted_and_uncertain_charges() {
        let dir = tempfile::tempdir().unwrap();
        for submitted in [json!(false), json!("unknown"), json!(true)] {
            let mut policy = PolicyEngine::new();
            policy.set_current_wallet("localhost", 42);
            let policy_id = policy.create_policy("test", Limits { per_transaction: 75, per_day: 75,
                per_month: None, total_budget: None }, None, vec!["private_transfer".into()]);
            policy.authorize_auto_session(&AuthorizeAutoSessionArgs { network: "localhost".into(), user_id: 42,
                policy_id, operations: Some(vec!["private_transfer".into()]), ttl_minutes: 1, max_session_total: 75 }).unwrap();
            let session = policy.auto_session_for("private_transfer").unwrap().session;
            let auth = policy.authorize(&session, "recipient", 75, "private_transfer").unwrap();
            let mut recovery = wallet::PrivateNoteRecovery {
                network: Some("localhost".into()), note_secret: [0; 4], nullifier_secret: [0; 4],
                note_commitment: [0; 4], recipient_shielded_hex: String::new(), recipient_npub: String::new(),
                amount_nano: 75, contract_id: CONTRACT_PSY, tx_hash: None, checkpoint_id: None,
                note_proof_json: None, delivered: false,
            };
            let error = if submitted == "unknown" {
                psy_prover::session::EndCapSubmissionError { end_user_leaf_hash: Default::default(),
                    contract_slot_updates: vec![], source: anyhow::anyhow!("lost response") }.into()
            } else if submitted == true {
                recovery.tx_hash = Some("submitted-leaf".into());
                anyhow::anyhow!("checkpoint proof unavailable")
            } else {
                anyhow::anyhow!("failed before submit")
            };
            let result = private_transfer_failure(error, &mut recovery, dir.path(), &mut policy, &auth, 75).unwrap();
            let body: serde_json::Value = serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
            assert_eq!(body["submitted"], submitted);
            let spent = if submitted == false { 0 } else { 75 };
            assert_eq!(policy.budget(&session).unwrap().spent_total, spent);
            assert_eq!(policy.auto_session_status()["spent"], spent);
            if submitted != false { assert!(body["txHash"].is_string()); }
        }
    }

    async fn relay_preflight_refunds(relay: Option<&str>, configured: &str, gate: &str) {
        let wallet = crate::wallet::private_transfer_fixture::wallet(configured);
        let mut policy = PolicyEngine::new();
        policy.set_current_wallet("relay-test", 42);
        let policy_id = policy.create_policy("relay-test", policy::Limits {
            per_transaction: 1_000,
            per_day: 1_000,
            per_month: Some(2_000),
            total_budget: Some(3_000),
        }, None, vec!["private_transfer".to_string()]);
        let (session, _) = policy.issue_session(&policy_id, 60, Some(100)).unwrap();
        // Keep a real prior authorization: a failed request must refund only
        // its own row, never erase another payment's counters or log status.
        let prior = policy.authorize_for("relay-test", Some(42), &session, "prior-recipient", 25, "private_transfer").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let server = PsyWalletServer {
            state: Arc::new(ServerState { wallet }),
            consumed_payments: Arc::new(x402_state::ConsumedPayments::load(dir.path())),
            policy: Arc::new(std::sync::Mutex::new(policy)),
            pending_transactions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            tool_router: PsyWalletServer::private_tools_router(),
        };
        for attempt in 1..=2 {
            let result = server.private_transfer(Parameters(PrivateTransferArgs {
                network: Some("relay-test".to_string()),
                session: session.clone(),
                to_shielded_address: "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
                recipient_npub: "unused-before-settlement".to_string(),
                amount_nano: 75,
                token: "PSY".to_string(),
                relay: relay.map(str::to_string),
                dry_run: false,
            })).await.unwrap();
            assert_eq!(result.is_error, Some(true));
            let body: serde_json::Value = serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
            assert_eq!(body["gate"], gate, "must reach the relay preflight after authorization");
            if gate == "config" {
                assert_eq!(body["field"], "nostr_relay_url");
            }
            let mut policy = server.policy.lock().unwrap();
            let budget = policy.budget(&session).unwrap();
            assert_eq!((budget.spent_today, budget.spent_this_month, budget.spent_total), (25, 25, 25));
            assert_eq!((budget.remaining_day, budget.remaining_month, budget.remaining_total), (975, Some(1_975), Some(2_975)));
            let log = policy.spend_log(10, Some(&policy_id));
            assert_eq!(log.len(), attempt + 1, "each failed attempt must retain its authorization row");
            for record in &log {
                assert_eq!(record.refunded, !prior.spend_ids.contains(&record.id));
            }
            assert_eq!(log[0].amount_nano, 75);
            assert_eq!(log[0].method, "private_transfer");
            assert_eq!(log[0].network.as_deref(), Some("relay-test"));
        }
        // The policy caps still allow this amount even if the session leaked;
        // succeeding proves that both failed requests restored the session cap.
        let mut policy = server.policy.lock().unwrap();
        let next = policy.authorize_for("relay-test", Some(42), &session, "next-recipient", 75, "private_transfer").unwrap();
        assert!(policy.authorize_for("relay-test", Some(42), &session, "next-recipient", 1, "private_transfer").is_err());
        assert!(!policy.spend_log(1, Some(&policy_id))[0].refunded);
        policy.refund(&next, 75);
        assert_eq!(policy.budget(&session).unwrap().spent_total, 25);
    }

    #[tokio::test]
    async fn private_transfer_invalid_relay_refunds_policy_and_session() {
        for relay in ["not a url", "http://127.0.0.1:1337", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"] {
            relay_preflight_refunds(Some(relay), "wss://1.1.1.1", "url").await;
        }
    }

    #[tokio::test]
    async fn private_transfer_empty_configured_relay_refunds_policy_and_session() {
        for configured in ["", "   "] {
            relay_preflight_refunds(None, configured, "config").await;
        }
    }
}
