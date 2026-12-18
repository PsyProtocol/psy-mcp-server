use super::*;
use crate::wallet_network;

/// Most of a seller's answer this server reads. A 402 challenge is a small
/// JSON document and a served body is shown truncated, so nothing needs more.
const MAX_SELLER_BODY_BYTES: usize = 1024 * 1024;

#[tool_router(router = x402_tools_router, vis = "pub(crate)")]
impl PsyWalletServer {
    #[tool(
        description = "Fetch a paywalled URL, paying for it if asked. Requests the resource; on HTTP 402 it reads the challenge, pays the demanded amount on Psy (policy-gated like any other spend), and retries with the X-PAYMENT proof. Set dry_run=true to see what would be paid without paying. This is the whole x402 loop in one call."
    )]
    async fn x402_fetch(&self, Parameters(a): Parameters<X402FetchArgs>) -> Result<CallToolResult, McpError> {
        let state = &self.state;
        let network = wallet_network!(state.wallet, a.psy_network.as_deref());
        if let Some(user) = state.wallet.current_user(&network).await {
            self.policy.lock().unwrap().set_current_wallet(network.as_str(), user.user_id);
        }
        // Gate the SESSION before the network, at amount 0 — the same shape the
        // claim tools use so a paused policy freezes all activity.
        //
        // The session used to be validated only at the payment step, far below.
        // Everything above it therefore ran for a REVOKED or EXPIRED session and
        // for a PAUSED policy: the URL was fetched, a non-402 response body was
        // returned straight into model context, and the whole dry_run branch
        // answered normally. So Pause and Revoke — the owner's two stop
        // controls — did not stop the agent using the wallet as a fetcher, and
        // the SSRF guard only bounds WHICH host, not whether the agent is still
        // allowed to act at all.
        //
        // Gating here also means a dry_run needs a live session, which is
        // correct: it is an agent capability, not a public endpoint.
        if let Err(e) = self.check_wallet_can_act(&network, &a.session, "x402_fetch").await {
            return err_json(format!("policy denied: {e:#}"), json!({ "gate": "policy", "paid": false }));
        }
        if let Err(e) = guard_outbound_url(&a.url) {
            return err_json(e, json!({ "gate": "url" }));
        }
        // Parse once: the allowlist check and both requests use this value, so
        // the host that is authorized is the host that is contacted.
        let url: reqwest::Url = match a.url.parse() {
            Ok(url) => url,
            Err(e) => return err_json(format!("bad URL {}: {e}", a.url), json!({ "gate": "url" })),
        };
        // The shared client: no redirects, and a bound on the connection and
        // on the whole exchange, so a seller cannot hold the call open.
        let client = match crate::services_http::client() {
            Ok(c) => c,
            Err(e) => return err_json(format!("http client: {e}"), json!({ "gate": "fetch" })),
        };

        // A receipt from an earlier paid call: present it and never pay again.
        if let Some(receipt) = a.x_payment.as_deref() {
            if let Err(e) = crate::x402::PaymentPayload::from_header(receipt) {
                return err_json(format!("x_payment is not a payment receipt: {e:#}"), json!({ "gate": "args", "paid": false }));
            }
            return match client.get(url.clone()).header("X-PAYMENT", receipt).send().await {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let settled = r.headers().get("x-payment-response").and_then(|v| v.to_str().ok()).map(String::from);
                    let body = crate::services_http::read_text_prefix(r, MAX_SELLER_BODY_BYTES).await;
                    receipt_retry_response(status, &body, settled, receipt)
                }
                Err(e) => err_json(
                    format!("could not reach {}: {e}. No new payment was made; the receipt is still usable.", a.url),
                    json!({ "gate": "fetch", "paid": false, "xPayment": receipt }),
                ),
            };
        }

        let first = match client.get(url.clone()).send().await {
            Ok(r) => r,
            Err(e) => return err_json(format!("could not reach {}: {e}", a.url), json!({ "gate": "fetch" })),
        };
        if first.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            let status = first.status().as_u16();
            let body = crate::services_http::read_text_prefix(first, MAX_SELLER_BODY_BYTES).await;
            return ok_json(json!({
                "status": "ok", "paid": false, "httpStatus": status,
                "body": truncate(&body), "note": "No payment was requested.",
            }));
        }

        let challenge_raw = crate::services_http::read_text_prefix(first, MAX_SELLER_BODY_BYTES).await;
        let challenge: crate::x402::PaymentRequired = match serde_json::from_str(&challenge_raw) {
            Ok(c) => c,
            Err(e) => {
                return err_json(
                    format!("the server asked for payment but its 402 body could not be read: {e}"),
                    json!({ "gate": "challenge", "body": truncate(&challenge_raw) }),
                )
            }
        };
        let x402_network = a.network.clone().unwrap_or_else(|| default_x402_network(&network));
        let req = match crate::x402::select_requirement(&challenge.accepts, &x402_network) {
            Ok(r) => r,
            Err(e) => return err_json(format!("{e:#}"), json!({ "gate": "challenge" })),
        };
        let (amount, recipient) = match (req.amount(), req.recipient_user_id()) {
            (Ok(a2), Ok(r2)) => (a2, r2),
            (Err(e), _) | (_, Err(e)) => return err_json(format!("unusable 402 challenge: {e:#}"), json!({ "gate": "challenge" })),
        };
        let token = req.token_symbol();
        let Some(contract) = contract_for(&token) else {
            return err_json(
                format!("the 402 challenge names an unknown asset {token} — refusing to guess its scale"),
                json!({ "gate": "challenge" }),
            );
        };

        // Never pay more than the caller sanctioned, even if policy would allow
        // it: an agent that follows links can be led to an expensive resource.
        if let Some(cap) = a.max_amount_nano {
            if amount > cap {
                return err_json(
                    format!("the resource costs {amount} but max_amount_nano was {cap} — not paying"),
                    json!({ "gate": "budget", "required": amount, "cap": cap }),
                );
            }
        }
        if a.dry_run {
            return ok_json(json!({
                "status": "ok", "paid": false, "dryRun": true,
                "wouldPayNano": amount, "toUserId": recipient, "token": token,
                "resource": req.resource, "description": req.description,
            }));
        }

        // The asset here is named by the REMOTE SERVER's 402 body, so without
        // normalizing, the counterparty picks the unit the owner's caps are
        // enforced in: a challenge saying asset "USDT" would get a thousand
        // times the owner's per-payment limit. contract_for already refused
        // unknown assets for the same reason; this refuses unknown SCALES.
        let Some(charge) = nano_equivalent(&token, amount) else {
            return err_json(
                format!("the 402 challenge names asset {token}, whose scale is unknown — refusing to charge it against caps written in Nano"),
                json!({ "gate": "challenge" }),
            );
        };
        if a.max_policy_charge_nano.is_some_and(|max| charge > max) {
            return err_json("Payment exceeds the approved policy charge", json!({"gate": "budget", "paid": false}));
        }
        // Same gate as a direct transfer — this is the point of the wallet.
        // An x402 payee has two names an owner might have allowlisted: the user
        // id its challenge demands payment to, and the host that demanded it.
        // Both come from THIS response, so either one identifies this seller.
        let auth = match self
            .authorize_wallet_aliases(&network, &a.session, &[&recipient.to_string(), url.as_str()], charge, "x402_fetch")
            .await
        {
            Ok(auth) => auth,
            Err(e) => {
                return err_json(
                    format!("policy denied: {e:#}"),
                    json!({ "gate": "policy", "required": amount, "toUserId": recipient }),
                )
            }
        };
        let transfer = match auth.user_id {
            Some(user_id) => state.wallet.transfer_for(&network, user_id, recipient, amount, contract).await,
            None => Err(anyhow::anyhow!("authorization did not bind a wallet identity")),
        };
        let tx_hash = match transfer {
            Ok(h) => h,
            Err(e) => {
                return crate::claims_tools::spend_failure(
                    "payment", &e, &mut self.policy.lock().unwrap(), [(&auth, charge)], json!({ "paid": false }),
                )
            }
        };
        let payer = state.wallet.current_user(&network).await.map(|u| u.user_id).unwrap_or(0);
        let payload = crate::x402::PaymentPayload::new(
            &x402_network,
            crate::x402::PsyPaymentProof {
                tx_hash: tx_hash.clone(),
                payer_user_id: payer,
                recipient_user_id: recipient,
                amount_nano: amount,
                contract_id: contract,
                resource: req.resource.clone(),
            },
        );
        let header = match payload.to_header() {
            Ok(h) => h,
            Err(e) => {
                return err_json(
                    format!("paid {amount} (tx {tx_hash}) but could not build the X-PAYMENT header: {e:#}"),
                    json!({ "gate": "header", "paid": true, "txHash": tx_hash }),
                )
            }
        };

        // Paid but not yet served: report the receipt either way so the caller
        // can retry by hand rather than pay twice.
        let retry = client.get(url.clone()).header("X-PAYMENT", &header).send().await;
        match retry {
            Ok(r) => {
                let status = r.status().as_u16();
                let settled = r.headers().get("x-payment-response").and_then(|v| v.to_str().ok()).map(String::from);
                let body = crate::services_http::read_text_prefix(r, MAX_SELLER_BODY_BYTES).await;
                paid_response(status, &body, settled, &header,
                    json!({ "amount": amount, "toUserId": recipient, "token": token, "txHash": tx_hash }))
            }
            Err(e) => err_json(
                format!("paid {amount} (tx {tx_hash}) but the retry failed: {e}. Call x402_fetch again with x_payment set to the xPayment value below — do not pay again."),
                json!({ "gate": "retry", "paid": true, "txHash": tx_hash, "xPayment": header }),
            ),
        }
    }

    #[tool(
        description = "Verify an X-PAYMENT header someone sent you, for an agent that SELLS access. Checks the claimed payment against the chain via psy-services — that it exists, went to you, is in the asset you price in (`expectedAsset`, required) and covers the price (`expectedAmount`, required) — so a resource server can settle without running a prover."
    )]
    async fn x402_verify(&self, Parameters(a): Parameters<X402VerifyArgs>) -> Result<CallToolResult, McpError> {
        let state = &self.state;
        let network = wallet_network!(state.wallet, a.psy_network.as_deref());
        let payload = match crate::x402::PaymentPayload::from_header(&a.x_payment) {
            Ok(p) => p,
            Err(e) => return err_json(format!("{e:#}"), json!({ "gate": "decode", "valid": false })),
        };
        let proof = &payload.payload;

        // Fail CLOSED on the recipient check: with no wallet loaded there is
        // no "you" for the payment to have been made to, and skipping the
        // check would validate any payment between any two strangers.
        let me = match state.wallet.current_user(&network).await.map(|u| u.user_id) {
            Some(me) => me,
            None => {
                return err_json(
                    "no wallet is loaded, so there is no recipient to verify against — load the selling wallet first",
                    json!({ "gate": "recipient", "valid": false }),
                )
            }
        };
        let Some(contract) = expected_asset_contract(&a.expected_asset) else {
            return err_json(
                format!("unknown expectedAsset `{}` (use PSY, USDT or a token contract id)", a.expected_asset),
                json!({ "gate": "args", "valid": false }),
            );
        };
        let price = a.expected_amount_nano;
        if let Err((gate, reason)) = check_payment_claim(proof, me, price, contract) {
            return err_json(reason, json!({ "gate": gate, "valid": false, "paid": proof.amount_nano, "required": price,
                "paidContractId": proof.contract_id, "requiredContractId": contract }));
        }

        // The claim is only worth what the chain says: look the payer's activity
        // up and find this transaction. A payment settles seconds before the
        // indexer ingests it, so a fresh receipt is not proof of fraud — poll
        // briefly (bounded) before refusing, or every honest just-paid caller
        // gets bounced back into paying twice.
        let base = match resolve_agent_url(a.services_url.as_deref(), || network_services_url(&state.wallet, &network)) {
            Ok(u) => u,
            Err(e) => return err_json(e, json!({ "gate": "url" })),
        };
        let url = format!(
            "{}/api/v1/get/user/activity?user_id={}&limit=100",
            base.trim_end_matches('/'),
            proof.payer_user_id
        );
        let wait_secs = a.settlement_wait_seconds.unwrap_or(90).min(600);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
        let matched = loop {
            let body = match crate::services_http::get_json(&url).await {
                Ok(body) => body,
                Err(e) => return err_json(format!("indexer request failed: {e:#}"), json!({ "gate": "indexer", "valid": false })),
            };
            let items = body
                .get("data")
                .and_then(|d| d.get("items"))
                .and_then(|i| i.as_array())
                .cloned()
                .unwrap_or_default();
            // The hash a payer holds is the end-user-leaf-hash its wallet
            // returned; the indexer records the endcap CONTENT hash — they
            // never match for a fresh payment. Exact hash match is accepted
            // when it happens, but the chain-truth match is the FIELDS: a
            // settled transfer from this payer to this recipient covering the
            // amount. Newest first, so a fresh payment cannot be satisfied by
            // an ancient one at a different price by accident.
            let hash_match = items
                .iter()
                .find(|it| it.get("tx_hash").and_then(|h| h.as_str()) == Some(proof.tx_hash.as_str()))
                .cloned();
            // A field match can refer to an older payment with the same payer,
            // recipient and amount. Only stop polling when that row is fresh;
            // otherwise wait for the just-submitted payment to be indexed.
            let latest = state.wallet.latest_checkpoint(&network).await.ok();
            let max_age = a.max_age_checkpoints.unwrap_or(240);
            let field_match = items
                .iter()
                .find(|it| {
                    settled_row_pays(it, proof, contract)
                        && check_payment_age(it.get("checkpoint_id").and_then(|c| c.as_u64()), latest, max_age).is_ok()
                })
                .cloned();
            let matched = hash_match.or(field_match);
            if matched.is_some() || std::time::Instant::now() >= deadline {
                break matched;
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        };
        match matched.as_ref() {
            Some(it) => {
                let onchain_amount = it.get("amount").and_then(|a2| a2.as_str()).and_then(|s| s.parse::<u64>().ok());
                // Trust the chain over the header: a payload can claim anything.
                if !settled_row_pays(it, proof, contract) {
                    return err_json(
                        "the transaction exists but does not match the claimed payer, recipient, asset or amount".to_string(),
                        json!({ "gate": "mismatch", "valid": false, "onchain": it }),
                    );
                }
                // An old settled payment is a receipt, not money offered now:
                // bound how far back a claim may reach, so one historic payment
                // cannot be replayed against future resources indefinitely.
                let max_age = a.max_age_checkpoints.unwrap_or(240);
                // FAIL CLOSED. This was `if let (Some(paid_at), Ok(latest))`
                // with no else, so a row without a checkpoint_id, or an
                // unreachable coordinator, silently SKIPPED the age gate — and
                // an arbitrarily old settled payment was then accepted as
                // payment for a resource served now. A verifier that cannot
                // establish how old a payment is has not verified it.
                let paid_at = it.get("checkpoint_id").and_then(|c| c.as_u64());
                let latest = state.wallet.latest_checkpoint(&network).await.ok();
                if let Err(reason) = check_payment_age(paid_at, latest, max_age) {
                    return err_json(
                        format!("not accepting this payment: {reason}. A payment whose age cannot be established is not payment for a resource served now."),
                        json!({ "gate": "stale", "valid": false,
                                "paidAtCheckpoint": paid_at, "latestCheckpoint": latest,
                                "retryable": latest.is_none() }));
                }
                // Consume the on-chain row: the FIRST verification of a payment
                // wins; the same settled transfer must not unlock a second
                // resource. Keyed by the indexer's own tx hash (unique per
                // settled endcap), not the header's claim.
                // FAIL CLOSED here too. This was `if let Some(row_hash)` with no
                // else, and the row does NOT have to carry a tx_hash: the normal
                // match is the FIELD match above (the comment there notes the
                // hashes "never match for a fresh payment"). A matched row
                // without one was therefore never consumed, and could unlock an
                // unlimited number of resources.
                //
                // Without a unique row identity there is no way to enforce
                // one-use, so refuse. A verifier that cannot account for a
                // payment must not hand over the goods.
                let row_hash = match payment_consume_key(it.get("tx_hash").and_then(|h| h.as_str())) {
                    Ok(k) => k,
                    Err(reason) => return err_json(
                        format!("not accepting this payment: {reason}. One payment must unlock at most one resource, and that cannot be enforced without a unique identity for it."),
                        json!({ "gate": "replay", "valid": false })),
                };
                let consume_key = format!("{}:{row_hash}", network.as_str());
                let consumed = match self.consumed_payments.consume(consume_key) {
                    Ok(consumed) => consumed,
                    Err(e) => {
                        return err_json(
                            format!("could not durably record payment consumption: {e:#}"),
                            json!({ "gate": "replay", "valid": false, "retryable": true }),
                        )
                    }
                };
                if !consumed {
                    return err_json(
                        "this settled payment was already used to unlock a resource — a replay, not a new payment",
                        json!({ "gate": "replay", "valid": false }),
                    );
                }
                ok_json(json!({
                    "status": "ok", "valid": true,
                    "txHash": proof.tx_hash, "payerUserId": proof.payer_user_id,
                    "recipientUserId": proof.recipient_user_id,
                    "amount": onchain_amount, "checkpointId": it.get("checkpoint_id"),
                    "contractId": contract,
                    "resource": proof.resource,
                }))
            }
            None => err_json(
                format!(
                    "no settled transaction {} found for Psy-{:08} — it may still be settling, or the claim is false",
                    proof.tx_hash, proof.payer_user_id
                ),
                json!({ "gate": "unsettled", "valid": false }),
            ),
        }
    }
}

/// The tool result once the payment has been made and the seller answered.
/// Only a 2xx answer is a served resource. Any other status is an error that
/// carries the receipt, so the caller retries with it and does not pay twice.
fn paid_response(
    status: u16,
    body: &str,
    payment_response: Option<String>,
    x_payment: &str,
    mut paid: serde_json::Value,
) -> Result<CallToolResult, McpError> {
    paid["paid"] = json!(true);
    paid["httpStatus"] = json!(status);
    paid["paymentResponse"] = json!(payment_response);
    paid["body"] = json!(truncate(body));
    if (200..300).contains(&status) {
        return ok_json(paid);
    }
    paid["gate"] = json!("served");
    paid["xPayment"] = json!(x_payment);
    err_json(
        format!("paid, but the seller answered HTTP {status}. Call x402_fetch again with x_payment set to the xPayment value below; do not pay again."),
        paid,
    )
}

/// The tool result for a request that presented an earlier receipt. Nothing
/// is paid on this path, whatever the seller answers.
fn receipt_retry_response(status: u16, body: &str, payment_response: Option<String>, x_payment: &str) -> Result<CallToolResult, McpError> {
    let mut result = json!({
        "paid": false, "receiptReused": true, "httpStatus": status,
        "paymentResponse": payment_response, "body": truncate(body),
    });
    if (200..300).contains(&status) {
        return ok_json(result);
    }
    result["gate"] = json!("served");
    result["xPayment"] = json!(x_payment);
    err_json(
        format!("the seller answered HTTP {status} to the receipt. No new payment was made; retry later with the same receipt."),
        result,
    )
}

#[cfg(test)]
mod paid_response_tests {
    use super::*;

    fn out(result: Result<CallToolResult, McpError>) -> (bool, serde_json::Value) {
        let result = result.unwrap();
        let body = serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
        (result.is_error == Some(true), body)
    }

    fn paid() -> serde_json::Value {
        json!({ "amount": 5, "toUserId": 9, "token": "PSY", "txHash": "aa" })
    }

    #[test]
    fn a_served_resource_is_a_success() {
        let (is_error, body) = out(paid_response(200, "content", Some("settled".into()), "HEADER", paid()));
        assert!(!is_error);
        assert_eq!(body["paid"], true);
        assert_eq!(body["httpStatus"], 200);
        assert_eq!(body["body"], "content");
        assert_eq!(body["paymentResponse"], "settled");
        assert_eq!(body["txHash"], "aa");
    }

    #[test]
    fn a_receipt_can_be_presented_again() {
        let args: X402FetchArgs =
            serde_json::from_value(json!({ "session": "s", "url": "https://seller.example/r", "x_payment": "HEADER" })).unwrap();
        assert_eq!(args.x_payment.as_deref(), Some("HEADER"));
    }

    #[test]
    fn a_retry_with_a_receipt_pays_nothing_and_reports_what_the_seller_said() {
        let (is_error, body) = out(receipt_retry_response(200, "content", Some("settled".into()), "HEADER"));
        assert!(!is_error);
        assert_eq!(body["paid"], false);
        assert_eq!(body["receiptReused"], true);
        assert_eq!(body["body"], "content");

        let (is_error, body) = out(receipt_retry_response(402, "pay", None, "HEADER"));
        assert!(is_error, "a seller that still wants payment did not serve the resource");
        assert_eq!(body["gate"], "served");
        assert_eq!(body["paid"], false);
        assert_eq!(body["xPayment"], "HEADER");
        assert!(body["error"].as_str().unwrap().contains("No new payment was made"), "{body}");
    }

    /// The money has moved. A seller that then answers 500, or 402 again
    /// because its indexer has not caught up, must leave the caller able to
    /// retry with the same receipt instead of paying a second time.
    #[test]
    fn a_refusal_after_payment_returns_the_receipt_to_retry_with() {
        for status in [402u16, 404, 500, 503] {
            let (is_error, body) = out(paid_response(status, "try later", None, "HEADER", paid()));
            assert!(is_error, "{status} after payment is not a success");
            assert_eq!(body["gate"], "served");
            assert_eq!(body["paid"], true);
            assert_eq!(body["httpStatus"], status);
            assert_eq!(body["xPayment"], "HEADER");
            assert_eq!(body["txHash"], "aa");
            assert!(body["error"].as_str().unwrap().contains("do not pay again"), "{body}");
        }
    }
}
