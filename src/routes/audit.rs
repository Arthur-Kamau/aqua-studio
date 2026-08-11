//! Panel 6 — the agentic audit trail (t1–t8).
//!
//! One turn of an AI agent, recorded as ten separately signed Aqua trees:
//! the server opens the turn, the user's key signs the prompt and the approval,
//! the agent's key signs its reasoning and tool traffic, an independent attestor
//! signs what the third-party API actually returned, and the server seals the
//! turn with a Merkle commitment over every artifact.
//!
//! The point of splitting the signing across four keys is that no single party
//! can rewrite the record afterwards: the agent cannot restate what the user
//! approved, and it cannot restate what the API returned.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, State};
use maud::{html, Markup};
use serde_json::json;

use aqua_rs_sdk_core::primitives::{merkle, HashType, Method, RevisionLink};
use aqua_rs_sdk_core::schema::link::{Anchor, CompositionalLink};
use aqua_rs_sdk_core::schema::template::BuiltInTemplate;
use aqua_rs_sdk_core::schema::templates::{
    AuditAgentResponse, AuditAgentThinking, AuditAgentToolCall, AuditApiResponse,
    AuditHitlApproval, AuditRoundAnchor, AuditSessionClose, AuditToolResult, AuditUserPrompt,
    AuditUserTurnMarker,
};
use aqua_rs_sdk_core::schema::tree::Tree;
use aqua_rs_sdk_core::schema::{AnyRevision, AquaTreeWrapper, Template};
use aqua_rs_sdk_core::verification::Linkable;
use aqua_rs_sdk_core::{missing_templates, Aquafier, ExportOptions};

use crate::error::{AppError, AppResult};
use crate::routes::identities::identity_select;
use crate::state::{Identity, Origin, SharedState, TreeEntry};
use crate::ui;

/// Compositional-link vocabulary relating the artifacts of one turn. These are
/// application-level provenance edges: the SDK stores them and does not resolve
/// them, so linking across trees needs no extra verification inputs.
const ROLE_IN_TURN: &str = "aqua:in_user_turn";
const ROLE_PREV: &str = "aqua:prev_artifact_in_turn";
const ROLE_USED: &str = "prov:used";
const ROLE_GENERATED_BY: &str = "prov:wasGeneratedBy";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn builtin_link<T: BuiltInTemplate>() -> RevisionLink {
    RevisionLink::from_bytes(T::TEMPLATE_LINK)
}

/// A one-revision template tree for a template that is not in the verification
/// catalog. `audit_round_anchor` and `audit_session_close` ship but are not
/// resolved as object types, so a verifier can only check them if the template
/// revision itself is made resolvable — which is what `export_tree` embeds.
fn template_source(name: &str, template_json: &str) -> AppResult<(RevisionLink, Tree)> {
    let template: Template = serde_json::from_str(template_json)
        .map_err(|e| AppError::sdk(format!("shipped template {name} will not parse: {e}")))?;
    let link = template
        .calculate_link(HashType::Sha3_256)
        .map_err(AppError::sdk)?;
    let tree = Aquafier::new()
        .template_tree(&template, Some(name))
        .map_err(AppError::sdk)?;
    Ok((link, tree))
}

/// Attach role-tagged compositional links via an Anchor, then sign the tip once.
/// Shape: Genesis Anchor → Object → [Anchor(links)] → Signature.
async fn attach_and_sign(
    aquafier: &Aquafier,
    mut tree: Tree,
    links: Vec<CompositionalLink>,
    signer: &Identity,
) -> AppResult<Tree> {
    if !links.is_empty() {
        let tip = tree
            .get_latest_revision_link()
            .ok_or_else(|| AppError::sdk("unsigned tree has no revisions"))?;
        let mut anchor = Anchor::with_links(tip, Method::Scalar, Vec::new(), links);
        let anchor_hash = anchor
            .calculate_link(HashType::Sha3_256)
            .map_err(AppError::sdk)?;
        anchor
            .populate_leaves(HashType::Sha3_256)
            .map_err(AppError::sdk)?;
        tree.revisions
            .insert(anchor_hash, AnyRevision::Anchor(anchor));
    }

    let signed = aquafier
        .sign_aqua_tree(
            AquaTreeWrapper::new(tree, None, None),
            &signer.credentials(),
            None,
            None,
        )
        .await
        .map_err(AppError::sdk)?;
    Ok(signed.aqua_tree)
}

/// One audit artifact as its own signed tree. Returns the tree and the *object*
/// revision hash, which is the artifact's stable identity for cross-artifact
/// links and for the round anchor's Merkle leaves.
async fn emit(
    aquafier: &Aquafier,
    template_link: RevisionLink,
    payload: serde_json::Value,
    links: Vec<CompositionalLink>,
    signer: &Identity,
) -> AppResult<(Tree, RevisionLink)> {
    let tree = aquafier
        .create_object(template_link, None, payload, None)
        .map_err(AppError::sdk)?;
    let object_hash = tree
        .get_latest_revision_link()
        .ok_or_else(|| AppError::sdk("created tree has no tip"))?;
    let signed = attach_and_sign(aquafier, tree, links, signer).await?;
    Ok((signed, object_hash))
}

#[derive(serde::Deserialize)]
pub struct RunForm {
    #[serde(default)]
    server: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    agent: String,
    #[serde(default)]
    attestor: String,
    session_id: String,
    prompt: String,
    thinking: String,
    tool_name: String,
    tool_args: String,
    decision: String,
    response: String,
}

/// Resolve a role to a chosen identity, or mint a deterministic stand-in so the
/// demo runs before anyone has generated keys.
fn role_identity(
    state: &SharedState,
    chosen: &str,
    name: &'static str,
    seed_byte: u8,
) -> AppResult<Identity> {
    if !chosen.trim().is_empty() {
        if let Ok(identity) = state.identity(chosen.trim()) {
            return Ok(identity);
        }
    }
    Identity::from_seed(
        format!("demo-{name}"),
        format!("{name} (demo key)"),
        [seed_byte; 32],
    )
}

/// `POST /audit/run` — build, sign, seal, and verify one complete turn.
pub async fn run(State(state): State<SharedState>, Form(form): Form<RunForm>) -> AppResult<Markup> {
    let aquafier = state.aquafier();

    let server = role_identity(&state, &form.server, "server", 0x11)?;
    let user = role_identity(&state, &form.user, "user session", 0x22)?;
    let agent = role_identity(&state, &form.agent, "agent", 0x33)?;
    let attestor = role_identity(&state, &form.attestor, "api attestor", 0x44)?;

    let session_id = if form.session_id.trim().is_empty() {
        "session-0001".to_string()
    } else {
        form.session_id.trim().to_string()
    };
    let tool_args: serde_json::Value =
        serde_json::from_str(form.tool_args.trim()).unwrap_or_else(|_| json!({}));
    let t0 = now();

    // ── T1: the server opens the turn ────────────────────────────────────
    // The T1 object's revision hash IS the turn_id every later artifact
    // carries, so the whole turn is pinned to one content-addressed id.
    let (t1, t1_hash) = emit(
        &aquafier,
        builtin_link::<AuditUserTurnMarker>(),
        json!({
            "signer_did": server.did,
            "session_id": session_id,
            "turn_index": 0,
            "opens_at": t0,
        }),
        vec![],
        &server,
    )
    .await?;
    let turn_id = t1_hash.to_string();

    // ── T2: the user's own key signs what the user actually asked ────────
    let (t2, t2_hash) = emit(
        &aquafier,
        builtin_link::<AuditUserPrompt>(),
        json!({
            "signer_did": user.did,
            "session_id": session_id,
            "turn_id": turn_id,
            "prompt_text": form.prompt,
            "created_at": t0 + 1,
        }),
        vec![CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN)],
        &user,
    )
    .await?;

    // ── T3: reasoning trace ──────────────────────────────────────────────
    let (t3, t3_hash) = emit(
        &aquafier,
        builtin_link::<AuditAgentThinking>(),
        json!({
            "signer_did": agent.did,
            "turn_id": turn_id,
            "seq_in_turn": 1,
            "thinking_text": form.thinking,
            // Required by the t3 schema: which model round produced this trace.
            "claude_round_id": format!("{session_id}-round-1"),
            "created_at": t0 + 2,
            "model_name": "claude-opus-5",
        }),
        vec![
            CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN),
            CompositionalLink::new(t2_hash.clone(), ROLE_PREV),
        ],
        &agent,
    )
    .await?;

    // ── T4: the tool call ────────────────────────────────────────────────
    let (t4, t4_hash) = emit(
        &aquafier,
        builtin_link::<AuditAgentToolCall>(),
        json!({
            "signer_did": agent.did,
            "turn_id": turn_id,
            "seq_in_turn": 2,
            "tool_name": form.tool_name,
            "tool_args": tool_args,
            "risk_level": "low",
            "created_at": t0 + 3,
        }),
        vec![
            CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN),
            CompositionalLink::new(t3_hash.clone(), ROLE_PREV),
        ],
        &agent,
    )
    .await?;

    // ── T5: an independent attestor signs what the API returned ──────────
    // Separate key on purpose: the agent cannot later misrepresent what it saw.
    let request_canonical = format!("GET /v1/{}", form.tool_name);
    let request_hash = format!(
        "0x{}",
        hex::encode(HashType::Sha3_256.hash(request_canonical.as_bytes()))
    );
    let response_body = json!({ "ok": true, "source": "attested upstream" });
    let (t5, t5_hash) = emit(
        &aquafier,
        builtin_link::<AuditApiResponse>(),
        json!({
            "signer_did": attestor.did,
            "turn_id": turn_id,
            "seq_in_turn": 3,
            "method": "GET",
            "endpoint": format!("/v1/{}", form.tool_name),
            "status_code": 200,
            "request_hash": request_hash,
            "response_body": response_body,
            "attested_origin": "api.example",
            "created_at": t0 + 4,
        }),
        vec![
            CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN),
            CompositionalLink::new(t4_hash.clone(), ROLE_PREV),
            CompositionalLink::new(t4_hash.clone(), ROLE_GENERATED_BY),
        ],
        &attestor,
    )
    .await?;

    // ── T6: what the agent says it saw, tied to the attested T5 ──────────
    let (t6, t6_hash) = emit(
        &aquafier,
        builtin_link::<AuditToolResult>(),
        json!({
            "signer_did": agent.did,
            "turn_id": turn_id,
            "seq_in_turn": 4,
            "tool_name": form.tool_name,
            "result_payload": response_body,
            "success": true,
            "created_at": t0 + 5,
        }),
        vec![
            CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN),
            CompositionalLink::new(t5_hash.clone(), ROLE_PREV),
            CompositionalLink::new(t5_hash.clone(), ROLE_USED),
        ],
        &agent,
    )
    .await?;

    // ── T7: the human decides, signed with the user's key ────────────────
    let decision = if form.decision == "rejected" {
        "rejected"
    } else {
        "approved"
    };
    let (t7, t7_hash) = emit(
        &aquafier,
        builtin_link::<AuditHitlApproval>(),
        json!({
            "signer_did": user.did,
            "turn_id": turn_id,
            "decision": decision,
            "prompt_shown": format!("Proceed with {}?", form.tool_name),
            "created_at": t0 + 6,
            "rationale": "Recorded from the Aqua Studio audit panel.",
        }),
        vec![
            CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN),
            CompositionalLink::new(t6_hash.clone(), ROLE_PREV),
        ],
        &user,
    )
    .await?;

    // ── T8: the answer; is_final closes the turn ─────────────────────────
    let (t8, t8_hash) = emit(
        &aquafier,
        builtin_link::<AuditAgentResponse>(),
        json!({
            "signer_did": agent.did,
            "turn_id": turn_id,
            "response_text": form.response,
            "is_final": true,
            "created_at": t0 + 7,
            "model_name": "claude-opus-5",
        }),
        vec![
            CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN),
            CompositionalLink::new(t7_hash.clone(), ROLE_PREV),
            CompositionalLink::new(t6_hash.clone(), ROLE_USED),
        ],
        &agent,
    )
    .await?;

    // ── Round anchor: a Merkle commitment over T2..T8 ────────────────────
    // RFC 6962 style, using the SDK's domain-separated helpers:
    // leaf = H(0x00 || data), node = H(0x01 || l || r).
    let artifact_hashes = [
        &t2_hash, &t3_hash, &t4_hash, &t5_hash, &t6_hash, &t7_hash, &t8_hash,
    ];
    let leaf_hashes: Vec<String> = artifact_hashes.iter().map(|h| h.to_string()).collect();
    let leaves: Vec<Vec<u8>> = artifact_hashes
        .iter()
        .map(|h| merkle::batch_leaf_hash(&HashType::Sha3_256, h.as_ref()))
        .collect();
    let merkle_root = format!(
        "0x{}",
        hex::encode(merkle::merkle_root(&leaves, &HashType::Sha3_256))
    );

    // The typed payload struct buys compile-time field names and a pre-flight
    // validate() before the object is ever built.
    let round_anchor = AuditRoundAnchor {
        signer_did: server.did.clone(),
        session_id: session_id.clone(),
        turn_id: turn_id.clone(),
        turn_index: 0,
        artifact_count: artifact_hashes.len() as u64,
        leaf_hashes,
        merkle_root: merkle_root.clone(),
        closed_at: t0 + 8,
    };
    round_anchor.validate().map_err(AppError::sdk)?;

    let (round_link, round_template) =
        template_source("audit_round_anchor", AuditRoundAnchor::TEMPLATE_JSON)?;
    let (anchor_tree, anchor_hash) = emit(
        &aquafier,
        round_link,
        serde_json::to_value(&round_anchor).map_err(AppError::sdk)?,
        vec![CompositionalLink::new(t1_hash.clone(), ROLE_IN_TURN)],
        &server,
    )
    .await?;
    // Embed the template so this artifact needs no side inputs to verify.
    let anchor_tree = aquafier
        .export_tree(
            &anchor_tree,
            std::slice::from_ref(&round_template),
            &ExportOptions::default(),
        )
        .map_err(AppError::sdk)?;

    // ── Session close ────────────────────────────────────────────────────
    let session_close = AuditSessionClose {
        signer_did: server.did.clone(),
        session_id: session_id.clone(),
        total_turns: 1,
        last_turn_id: turn_id.clone(),
        last_round_anchor_hash: anchor_hash.to_string(),
        reason: "user_ended".to_string(),
        closed_at: t0 + 9,
    };
    session_close.validate().map_err(AppError::sdk)?;

    let (close_link, close_template) =
        template_source("audit_session_close", AuditSessionClose::TEMPLATE_JSON)?;
    let (close_tree, _) = emit(
        &aquafier,
        close_link,
        serde_json::to_value(&session_close).map_err(AppError::sdk)?,
        vec![],
        &server,
    )
    .await?;
    let close_tree = aquafier
        .export_tree(
            &close_tree,
            std::slice::from_ref(&close_template),
            &ExportOptions::default(),
        )
        .map_err(AppError::sdk)?;

    // ── Verify every artifact independently, with no side inputs ─────────
    let artifacts: Vec<(&str, &str, Tree)> = vec![
        ("T1", "turn marker (server)", t1),
        ("T2", "user prompt (user key)", t2),
        ("T3", "agent thinking", t3),
        ("T4", "tool call", t4),
        ("T5", "attested API response (attestor key)", t5),
        ("T6", "tool result", t6),
        ("T7", "human approval (user key)", t7),
        ("T8", "agent response (is_final)", t8),
        ("RA", "round anchor (server seals the turn)", anchor_tree),
        ("SC", "session close (server)", close_tree),
    ];

    let mut rows = Vec::new();
    let mut all_verified = true;
    let mut compute_involved = false;

    for (tag, label, tree) in artifacts {
        let result = aquafier
            .verify_aqua_tree(AquaTreeWrapper::new(tree.clone(), None, None), vec![])
            .await
            .map_err(AppError::sdk)?;
        let verified = result.is_verified();
        all_verified &= verified;
        compute_involved |= result
            .logs
            .iter()
            .any(|l| l.log.contains("Compute verification skipped"));

        let unresolved = missing_templates(&tree);
        let errors: Vec<String> = result
            .errors()
            .iter()
            .map(|e| format!("[{}] {}", e.code, e.message))
            .collect();

        let id = state.next_id("tree");
        state.put_tree(TreeEntry {
            id: id.clone(),
            label: format!("{tag} — {label}"),
            origin: Origin::Audit,
            tree: tree.clone(),
            file: None,
            template_sources: Vec::new(),
            journal: vec![format!("audit walkthrough: {tag} {label}")],
        });

        rows.push((
            tag,
            label,
            id,
            verified,
            tree.revisions.len(),
            unresolved.len(),
            errors,
        ));
    }

    Ok(html! {
        (ui::note_panel(
            &format!(
                "One turn recorded: 10 signed trees, {}",
                if all_verified { "all verified" } else { "NOT all verified" }
            ),
            all_verified,
            html! {
                p class="muted" {
                    "turn_id " (ui::hash_chip(&t1_hash))
                    " · Merkle root over 7 artifacts "
                    code class="hash" title=(merkle_root) { (ui::short_str(&merkle_root, 10)) }
                }
                h3 { "Signing identities" }
                table {
                    thead { tr { th { "Role" } th { "Signs" } th { "DID" } } }
                    tbody {
                        tr { td { (server.label) } td class="muted" { "opens the turn, seals round + session" }
                             td { code class="hash" title=(server.did) { (ui::short_str(&server.did, 14)) } } }
                        tr { td { (user.label) } td class="muted" { "the prompt and the approval" }
                             td { code class="hash" title=(user.did) { (ui::short_str(&user.did, 14)) } } }
                        tr { td { (agent.label) } td class="muted" { "thinking, tool call, result, answer" }
                             td { code class="hash" title=(agent.did) { (ui::short_str(&agent.did, 14)) } } }
                        tr { td { (attestor.label) } td class="muted" { "the observed API response" }
                             td { code class="hash" title=(attestor.did) { (ui::short_str(&attestor.did, 14)) } } }
                    }
                }
                h3 { "Artifacts" }
                table {
                    thead { tr { th { "" } th { "Artifact" } th { "Revisions" }
                                 th { "Unresolved types" } th { "Verified" } th { "Filed as" } } }
                    tbody {
                        @for (tag, label, id, verified, revisions, unresolved, errors) in &rows {
                            tr {
                                td { code { (tag) } }
                                td {
                                    (label)
                                    @if !errors.is_empty() {
                                        @for e in errors { div class="muted" { (e) } }
                                    }
                                }
                                td { (revisions) }
                                td {
                                    @if *unresolved == 0 {
                                        span class="muted" { "none" }
                                    } @else {
                                        (ui::badge(&unresolved.to_string(), "badge-warn"))
                                    }
                                }
                                td {
                                    @if *verified { (ui::badge("yes", "badge-ok")) }
                                    @else { (ui::badge("no", "badge-fail")) }
                                }
                                td class="muted" { code { (id) } }
                            }
                        }
                    }
                }
                p class="muted" {
                    @if compute_involved {
                        "A compute-skip note appeared — a WASM-carrying template got into the chain."
                    } @else {
                        "No WASM anywhere in the chain: the audit family is pure data, so every "
                        "check above ran to completion inside aqua-rs-sdk-core. The round anchor "
                        "and session close use templates outside the verification catalog and "
                        "still needed no side inputs, because export_tree embedded them."
                    }
                }
                p {
                    "All ten are now under " a href="/trees" { "trees" } ". "
                    @if let Some(t2) = rows.iter().find(|r| r.0 == "T2") {
                        "Take the user prompt to "
                        a href={"/disclosure?tree=" (t2.2)} { "disclosure" }
                        " and apply the pseudonymous preset: the prompt text seals, and the "
                        "revision hash still verifies."
                    }
                }
            },
        ))
    })
}

/// `GET /audit` — the full page.
pub async fn page(State(state): State<SharedState>) -> Markup {
    let body = html! {
        (ui::section(
            "audit",
            "6",
            "Agentic audit trail (t1–t8)",
            "One turn of an AI agent, recorded as ten separately signed trees across four keys. \
             Splitting the keys is the point: the agent cannot restate what the user approved, \
             and it cannot restate what the API returned.",
            panel(&state),
        ))
        (ui::page_nav("audit"))
    };
    ui::page("audit", "Audit trail", body)
}

pub fn panel(state: &SharedState) -> Markup {
    html! {
        div id="audit-panel" {
            form class="stack" hx-post="/audit/run" hx-target="#audit-output" hx-swap="innerHTML" {
                fieldset {
                    legend { "Roles — leave any blank to use a deterministic demo key" }
                    div class="row" {
                        div class="grow" {
                            label for="au-server" { "Server (trust anchor)" }
                            (identity_select(state, "server", "au-server"))
                        }
                        div class="grow" {
                            label for="au-user" { "User session" }
                            (identity_select(state, "user", "au-user"))
                        }
                        div class="grow" {
                            label for="au-agent" { "Agent" }
                            (identity_select(state, "agent", "au-agent"))
                        }
                        div class="grow" {
                            label for="au-attestor" { "API attestor" }
                            (identity_select(state, "attestor", "au-attestor"))
                        }
                    }
                }
                fieldset {
                    legend { "The turn" }
                    div class="row" {
                        div class="grow" {
                            label for="au-session" { "Session id" }
                            input id="au-session" name="session_id" value="session-0001" {}
                        }
                        div class="grow" {
                            label for="au-tool" { "Tool called" }
                            input id="au-tool" name="tool_name" value="inventory.order.status" {}
                        }
                        div class="grow" {
                            label for="au-decision" { "Human decision" }
                            select id="au-decision" name="decision" {
                                option value="approved" { "approved" }
                                option value="rejected" { "rejected" }
                            }
                        }
                    }
                    div {
                        label for="au-prompt" { "T2 — user prompt" }
                        textarea id="au-prompt" name="prompt" rows="2" {
                            "Where is my order ORD-1042? If it has not shipped yet, please expedite it."
                        }
                    }
                    div {
                        label for="au-thinking" { "T3 — agent reasoning" }
                        textarea id="au-thinking" name="thinking" rows="2" {
                            "I need the shipment status before answering. Expediting mutates the order, so it needs explicit human approval."
                        }
                    }
                    div {
                        label for="au-args" { "T4 — tool arguments (JSON)" }
                        textarea id="au-args" name="tool_args" rows="2" {
                            "{\"order_id\": \"ORD-1042\"}"
                        }
                    }
                    div {
                        label for="au-response" { "T8 — agent response" }
                        textarea id="au-response" name="response" rows="2" {
                            "Your order is still being picked. As you approved, expedited shipping has been applied."
                        }
                    }
                    button class="primary" type="submit" { "Record and verify the turn" }
                    span class="spinner" { "…" }
                }
            }
            div id="audit-output" {}
        }
    }
}
