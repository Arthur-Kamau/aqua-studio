//! Panel 4 — selective disclosure.
//!
//! Tree-method revisions hash each payload field as a salted Merkle leaf, so a
//! field can be withheld while the revision hash stays provable. This panel
//! drives the three ways the SDK decides *what* to withhold — the pseudonymous
//! preset, the derivation-aware audit profile, and an explicit path list — and
//! then re-verifies the result, which is the only thing that makes any of it
//! meaningful.

use std::str::FromStr;

use axum::extract::State;
use maud::{html, Markup};

use aqua_rs_sdk_core::primitives::RevisionLink;
use aqua_rs_sdk_core::schema::AnyRevision;
use aqua_rs_sdk_core::{
    export_selective_tree, redact_revision, verify_redacted_revision, verify_selective_tree,
    DisclosurePolicy, DisclosureProfile, RedactedLeaf, RevisionDisclosure, SelectiveRevision,
};

use crate::error::{AppError, AppResult};
use crate::state::{SharedState, TreeEntry};
use crate::ui;

#[derive(serde::Deserialize)]
pub struct RedactForm {
    tree: String,
    #[serde(default)]
    revision: String,
    mode: String,
    #[serde(default)]
    paths: String,
}

fn policy_for(entry: &TreeEntry, mode: &str, manual: &[String]) -> AppResult<DisclosurePolicy> {
    match mode {
        // Redact the audit family's sensitive content, keep structure visible.
        "pseudonymous" => Ok(DisclosurePolicy::pseudonymous(&entry.tree)),
        // Closed-world: classify every object by its *verified* template
        // lineage, and redact anything whose lineage does not resolve.
        "audit" => Ok(DisclosurePolicy::with_profile(
            &entry.tree,
            &DisclosureProfile::audit(),
            &entry.linked_wrappers(),
        )),
        "full" => Ok(DisclosurePolicy::full(&entry.tree)),
        "manual" => {
            let mut revisions = std::collections::BTreeMap::new();
            for (hash, revision) in &entry.tree.revisions {
                if matches!(revision, AnyRevision::Typed(_)) {
                    revisions.insert(
                        hash.clone(),
                        RevisionDisclosure::FieldRedacted(manual.to_vec()),
                    );
                }
            }
            Ok(DisclosurePolicy { revisions })
        }
        other => Err(AppError::bad_request(format!("unknown mode {other:?}"))),
    }
}

fn parse_paths(raw: &str) -> Vec<String> {
    raw.split(['\n', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `POST /disclosure/redact` — `redact_revision` + `verify_redacted_revision`
/// for one revision.
pub async fn redact(State(state): State<SharedState>, body: String) -> AppResult<Markup> {
    let form: RedactForm = serde_html_form::from_str(&body)
        .map_err(|e| AppError::bad_request(format!("bad form: {e}")))?;
    let entry = state.tree(&form.tree)?;
    let manual = parse_paths(&form.paths);

    let hash = RevisionLink::from_str(form.revision.trim())
        .map_err(|e| AppError::bad_request(format!("not a revision hash: {e}")))?;
    let revision = entry
        .tree
        .revisions
        .get(&hash)
        .ok_or_else(|| AppError::not_found("that revision is not in this tree"))?;

    let policy = policy_for(&entry, &form.mode, &manual)?;
    let disclosed = match policy.revisions.get(&hash) {
        Some(RevisionDisclosure::FieldRedacted(paths)) => paths.clone(),
        Some(RevisionDisclosure::Hidden) => {
            return Ok(ui::note_panel(
                "policy: Hidden",
                true,
                html! { p class="muted" {
                    "This policy hides the revision entirely rather than redacting fields. "
                    "In a selective tree it becomes a chain-linked placeholder — export the "
                    "whole tree below to see that."
                } },
            ));
        }
        // Absent from the map means Full, which is the policy's default.
        _ => {
            return Ok(ui::note_panel(
                "policy: Full",
                true,
                html! { p class="muted" {
                    "This policy discloses the revision in full — there is nothing to redact. "
                    "Signatures and anchors always stay Full: withholding signature bytes would "
                    "destroy the very thing a verifier checks."
                } },
            ));
        }
    };

    // Fails closed on /nonce: the per-leaf salts are HKDF-derived from it, so
    // disclosing it would unseal every commitment in the revision.
    let redacted = redact_revision(revision, &hash, &disclosed).map_err(AppError::sdk)?;
    let verified = verify_redacted_revision(&redacted);

    let hidden = redacted
        .leaves
        .iter()
        .filter(|l| matches!(l, RedactedLeaf::Redacted { .. }))
        .count();

    Ok(html! {
        div class={"panel " @if verified.is_ok() { "panel-ok" } @else { "panel-error" }} {
            div class="panel-head" {
                @if verified.is_ok() {
                    (ui::badge("redacted view verifies", "badge-ok"))
                } @else {
                    (ui::badge("verification failed", "badge-fail"))
                }
                span class="panel-title" { "redact_revision — " (form.mode) }
                span class="muted" {
                    (redacted.leaf_count) " leaves, " (hidden) " sealed"
                }
            }
            @if let Err(e) = &verified {
                pre class="errtext" { (e.to_string()) }
            } @else {
                p class="muted" {
                    "Recomputed against the original revision hash "
                    (ui::hash_chip(&redacted.revision_hash))
                    " — the sealed fields are gone, and the hash still checks out."
                }
            }
            ul class="leaves" {
                @for leaf in &redacted.leaves {
                    @match leaf {
                        RedactedLeaf::Disclosed { path, value, .. } => li class="leaf leaf-disclosed" {
                            span class="leaf-path" { (display_path(path)) }
                            span class="leaf-val" { (ui::short_str(value, 60)) }
                        },
                        RedactedLeaf::Redacted { path, value_commit, .. } => li class="leaf leaf-redacted" {
                            span class="leaf-path" { (display_path(path)) }
                            span class="leaf-val" {
                                "sealed · commit 0x" (ui::short_str(&hex::encode(value_commit), 8))
                            }
                        },
                    }
                }
            }
        }
    })
}

fn display_path(path: &str) -> String {
    if path.is_empty() {
        "(document root)".to_string()
    } else {
        path.to_string()
    }
}

/// `POST /disclosure/export` — `export_selective_tree` + `verify_selective_tree`
/// over the whole tree.
pub async fn export(State(state): State<SharedState>, body: String) -> AppResult<Markup> {
    let form: RedactForm = serde_html_form::from_str(&body)
        .map_err(|e| AppError::bad_request(format!("bad form: {e}")))?;
    let entry = state.tree(&form.tree)?;
    let manual = parse_paths(&form.paths);
    let policy = policy_for(&entry, &form.mode, &manual)?;

    let selective = export_selective_tree(&entry.tree, &policy).map_err(AppError::sdk)?;
    let verified = verify_selective_tree(&selective);

    let omitted = entry.tree.revisions.len() - selective.revisions.len();
    let json = serde_json::to_string_pretty(&selective)
        .unwrap_or_else(|e| format!("<unserializable: {e}>"));

    Ok(html! {
        div class={"panel " @if verified.is_ok() { "panel-ok" } @else { "panel-error" }} {
            div class="panel-head" {
                @if verified.is_ok() {
                    (ui::badge("selective tree verifies", "badge-ok"))
                } @else {
                    (ui::badge("chain broken", "badge-fail"))
                }
                span class="panel-title" { "export_selective_tree — " (form.mode) }
                span class="muted" {
                    (selective.revisions.len()) " of " (entry.tree.revisions.len()) " revisions kept"
                    @if omitted > 0 { ", " (omitted) " omitted" }
                }
            }
            @if let Err(e) = &verified {
                pre class="errtext" { (e.to_string()) }
            }
            table {
                thead { tr { th { "Revision" } th { "Disclosure" } th { "Detail" } } }
                tbody {
                    @for (hash, entry) in &selective.revisions {
                        tr {
                            td { (ui::hash_chip(hash)) }
                            td {
                                @match entry {
                                    SelectiveRevision::Full { .. } => (ui::badge("full", "badge-neutral")),
                                    SelectiveRevision::Redacted { .. } => (ui::badge("redacted", "badge-warn")),
                                    SelectiveRevision::Hidden => (ui::badge("hidden", "badge-fail")),
                                }
                            }
                            td class="muted" {
                                @match entry {
                                    SelectiveRevision::Full { revision } => {
                                        (ui::revision_kind(revision)) " · "
                                        (ui::revision_type_name(revision))
                                    }
                                    SelectiveRevision::Redacted { redacted } => {
                                        (redacted.leaves.iter()
                                            .filter(|l| matches!(l, RedactedLeaf::Disclosed { .. }))
                                            .count())
                                        " of " (redacted.leaf_count) " leaves disclosed"
                                    }
                                    SelectiveRevision::Hidden => "chain-linked placeholder only",
                                }
                            }
                        }
                    }
                }
            }
            h3 { "Wire form" }
            pre class="json" { (json) }
        }
    })
}

/// `GET /disclosure/revisions?tree=…` — the revision picker, reloaded whenever
/// the selected tree changes.
pub async fn revisions(
    State(state): State<SharedState>,
    axum::extract::Query(q): axum::extract::Query<TreeQuery>,
) -> AppResult<Markup> {
    let entry = state.tree(&q.tree)?;
    Ok(revision_select(&entry))
}

#[derive(serde::Deserialize)]
pub struct TreeQuery {
    tree: String,
}

fn revision_select(entry: &TreeEntry) -> Markup {
    let ordered = entry.tree.order_revisions();
    html! {
        select name="revision" id="disc-revision" {
            @for (hash, revision) in &ordered {
                option value=(hash.to_string()) {
                    (ui::revision_kind(revision)) " · " (ui::revision_type_name(revision))
                    " · " (ui::short_hash(hash))
                    // Scalar revisions hash as one unit, so they cannot be
                    // field-redacted at all — only hidden.
                    @if revision.is_scalar() { " (scalar — no field redaction)" }
                }
            }
        }
    }
}

/// `GET /disclosure?tree=…` — the full page. The optional `tree` query
/// preselects a tree, so "disclose fields" from a tree page lands ready to go.
pub async fn page(
    State(state): State<SharedState>,
    axum::extract::Query(q): axum::extract::Query<SelectedTree>,
) -> Markup {
    let body = html! {
        (ui::section(
            "disclosure",
            "4",
            "Selective disclosure",
            "Tree-method revisions hash each payload field as a salted Merkle leaf, so a field \
             can be withheld while the revision hash stays provable. Every redaction here is \
             immediately re-verified — that is the only thing that makes any of it meaningful.",
            panel_with_selection(&state, q.tree.as_deref()),
        ))
        (ui::page_nav("disclosure"))
    };
    ui::page("disclosure", "Disclosure", body)
}

#[derive(serde::Deserialize)]
pub struct SelectedTree {
    #[serde(default)]
    tree: Option<String>,
}

/// `selected` is the tree id to preselect; `None` falls back to the first tree.
pub fn panel_with_selection(state: &SharedState, selected: Option<&str>) -> Markup {
    let trees = state.trees();
    let chosen = selected
        .and_then(|id| trees.iter().find(|t| t.id == id))
        .or_else(|| trees.first());
    html! {
        div id="disclosure-panel" {
            @if trees.is_empty() {
                p class="empty" {
                    "Create a tree first — there is nothing to disclose yet. "
                    a href="/trees" { "Go to trees →" }
                }
            } @else {
                form class="stack" {
                    div class="row" {
                        div class="grow" {
                            label for="disc-tree" { "Tree" }
                            select id="disc-tree" name="tree"
                                   hx-get="/panel/disclosure/revisions"
                                   hx-target="#disc-revision-slot"
                                   hx-swap="innerHTML" hx-trigger="change" {
                                @for tree in &trees {
                                    option value=(tree.id)
                                           selected[chosen.is_some_and(|c| c.id == tree.id)] {
                                        (tree.label)
                                    }
                                }
                            }
                        }
                        div class="grow" id="disc-revision-slot" {
                            label for="disc-revision" { "Revision (for single-revision redaction)" }
                            @match chosen {
                                Some(entry) => (revision_select(entry)),
                                None => select id="disc-revision" name="revision" {},
                            }
                        }
                        div {
                            label for="disc-mode" { "Policy" }
                            select id="disc-mode" name="mode" {
                                option value="pseudonymous" { "pseudonymous preset" }
                                option value="audit" { "audit profile (lineage-classified)" }
                                option value="manual" { "manual path list" }
                                option value="full" { "full (nothing withheld)" }
                            }
                        }
                    }
                    div {
                        label for="disc-paths" {
                            "Disclosed paths for manual mode — one JSON Pointer per line. "
                            "Asking for /nonce is refused."
                        }
                        textarea id="disc-paths" name="paths" rows="3"
                            placeholder="/payloads/invoice_id&#10;/payloads/currency" {}
                    }
                    div class="row" {
                        button class="primary" type="submit"
                               hx-post="/disclosure/redact" hx-target="#disclosure-output"
                               hx-swap="innerHTML" { "Redact one revision" }
                        button type="submit"
                               hx-post="/disclosure/export" hx-target="#disclosure-output"
                               hx-swap="innerHTML" { "Export selective tree" }
                        span class="spinner" { "…" }
                    }
                }
            }
            div id="disclosure-output" {}
        }
    }
}
