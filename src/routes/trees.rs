//! Panel 2 — Aqua trees: genesis, signing, verification, linking, export.
//!
//! This is the spine of the SDK. A tree starts as a genesis revision over some
//! bytes, grows signature and anchor branches, and is checked end to end by
//! `verify_aqua_tree`. Every button here is one SDK call, named in the UI.

use axum::extract::{Form, Multipart, Path, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use maud::{html, Markup};
use std::path::PathBuf;

use aqua_rs_sdk_core::schema::FileData;
use aqua_rs_sdk_core::{missing_templates, ExportOptions};

use crate::error::{AppError, AppResult};
use crate::routes::identities::identity_select;
use crate::state::{Origin, SharedState, TreeEntry};
use crate::ui;

// ── Creating a tree ──────────────────────────────────────────────────────

/// `POST /trees` — genesis revision from an uploaded file or from pasted text.
///
/// Multipart, because the file field is the interesting path: the bytes are
/// hashed into the genesis revision and kept beside the tree, since verifying a
/// file genesis means recomputing the content hash from the original bytes.
pub async fn create(
    State(state): State<SharedState>,
    mut multipart: Multipart,
) -> AppResult<Markup> {
    let mut label = String::new();
    let mut text = String::new();
    let mut minimal = false;
    let mut file_name = String::new();
    let mut file_bytes: Vec<u8> = Vec::new();

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::bad_request(format!("malformed upload: {e}")))?
    {
        match field.name().unwrap_or_default() {
            "label" => label = field.text().await.unwrap_or_default(),
            "text" => text = field.text().await.unwrap_or_default(),
            "minimal" => minimal = !field.text().await.unwrap_or_default().is_empty(),
            "file" => {
                file_name = field.file_name().unwrap_or("upload.bin").to_string();
                file_bytes = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::bad_request(format!("upload read failed: {e}")))?
                    .to_vec();
            }
            _ => {}
        }
    }

    // An empty file part is what a browser sends for an untouched file input.
    let (name, bytes) = if !file_bytes.is_empty() {
        (file_name, file_bytes)
    } else if !text.is_empty() {
        (
            if label.trim().is_empty() {
                "note.txt".to_string()
            } else {
                format!("{}.txt", slug(&label))
            },
            text.into_bytes(),
        )
    } else {
        return Err(AppError::bad_request(
            "nothing to hash — choose a file or type some content",
        ));
    };

    let file = FileData::new(name.clone(), bytes, PathBuf::from(&name));
    let aquafier = state.aquafier();
    let tree = if minimal {
        aquafier
            .create_minimal_genesis_revision(file.clone(), None)
            .map_err(AppError::sdk)?
    } else {
        aquafier
            .create_genesis_revision(file.clone(), None)
            .map_err(AppError::sdk)?
    };

    let id = state.next_id("tree");
    let call = if minimal {
        "create_minimal_genesis_revision"
    } else {
        "create_genesis_revision"
    };
    state.put_tree(TreeEntry {
        id,
        label: if label.trim().is_empty() {
            name.clone()
        } else {
            label.trim().to_string()
        },
        origin: Origin::File,
        tree,
        file: Some(file),
        template_sources: Vec::new(),
        journal: vec![format!("{call}({name})")],
    });

    Ok(panel(&state))
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_lowercase()
}

// ── Operations on a tree ─────────────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct SignForm {
    tree: String,
    identity: String,
    #[serde(default)]
    ident_character: String,
}

/// `POST /trees/sign` — `Aquafier::sign_aqua_tree`.
///
/// Signing appends a Signature revision branching off the current tip; the
/// signer's DID is not stored as a claim but recovered at verification time.
pub async fn sign(
    State(state): State<SharedState>,
    Form(form): Form<SignForm>,
) -> AppResult<Markup> {
    let id = form.tree.clone();
    let entry = state.tree(&id)?;
    let identity = state.identity(&form.identity)?;
    let ident = Some(form.ident_character.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let signed = state
        .aquafier()
        .sign_aqua_tree(entry.wrapper(), &identity.credentials(), None, ident)
        .await
        .map_err(AppError::sdk)?;

    state.update_tree(
        &id,
        signed.aqua_tree,
        format!(
            "sign_aqua_tree({}, {})",
            identity.algo.slug(),
            ui::short_str(&identity.did, 12)
        ),
    )?;
    Ok(panel(&state))
}

/// `POST /trees/{id}/verify` — the full L1–L3 pipeline.
///
/// Trees whose types are not built-ins are verified with their template trees
/// supplied as linked trees, which is exactly what template resolution needs.
pub async fn verify(State(state): State<SharedState>, Path(id): Path<String>) -> AppResult<Markup> {
    let entry = state.tree(&id)?;
    let aquafier = state.aquafier();

    let linked = entry.linked_wrappers();
    let result = if linked.is_empty() {
        aquafier
            .verify_aqua_tree(entry.wrapper(), entry.file_objects())
            .await
    } else {
        aquafier
            .verify_aqua_tree_with_linked_trees(entry.wrapper(), linked, entry.file_objects())
            .await
    }
    .map_err(AppError::sdk)?;

    let title = format!(
        "{} — {} revision(s){}",
        entry.label,
        entry.tree.revisions.len(),
        if entry.template_sources.is_empty() {
            String::new()
        } else {
            format!(", {} template source(s)", entry.template_sources.len())
        }
    );
    Ok(ui::verification_panel(&title, &result))
}

/// `POST /trees/{id}/verify-sync` — the same pipeline with no async runtime.
pub async fn verify_sync(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<Markup> {
    let entry = state.tree(&id)?;
    let aquafier = state.aquafier();
    let linked = entry.linked_wrappers();
    let result = if linked.is_empty() {
        aquafier.verify_tree_sync(entry.wrapper(), entry.file_objects())
    } else {
        aquafier.verify_tree_sync_with_linked_trees(entry.wrapper(), linked, entry.file_objects())
    }
    .map_err(AppError::sdk)?;

    Ok(ui::verification_panel(
        &format!("{} — verify_tree_sync (no runtime)", entry.label),
        &result,
    ))
}

/// `POST /trees/{id}/undo` — `delete_last_revision`.
pub async fn undo(State(state): State<SharedState>, Path(id): Path<String>) -> AppResult<Markup> {
    let entry = state.tree(&id)?;
    let tree = state
        .aquafier()
        .delete_last_revision(entry.wrapper())
        .map_err(AppError::sdk)?;
    state.update_tree(&id, tree, "delete_last_revision()")?;
    Ok(panel(&state))
}

pub async fn delete(State(state): State<SharedState>, Path(id): Path<String>) -> Markup {
    state.remove_tree(&id);
    panel(&state)
}

#[derive(serde::Deserialize)]
pub struct LinkForm {
    source: String,
    #[serde(default)]
    targets: Vec<String>,
}

/// `POST /trees/link` — `link_aqua_tree`, an Anchor whose structural links are
/// the tips of the target trees.
///
/// Read from the raw body rather than `Form`, because `serde_urlencoded` cannot
/// collect the repeated `targets` key a multi-select sends into a `Vec`.
pub async fn link(State(state): State<SharedState>, body: String) -> AppResult<Markup> {
    let form: LinkForm = serde_html_form::from_str(&body)
        .map_err(|e| AppError::bad_request(format!("bad link form: {e}")))?;

    if form.targets.is_empty() {
        return Err(AppError::bad_request(
            "pick at least one tree to link to (ctrl-click for several)",
        ));
    }
    let source = state.tree(&form.source)?;
    let mut targets = Vec::new();
    let mut labels = Vec::new();
    for target_id in &form.targets {
        if *target_id == form.source {
            return Err(AppError::bad_request("a tree cannot anchor to itself"));
        }
        let target = state.tree(target_id)?;
        labels.push(target.label.clone());
        targets.push(target.wrapper());
    }

    let tree = state
        .aquafier()
        .link_aqua_tree(source.wrapper(), targets, None)
        .map_err(AppError::sdk)?;

    state.update_tree(
        &form.source,
        tree,
        format!("link_aqua_tree(→ {})", labels.join(", ")),
    )?;
    Ok(panel(&state))
}

#[derive(serde::Deserialize)]
pub struct ExportForm {
    tree: String,
    #[serde(default)]
    include_builtin: String,
}

/// `POST /trees/export` — `export_tree`, then the `missing_templates` lint.
///
/// The exported tree is filed as its own entry so it can be verified with *no*
/// linked trees, which is the whole claim of a self-descriptive export.
pub async fn export(
    State(state): State<SharedState>,
    Form(form): Form<ExportForm>,
) -> AppResult<Markup> {
    let id = form.tree.clone();
    let entry = state.tree(&id)?;
    let include_builtin = !form.include_builtin.is_empty();
    let options = if include_builtin {
        ExportOptions::self_descriptive()
    } else {
        ExportOptions::non_builtin_only()
    };

    // Offer every template the workbench knows, not just the ones recorded on
    // this entry: an object created before a template was imported still
    // resolves if the template is available now.
    let mut sources = entry.template_sources.clone();
    for source in state.template_sources() {
        if !sources
            .iter()
            .any(|t| t.revisions.keys().eq(source.revisions.keys()))
        {
            sources.push(source);
        }
    }

    let exported = state
        .aquafier()
        .export_tree(&entry.tree, &sources, &options)
        .map_err(AppError::sdk)?;

    let before = entry.tree.revisions.len();
    let after = exported.revisions.len();
    let still_missing = missing_templates(&exported);

    let new_id = state.next_id("tree");
    state.put_tree(TreeEntry {
        id: new_id.clone(),
        label: format!("{} (exported)", entry.label),
        origin: Origin::Export,
        tree: exported,
        file: entry.file.clone(),
        // Deliberately empty: a self-descriptive export must verify with no
        // side inputs, and this entry is how the UI proves that.
        template_sources: Vec::new(),
        journal: vec![format!(
            "export_tree(include_builtin_templates: {include_builtin})"
        )],
    });

    Ok(html! {
        (ui::note_panel(
            &format!("export_tree — {} → {} revisions", before, after),
            still_missing.is_empty(),
            html! {
                p class="muted" {
                    (after - before) " template revision(s) embedded. Filed as "
                    code { (new_id) } ", which carries no template sources — verify it "
                    "to see that it stands alone."
                }
                @if still_missing.is_empty() {
                    p { "missing_templates(): none. Nothing in this tree names a type a receiver cannot resolve." }
                } @else {
                    p { "missing_templates() still reports:" }
                    ul {
                        @for link in &still_missing { li { (ui::hash_chip(link)) } }
                    }
                }
            },
        ))
        // Refresh the list below so the new entry appears without a reload.
        div hx-get="/panel/trees" hx-trigger="load" hx-target="#trees-panel" hx-swap="outerHTML" {}
    })
}

/// `GET /trees/{id}/export.json` — the artifact, as a download.
pub async fn download(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let entry = state.tree(&id)?;
    let json =
        serde_json::to_string_pretty(&entry.tree.to_ordered_json_value()).map_err(AppError::sdk)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    // The id is generated as `tree-<n>`, so it cannot break out of the quotes;
    // reject anything else rather than trust that.
    let disposition = format!("attachment; filename=\"{id}.aqua.json\"");
    let disposition = HeaderValue::from_str(&disposition)
        .map_err(|_| AppError::bad_request("tree id is not header-safe"))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);

    Ok((headers, json).into_response())
}

// ── Views ────────────────────────────────────────────────────────────────

/// `GET /panel/trees` — the fragment htmx swaps after a mutation.
pub async fn fragment(State(state): State<SharedState>) -> Markup {
    panel(&state)
}

/// `GET /trees` — the full page.
pub async fn page(State(state): State<SharedState>) -> Markup {
    let body = html! {
        (ui::section(
            "trees",
            "2",
            "Aqua trees",
            "Hash bytes into a genesis revision, sign it, run the whole verification pipeline, \
             anchor trees to each other, and export a self-descriptive artifact. This is the \
             spine of the SDK — every other page produces or consumes one of these.",
            panel(&state),
        ))
        (ui::page_nav("trees"))
    };
    ui::page("trees", "Trees", body)
}

/// `GET /trees/{id}` — one tree on its own page: the revision DAG in order,
/// what was done to it, and its wire form.
pub async fn detail_page(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<Markup> {
    let entry = state.tree(&id)?;
    let ordered = entry.tree.order_revisions();
    let json = serde_json::to_string_pretty(&entry.tree.to_ordered_json_value())
        .unwrap_or_else(|e| format!("<unserializable: {e}>"));

    let body = html! {
        p class="crumb" { a href="/trees" { "← all trees" } }
        div class="card" {
            header class="card-head" {
                span class="card-num" { "2" }
                div {
                    h2 { (entry.label) }
                    p class="muted" {
                        (ui::badge(entry.origin.label(), "badge-accent"))
                        " " (ordered.len()) " revisions · "
                        code { (entry.id) }
                        @if !entry.template_sources.is_empty() {
                            " · " (entry.template_sources.len()) " template source(s)"
                        }
                    }
                }
            }
            div class="card-body" {
                div class="row" {
                    button class="primary" hx-post={"/trees/" (entry.id) "/verify"}
                           hx-target="#tree-output" hx-swap="innerHTML" { "Verify" }
                    button hx-post={"/trees/" (entry.id) "/verify-sync"}
                           hx-target="#tree-output" hx-swap="innerHTML" { "Verify (sync)" }
                    a class="button-link" href={"/disclosure?tree=" (entry.id)} { "Disclose fields →" }
                    a class="button-link" href={"/trees/" (entry.id) "/export.json"} { "Download JSON" }
                    span class="spinner" { "…" }
                }
                div id="tree-output" {}
                (revision_table(&entry, &ordered))
                @if !entry.journal.is_empty() {
                    h3 { "SDK calls applied" }
                    ol class="logs" {
                        @for note in &entry.journal {
                            li class="log log-info" { span class="log-text" { (note) } }
                        }
                    }
                }
                h3 { "Wire form" }
                pre class="json" { (json) }
            }
        }
    };
    Ok(ui::page("trees", &entry.label, body))
}

fn revision_table(
    entry: &TreeEntry,
    ordered: &[(
        aqua_rs_sdk_core::primitives::RevisionLink,
        aqua_rs_sdk_core::schema::AnyRevision,
    )],
) -> Markup {
    html! {
        h3 { "Revisions, in DAG order" }
        table {
                thead { tr { th { "#" } th { "Kind" } th { "Type" } th { "Hash" }
                             th { "Previous" } th { "Name" } } }
                tbody {
                    @for (i, (hash, revision)) in ordered.iter().enumerate() {
                        tr {
                            td class="muted" { (i) }
                            td { (ui::badge(ui::revision_kind(revision), "badge-neutral")) }
                            td { code class="hash" title=(revision.get_revision_type()) {
                                (ui::revision_type_name(revision))
                            } }
                            td { (ui::hash_chip(hash)) }
                            td {
                                @match revision.get_previous_revision_hash() {
                                    Some(prev) => (ui::hash_chip(&prev)),
                                    None => span class="muted" { "genesis" },
                                }
                            }
                            td class="muted" {
                                (entry.tree.file_index.get(hash).cloned().unwrap_or_default())
                            }
                        }
                    }
                }
        }
    }
}

pub fn panel(state: &SharedState) -> Markup {
    let trees = state.trees();
    html! {
        div id="trees-panel" {
            div class="split" {
                form class="stack" hx-post="/trees" hx-encoding="multipart/form-data"
                     hx-target="#trees-panel" hx-swap="outerHTML" {
                    fieldset {
                        legend { "New tree — create_genesis_revision" }
                        div {
                            label for="tree-label" { "Label" }
                            input id="tree-label" name="label" placeholder="contract draft" {}
                        }
                        div {
                            label for="tree-file" { "File" }
                            input id="tree-file" type="file" name="file" {}
                        }
                        div {
                            label for="tree-text" { "…or inline content" }
                            textarea id="tree-text" name="text" rows="3"
                                     placeholder="hello world" {}
                        }
                        label {
                            input type="checkbox" name="minimal" value="1" {}
                            " minimal genesis (content hash only, no file metadata)"
                        }
                        button class="primary" type="submit" { "Hash & create genesis" }
                        span class="spinner" { "…" }
                    }
                }

                form class="stack" hx-post="/trees/link" hx-target="#trees-panel"
                     hx-swap="outerHTML" {
                    fieldset {
                        legend { "Link trees — link_aqua_tree" }
                        p class="muted" {
                            "Appends an Anchor to the source tree whose structural links are the "
                            "tips of the selected trees. Cross-tree references resolve from these."
                        }
                        div {
                            label for="link-source" { "Source tree (gets the anchor)" }
                            select id="link-source" name="source" {
                                @for tree in &trees {
                                    option value=(tree.id) { (tree.label) }
                                }
                            }
                        }
                        div {
                            label for="link-targets" { "Link to (ctrl-click for several)" }
                            select id="link-targets" name="targets" multiple size="4" {
                                @for tree in &trees {
                                    option value=(tree.id) { (tree.label) }
                                }
                            }
                        }
                        button type="submit" { "Anchor" }
                        span class="spinner" { "…" }
                    }
                }
            }

            @if trees.is_empty() {
                p class="empty" { "No trees yet." }
            } @else {
                h3 { "Trees" }
                table {
                    thead {
                        tr {
                            th { "Tree" } th { "Origin" } th { "Revisions" } th { "Tip" } th {}
                        }
                    }
                    tbody {
                        @for tree in &trees {
                            tr {
                                td {
                                    (tree.label)
                                    div class="muted" { code { (tree.id) } }
                                }
                                td { (ui::badge(tree.origin.label(), "badge-neutral")) }
                                td { (tree.tree.revisions.len()) }
                                td {
                                    @match tree.tip() {
                                        Some(tip) => (ui::hash_chip(&tip)),
                                        None => span class="muted" { "—" },
                                    }
                                }
                                td class="actions" {
                                    a class="button-link small" href={"/trees/" (tree.id)} { "open" }
                                    " "
                                    button class="small" hx-post={"/trees/" (tree.id) "/verify"}
                                        hx-target="#tree-output" hx-swap="innerHTML" { "verify" }
                                    " "
                                    button class="small" hx-post={"/trees/" (tree.id) "/undo"}
                                        hx-target="#trees-panel" hx-swap="outerHTML" { "undo tip" }
                                    " "
                                    button class="small danger" hx-delete={"/trees/" (tree.id)}
                                        hx-target="#trees-panel" hx-swap="outerHTML" { "drop" }
                                }
                            }
                        }
                    }
                }

                div class="split" {
                    form class="stack" hx-post="/trees/sign" hx-target="#trees-panel"
                         hx-swap="outerHTML" {
                        fieldset {
                            legend { "Sign a tree — sign_aqua_tree" }
                            div {
                                label for="sign-tree" { "Tree" }
                                select id="sign-tree" name="tree" {
                                    @for tree in &trees { option value=(tree.id) { (tree.label) } }
                                }
                            }
                            div {
                                label for="sign-identity" { "Signer" }
                                (identity_select(state, "identity", "sign-identity"))
                            }
                            div {
                                label for="sign-ident" { "ident_character (optional label)" }
                                input id="sign-ident" name="ident_character" placeholder="counterparty" {}
                            }
                            button class="primary" type="submit" { "Sign tip" }
                            span class="spinner" { "…" }
                        }
                    }

                    form class="stack" hx-post="/trees/export" hx-target="#tree-output"
                         hx-swap="innerHTML" {
                        fieldset {
                            legend { "Export — export_tree + missing_templates" }
                            p class="muted" {
                                "Embeds every template the tree references, plus their ancestry, "
                                "so the artifact verifies with no side inputs."
                            }
                            div {
                                label for="export-tree" { "Tree" }
                                select id="export-tree" name="tree" {
                                    @for tree in &trees { option value=(tree.id) { (tree.label) } }
                                }
                            }
                            label {
                                input type="checkbox" name="include_builtin" value="1" checked {}
                                " include built-in templates (receiver-relative)"
                            }
                            button type="submit" { "Export self-descriptive" }
                            span class="spinner" { "…" }
                        }
                    }
                }
            }

            div id="tree-output" {}
        }
    }
}
