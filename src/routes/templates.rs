//! Panel 3 — templates and typed objects.
//!
//! A typed object names its type by hash and nothing else, so a payload is only
//! as trustworthy as the template a verifier can resolve for it. This panel
//! shows the three places a template can come from — the crate's built-in
//! catalog, one you author here, or one imported from the registry — and the
//! difference between `create_object` (validates built-ins only) and
//! `create_object_validated` (fails closed on anything it cannot resolve).

use axum::extract::{Form, State};
use maud::{html, Markup};

use aqua_rs_sdk_core::primitives::RevisionLink;
use aqua_rs_sdk_core::schema::tree::Tree;
use aqua_rs_sdk_core::Aquafier;

use crate::error::{AppError, AppResult};
use crate::state::{Origin, SharedState, TemplateEntry, TemplateOrigin, TreeEntry};
use crate::ui;

/// How a template is addressed in the form `<select>`. Built-ins are named by
/// their bare digest; everything else by the workbench id that holds its tree.
pub enum TemplateRef {
    Builtin { name: String, link: RevisionLink },
    Stored(TemplateEntry),
}

impl TemplateRef {
    pub fn parse(state: &SharedState, raw: &str) -> AppResult<Self> {
        match raw.split_once(':') {
            Some(("builtin", hex_digest)) => {
                let bytes = hex::decode(hex_digest.trim_start_matches("0x"))
                    .map_err(|e| AppError::bad_request(format!("bad template hash: {e}")))?;
                let digest: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| AppError::bad_request("template hash must be 32 bytes"))?;
                let name = Aquafier::builtin_template_name(&digest)
                    .unwrap_or("unnamed built-in")
                    .to_string();
                Ok(TemplateRef::Builtin {
                    name,
                    link: RevisionLink::from_bytes(digest),
                })
            }
            Some(("stored", id)) => Ok(TemplateRef::Stored(state.template(id)?)),
            _ => Err(AppError::bad_request(format!(
                "unrecognised template reference {raw:?}"
            ))),
        }
    }

    pub fn link(&self) -> RevisionLink {
        match self {
            TemplateRef::Builtin { link, .. } => link.clone(),
            TemplateRef::Stored(entry) => entry.link.clone(),
        }
    }

    pub fn name(&self) -> String {
        match self {
            TemplateRef::Builtin { name, .. } => name.clone(),
            TemplateRef::Stored(entry) => entry.name.clone(),
        }
    }

    /// The explicit sources `create_object_validated` needs. Built-ins resolve
    /// from the crate catalog, so they contribute none.
    pub fn sources(&self) -> Vec<Tree> {
        match self {
            TemplateRef::Builtin { .. } => Vec::new(),
            TemplateRef::Stored(entry) => vec![entry.source.clone()],
        }
    }
}

/// The type id of a one-revision template tree: the key of its Template
/// revision, which `template_tree`/`create_template` set to the template's full
/// multihash link.
///
/// Not `get_genesis_revision` — a standalone Template revision is a type
/// declaration, never a chain root, so `is_genesis` is `false` for it and that
/// accessor returns `None`.
pub fn template_link_of(tree: &Tree) -> Option<RevisionLink> {
    tree.revisions
        .iter()
        .find(|(_, revision)| revision.as_template().is_some())
        .map(|(link, _)| link.clone())
}

// ── Authoring a template ─────────────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct CreateTemplate {
    name: String,
    schema: String,
    #[serde(default)]
    enable_scalar: String,
}

/// `POST /templates` — `Aquafier::create_template`.
///
/// The returned tree is the portable one-revision shape keyed by the template's
/// full multihash, which is exactly what `create_object_validated`,
/// `export_tree`, and linked-tree verification all accept as a source.
pub async fn create(
    State(state): State<SharedState>,
    Form(form): Form<CreateTemplate>,
) -> AppResult<Markup> {
    let name = form.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("a template needs a name"));
    }
    let schema: serde_json::Value = serde_json::from_str(&form.schema)
        .map_err(|e| AppError::bad_request(format!("schema is not valid JSON: {e}")))?;
    let enable_scalar = !form.enable_scalar.is_empty();

    let tree = state
        .with_aquafier_mut(|a| a.create_template(schema.clone(), name.to_string(), enable_scalar))
        .map_err(AppError::sdk)?;

    let link = template_link_of(&tree)
        .ok_or_else(|| AppError::sdk("created template tree carries no Template revision"))?;

    let id = state.next_id("tpl");
    state.put_template(TemplateEntry {
        id,
        name: name.to_string(),
        link,
        source: tree,
        schema,
        origin: TemplateOrigin::Local,
    });

    Ok(panel(&state))
}

// ── Creating a typed object ──────────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct CreateObject {
    template: String,
    payload: String,
    #[serde(default)]
    label: String,
    /// `""` means "start a new tree"; otherwise the id of the tree to append to.
    #[serde(default)]
    append_to: String,
    /// When set, use the unvalidated `create_object` instead, to show what the
    /// validated path is protecting against.
    #[serde(default)]
    unvalidated: String,
}

/// `POST /templates/object` — `create_object_validated`, or `create_object`.
pub async fn create_object(
    State(state): State<SharedState>,
    Form(form): Form<CreateObject>,
) -> AppResult<Markup> {
    let template = TemplateRef::parse(&state, &form.template)?;
    let payload: serde_json::Value = serde_json::from_str(&form.payload)
        .map_err(|e| AppError::bad_request(format!("payload is not valid JSON: {e}")))?;

    let previous: Option<TreeEntry> = if form.append_to.trim().is_empty() {
        None
    } else {
        Some(state.tree(form.append_to.trim())?)
    };
    let previous_tree = previous.as_ref().map(|e| e.tree.clone());

    let unvalidated = !form.unvalidated.is_empty();
    let aquafier = state.aquafier();

    let mut sources = template.sources();
    // Anything already known can also satisfy an ancestor in the derives_from
    // chain, which `create_object_validated` resolves as strictly as the
    // verifier does.
    for extra in state.template_sources() {
        if !sources
            .iter()
            .any(|t| t.revisions.keys().eq(extra.revisions.keys()))
        {
            sources.push(extra);
        }
    }

    let (tree, call) = if unvalidated {
        let tree = aquafier
            .create_object(template.link(), previous_tree, payload, None)
            .map_err(AppError::sdk)?;
        (tree, "create_object")
    } else {
        let tree = aquafier
            .create_object_validated(template.link(), previous_tree, payload, None, &sources)
            .map_err(AppError::sdk)?;
        (tree, "create_object_validated")
    };

    let label = if form.label.trim().is_empty() {
        format!("{} object", template.name())
    } else {
        form.label.trim().to_string()
    };

    // Appending replaces the source tree in place; a fresh object gets an entry.
    let id = match previous {
        Some(entry) => {
            state.update_tree(
                &entry.id,
                tree,
                format!("{call}({}) appended", template.name()),
            )?;
            entry.id
        }
        None => {
            let id = state.next_id("tree");
            state.put_tree(TreeEntry {
                id: id.clone(),
                label,
                origin: Origin::Object,
                tree,
                file: None,
                template_sources: template.sources(),
                journal: vec![format!("{call}({})", template.name())],
            });
            id
        }
    };

    Ok(html! {
        (ui::note_panel(
            &format!("{call} — {}", template.name()),
            true,
            html! {
                p class="muted" {
                    "Type id: " (ui::hash_chip(&template.link()))
                }
                @if unvalidated {
                    p class="muted" {
                        "Created without schema validation. If this type is not one of the "
                        "crate's built-ins, a bad payload will only surface at the receiver's "
                        "verification — which is the gap create_object_validated closes."
                    }
                }
                p {
                    "Filed as " code { (id) } " — "
                    a href={"/trees/" (id)} { "open the tree" }
                    " to inspect its revisions or verify it."
                }
            },
        ))
    })
}

// ── Views ────────────────────────────────────────────────────────────────

/// `GET /panel/templates` — the fragment htmx swaps after a mutation.
pub async fn fragment(State(state): State<SharedState>) -> Markup {
    panel(&state)
}

/// `GET /templates` — the full page.
pub async fn page(State(state): State<SharedState>) -> Markup {
    let body = html! {
        (ui::section(
            "templates",
            "3",
            "Templates and typed objects",
            "A typed object names its type by hash and nothing else, so a payload is only as \
             trustworthy as the template a verifier can resolve for it. Author one here, then \
             compare validated against unvalidated creation.",
            panel(&state),
        ))
        (ui::page_nav("templates"))
    };
    ui::page("templates", "Templates", body)
}

const SAMPLE_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["invoice_id", "amount_cents", "currency"],
  "properties": {
    "invoice_id":   { "type": "string" },
    "amount_cents": { "type": "integer", "minimum": 1 },
    "currency":     { "type": "string", "enum": ["EUR", "USD"] },
    "memo":         { "type": "string" }
  }
}"#;

const SAMPLE_PAYLOAD: &str = r#"{
  "invoice_id": "INV-2026-0042",
  "amount_cents": 129900,
  "currency": "EUR",
  "memo": "Q3 retainer"
}"#;

/// The `<select>` of everything an object can be typed against.
pub fn template_select(state: &SharedState, name: &str, id: &str) -> Markup {
    let resolvable: Vec<_> = Aquafier::builtin_template_hashes().to_vec();
    let stored = state.templates();
    html! {
        select name=(name) id=(id) {
            optgroup label="built-in (resolvable from the crate catalog)" {
                @for (tname, digest) in &resolvable {
                    option value={"builtin:" (hex::encode(digest))} { (tname) }
                }
            }
            @if !stored.is_empty() {
                optgroup label="authored here / imported from the registry" {
                    @for entry in &stored {
                        option value={"stored:" (entry.id)} {
                            (entry.name)
                            @if let TemplateOrigin::Registry { qualified_name, .. } = &entry.origin {
                                " — " (qualified_name)
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn panel(state: &SharedState) -> Markup {
    let shipped = Aquafier::shipped_template_hashes();
    let resolvable: Vec<[u8; 32]> = Aquafier::builtin_template_hashes()
        .iter()
        .map(|(_, d)| *d)
        .collect();
    let stored = state.templates();
    let trees = state.trees();

    html! {
        div id="templates-panel" {
            div class="split" {
                form class="stack" hx-post="/templates" hx-target="#templates-panel"
                     hx-swap="outerHTML" {
                    fieldset {
                        legend { "Author a template — create_template" }
                        div {
                            label for="tpl-name" { "Name" }
                            input id="tpl-name" name="name" value="invoice" {}
                        }
                        div {
                            label for="tpl-schema" { "JSON Schema for the payload" }
                            textarea id="tpl-schema" name="schema" rows="10" { (SAMPLE_SCHEMA) }
                        }
                        label {
                            input type="checkbox" name="enable_scalar" value="1" {}
                            " enable scalar method (tree method is required for field-level redaction)"
                        }
                        button class="primary" type="submit" { "Create template" }
                        span class="spinner" { "…" }
                    }
                }

                form class="stack" hx-post="/templates/object" hx-target="#template-output"
                     hx-swap="innerHTML" {
                    fieldset {
                        legend { "Create a typed object — create_object_validated" }
                        div {
                            label for="obj-template" { "Type" }
                            (template_select(state, "template", "obj-template"))
                        }
                        div {
                            label for="obj-payload" { "Payload" }
                            textarea id="obj-payload" name="payload" rows="8" { (SAMPLE_PAYLOAD) }
                        }
                        div {
                            label for="obj-label" { "Label" }
                            input id="obj-label" name="label" placeholder="Q3 invoice" {}
                        }
                        div {
                            label for="obj-append" { "Append to an existing tree" }
                            select id="obj-append" name="append_to" {
                                option value="" { "— start a new tree —" }
                                @for tree in &trees { option value=(tree.id) { (tree.label) } }
                            }
                        }
                        label {
                            input type="checkbox" name="unvalidated" value="1" {}
                            " skip validation (use create_object instead)"
                        }
                        button class="primary" type="submit" { "Create object" }
                        span class="spinner" { "…" }
                    }
                }
            }

            div id="template-output" {}

            @if !stored.is_empty() {
                h3 { "Templates in this workbench" }
                table {
                    thead { tr { th { "Name" } th { "Source" } th { "Type id (bare digest)" } th { "Schema" } } }
                    tbody {
                        @for entry in &stored {
                            tr {
                                td { (entry.name) }
                                td {
                                    @match &entry.origin {
                                        TemplateOrigin::Local => {
                                            (ui::badge("authored here", "badge-neutral"))
                                        }
                                        TemplateOrigin::Registry { qualified_name, publisher_did } => {
                                            (ui::badge("registry", "badge-accent"))
                                            div class="muted" {
                                                (qualified_name) " · " (ui::short_str(publisher_did, 14))
                                            }
                                        }
                                    }
                                }
                                td { code class="hash" title=(entry.bare_hex()) {
                                    (ui::short_str(&entry.bare_hex(), 10))
                                } }
                                td {
                                    details {
                                        summary class="muted" { "payload schema" }
                                        pre class="json" {
                                            (serde_json::to_string_pretty(&entry.schema)
                                                .unwrap_or_else(|_| entry.schema.to_string()))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            h3 { "Shipped template ledger — shipped_template_hashes()" }
            p class="muted" {
                "Every template this crate ships. The ones marked "
                em { "resolvable" } " are in the verification catalog, so objects of "
                "those types validate with no side inputs. The rest ship but must be "
                "supplied as a template source (or embedded by " code { "export_tree" }
                ") before a verifier can check a payload against them."
            }
            table {
                thead { tr { th { "Template" } th { "Resolution" } th { "Bare digest" } } }
                tbody {
                    @for (name, digest) in shipped {
                        tr {
                            td { code { (name) } }
                            td {
                                @if resolvable.contains(digest) {
                                    (ui::badge("resolvable", "badge-ok"))
                                } @else {
                                    (ui::badge("ships only", "badge-warn"))
                                }
                            }
                            td { code class="hash" title=(hex::encode(digest)) {
                                (ui::short_str(&hex::encode(digest), 10))
                            } }
                        }
                    }
                }
            }
        }
    }
}
