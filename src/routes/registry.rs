//! Panel 5 — subscribing to an `aqua-template-registry`.
//!
//! `aqua-rs-sdk-core` deliberately has no registry client: it knows how to hash,
//! sign, and verify a template and says nothing about how you find one. This
//! panel is the other half — a subscriber that polls one publisher's feed,
//! checks the signed feed head, imports only what the local trust policy pins,
//! and hands the resulting template trees back to the SDK as sources.
//!
//! Everything it writes (the pin file, the cursor, the store) lives in a temp
//! directory that dies with the process, because a trust policy you never had
//! to look at is a trust policy you did not make.

use axum::extract::{Form, State};
use maud::{html, Markup};

use aqua_template_registry::httpclient::RegistryClient;
use aqua_template_registry::model::Stats;
use aqua_template_registry::trust::PinMode;
use aqua_template_registry::{ImportPolicy, ImportStore, PublisherEntry, Subscriber};

use crate::error::{AppError, AppResult};
use crate::state::{RegistryConfig, SharedState, TemplateEntry, TemplateOrigin};
use crate::ui;

#[derive(serde::Deserialize)]
pub struct ConfigForm {
    url: String,
    publisher_did: String,
    #[serde(default)]
    approve_new: String,
    #[serde(default)]
    max_head_age_secs: String,
}

/// `POST /registry/config` — remember where to poll and whom to trust.
pub async fn configure(
    State(state): State<SharedState>,
    Form(form): Form<ConfigForm>,
) -> AppResult<Markup> {
    let url = form.url.trim();
    if url.is_empty() {
        return Err(AppError::bad_request("registry URL is required"));
    }
    let did = form.publisher_did.trim();
    if !did.is_empty() && !did.starts_with("did:") {
        return Err(AppError::bad_request(
            "a publisher is identified by a DID — it must start with 'did:'",
        ));
    }
    let max_head_age_secs = form
        .max_head_age_secs
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0);

    state.set_registry_config(RegistryConfig {
        url: url.to_string(),
        publisher_did: did.to_string(),
        approve_new: !form.approve_new.is_empty(),
        max_head_age_secs,
    });
    Ok(panel(&state))
}

/// `POST /registry/probe` — is anything listening, and what does it hold?
pub async fn probe(State(state): State<SharedState>) -> AppResult<Markup> {
    let config = state.registry_config();
    let client = RegistryClient::new(&config.url).map_err(AppError::sdk)?;

    if !client.healthy().await {
        return Ok(ui::note_panel(
            "registry unreachable",
            false,
            html! {
                p { "No healthy registry at " code { (config.url) } "." }
                p class="muted" {
                    "Start one next to this app: "
                    code { "cargo run --bin registryd" }
                    " in a checkout of aqua-template-registry, then "
                    code { "cargo run --bin publish-audit-set" }
                    " to seed the inblockio audit templates."
                }
            },
        ));
    }

    let stats: Stats = client.get_json("/stats").await.map_err(AppError::sdk)?;
    Ok(ui::note_panel(
        "registry reachable",
        true,
        html! {
            table {
                thead { tr { th { "head seq" } th { "vendors" } th { "templates" }
                             th { "aliases" } th { "publishers" } } }
                tbody { tr {
                    td { (stats.head_seq) } td { (stats.vendors) } td { (stats.templates) }
                    td { (stats.aliases) } td { (stats.publishers) }
                } }
            }
            p class="muted" {
                "Pick a publisher DID from " code { "GET /vendors" } " on that registry, "
                "put it in the field above, and sync."
            }
        },
    ))
}

/// `POST /registry/sync` — one poll of the publisher's feed.
///
/// The policy is rebuilt from the panel every time rather than kept around:
/// widening an allow-list should be a visible act, not a leftover.
pub async fn sync(State(state): State<SharedState>) -> AppResult<Markup> {
    let config = state.registry_config();
    if config.publisher_did.is_empty() {
        return Err(AppError::bad_request(
            "set a publisher DID first — a subscriber follows one publisher, never 'everyone'",
        ));
    }

    let mut policy = ImportPolicy::empty();
    policy.allow_publisher_entry(PublisherEntry {
        did: config.publisher_did.clone(),
        source: Some(config.url.clone()),
        verified_by: Some("aqua-studio operator".to_string()),
        verified_on: None,
        note: Some("added from the Aqua Studio registry panel".to_string()),
    });
    policy.set_max_head_age_secs(config.max_head_age_secs);

    let policy_path = state.workspace.policy_path();
    policy.save(&policy_path).map_err(AppError::sdk)?;

    let store = ImportStore::open(state.workspace.store_dir()).map_err(AppError::sdk)?;
    let mut subscriber = Subscriber::new(
        &config.url,
        &config.publisher_did,
        store,
        policy,
        Some(policy_path),
        state.workspace.state_path(),
    )
    .map_err(AppError::sdk)?;

    let mode = if config.approve_new {
        PinMode::ApproveNew
    } else {
        PinMode::PinnedOnly
    };

    let report = match subscriber.sync(mode).await {
        Ok(report) => report,
        Err(e) => {
            state.push_registry_log(format!("sync failed [{}]: {e}", e.code()));
            return Ok(ui::note_panel(
                &format!("sync refused [{}]", e.code()),
                false,
                html! {
                    pre class="errtext" { (e.to_string()) }
                    p class="muted" {
                        "A failed head check aborts the whole sync: if the view the registry "
                        "just served cannot be trusted, nothing from it is imported and the "
                        "cursor does not move."
                    }
                },
            ));
        }
    };

    // Adopt what was imported: each stored template becomes a usable type in
    // the templates panel, keyed by its full multihash link.
    let store = subscriber.store();
    let mut adopted = 0usize;
    for imported in &report.imported {
        let tree = match store.template_tree(&imported.template_hash) {
            Ok(tree) => tree,
            Err(e) => {
                state.push_registry_log(format!(
                    "{} imported but its tree would not load: {e}",
                    imported.qualified_name
                ));
                continue;
            }
        };
        let Some(link) = crate::routes::templates::template_link_of(&tree) else {
            state.push_registry_log(format!(
                "{} imported but its tree carries no Template revision",
                imported.qualified_name
            ));
            continue;
        };
        let schema = store
            .definition(&imported.template_hash)
            .ok()
            .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
            .unwrap_or(serde_json::Value::Null);

        let id = state.next_id("tpl");
        state.put_template(TemplateEntry {
            id,
            name: imported.name.clone(),
            link,
            source: tree,
            schema,
            origin: TemplateOrigin::Registry {
                qualified_name: imported.qualified_name.clone(),
                publisher_did: imported.publisher_did.clone(),
            },
        });
        adopted += 1;
    }

    state.push_registry_log(format!(
        "sync: examined {}, imported {}, already present {}, rejected {}, cursor {}",
        report.examined,
        report.imported.len(),
        report.already_present,
        report.rejected.len(),
        report.cursor
    ));

    let ok = report.rejected.is_empty();
    let from_registry = state
        .templates()
        .iter()
        .filter(|t| matches!(t.origin, TemplateOrigin::Registry { .. }))
        .count();
    Ok(html! {
        (ui::note_panel(
            &format!("sync — {} imported, {} adopted as usable types", report.imported.len(), adopted),
            ok,
            html! {
                p class="muted" {
                    "examined " (report.examined) " feed entries · "
                    (report.already_present) " already present · cursor now " (report.cursor)
                }

                @match &report.head {
                    Some(head) if head.is_bootstrapping() => p {
                        (ui::badge("bootstrapping", "badge-warn"))
                        " This publisher has never signed a feed head. Until one exists, "
                        "withholding and reordering are undetectable — you are trusting the "
                        "registry's word about what was published."
                    },
                    Some(head) => @if let Some(v) = head.verified() {
                        p {
                            (ui::badge("head verified", "badge-ok"))
                            " covers " (v.head_seq) " entries, root "
                            code class="hash" title=(v.merkle_root) { (ui::short_str(&v.merkle_root, 10)) }
                            ", committed at " (v.covered_at)
                        }
                    },
                    None => p class="muted" { "No feed head was returned." },
                }

                @if !report.newly_pinned.is_empty() {
                    h3 { "Newly pinned" }
                    p class="muted" {
                        "Written to the policy file — from now on these names are held to "
                        "these exact hashes."
                    }
                    ul { @for name in &report.newly_pinned { li { code { (name) } } } }
                }

                @if !report.imported.is_empty() {
                    h3 { "Imported" }
                    table {
                        thead { tr { th { "Qualified name" } th { "Template hash" }
                                     th { "Publisher" } th { "Pinned" } } }
                        tbody {
                            @for t in &report.imported {
                                tr {
                                    td {
                                        code { (t.qualified_name) }
                                        @if let Some(d) = &t.description {
                                            div class="muted" { (ui::short_str(d, 60)) }
                                        }
                                    }
                                    td { code class="hash" title=(t.template_hash) {
                                        (ui::short_str(&t.template_hash, 10))
                                    } }
                                    td class="muted" { (ui::short_str(&t.publisher_did, 12)) }
                                    td {
                                        @if t.newly_pinned {
                                            (ui::badge("new pin", "badge-warn"))
                                        } @else {
                                            (ui::badge("pinned", "badge-ok"))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                @if !report.rejected.is_empty() {
                    h3 { "Rejected" }
                    table {
                        thead { tr { th { "seq" } th { "Name" } th { "Reason" } } }
                        tbody {
                            @for r in &report.rejected {
                                tr {
                                    td class="muted" { (r.seq) }
                                    td { code { (r.qualified_name) } }
                                    td {
                                        (ui::badge(r.rejection.code(), "badge-fail"))
                                        div class="muted" { (r.rejection.to_string()) }
                                    }
                                }
                            }
                        }
                    }
                }
                @if adopted > 0 {
                    p {
                        (adopted) " template(s) are now usable types — "
                        a href="/templates" { "create an object against one →" }
                    }
                } @else if from_registry > 0 {
                    // Nothing new to adopt: either the cursor has caught up with
                    // the feed or every entry was already in the store. Either
                    // way, point at what is already usable.
                    p class="muted" {
                        "Nothing new on this feed. The "
                        a href="/templates" { "templates page" }
                        " already lists " (from_registry) " imported from this registry."
                    }
                }
            },
        ))
    })
}

/// `GET /panel/registry` — the fragment htmx swaps after a config change.
pub async fn fragment(State(state): State<SharedState>) -> Markup {
    panel(&state)
}

/// `GET /registry` — the full page.
pub async fn page(State(state): State<SharedState>) -> Markup {
    let body = html! {
        (ui::section(
            "registry",
            "5",
            "Template registry",
            "aqua-rs-sdk-core deliberately has no registry client: it knows how to hash, sign \
             and verify a template, and says nothing about how you find one. This is the other \
             half — follow one publisher DID, check its signed feed head, import what your pin \
             file allows.",
            panel(&state),
        ))
        (ui::page_nav("registry"))
    };
    ui::page("registry", "Registry", body)
}

pub fn panel(state: &SharedState) -> Markup {
    let config = state.registry_config();
    let log = state.registry_log();
    html! {
        div id="registry-panel" {
            form class="stack" hx-post="/registry/config" hx-target="#registry-panel"
                 hx-swap="outerHTML" {
                fieldset {
                    legend { "Subscription" }
                    div class="row" {
                        div class="grow" {
                            label for="reg-url" { "Registry base URL" }
                            input id="reg-url" name="url" value=(config.url) {}
                        }
                        div class="grow" {
                            label for="reg-did" { "Publisher DID to follow" }
                            input id="reg-did" name="publisher_did" value=(config.publisher_did)
                                  placeholder="did:key:z6Mk…" {}
                        }
                        div {
                            label for="reg-age" { "Max head age (s)" }
                            input id="reg-age" name="max_head_age_secs" size="8"
                                  value=(config.max_head_age_secs.map(|n| n.to_string()).unwrap_or_default())
                                  placeholder="none" {}
                        }
                    }
                    label {
                        input type="checkbox" name="approve_new" value="1"
                              checked[config.approve_new] {}
                        " ApproveNew — accept not-yet-pinned templates and write the pins. "
                        "Unchecked is PinnedOnly, which can never widen what gets imported."
                    }
                    div class="row" {
                        button type="submit" hx-post="/registry/config"
                               hx-target="#registry-panel" hx-swap="outerHTML" { "Save subscription" }
                        button type="button" hx-post="/registry/probe" hx-target="#registry-output"
                               hx-swap="innerHTML" { "Probe registry" }
                        button class="primary" type="button" hx-post="/registry/sync"
                               hx-target="#registry-output" hx-swap="innerHTML" { "Sync now" }
                        span class="spinner" { "…" }
                    }
                }
            }

            div id="registry-output" {}

            @if !log.is_empty() {
                h3 { "Subscription log" }
                ol class="logs" {
                    @for line in log.iter().rev() {
                        li class="log log-info" { span class="log-text" { (line) } }
                    }
                }
            }

            p class="muted" {
                "Trust policy lives in " code { (state.workspace.policy_path().display().to_string()) }
                " and the cursor in " code { (state.workspace.state_path().display().to_string()) }
                " — both discarded when this process exits."
            }
        }
    }
}
