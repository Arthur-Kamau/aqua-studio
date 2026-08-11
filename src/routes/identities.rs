//! Panel 1 — signing identities.
//!
//! Exercises the three signer suites the crate ships with the `native` feature
//! on, and the DID methods they resolve to. A signature revision does not carry
//! a public key by reference; the verifier *recovers* the signer from the
//! signature, so the DID shown here is exactly what `verify_aqua_tree` will
//! derive later.

use axum::extract::{Form, Path, State};
use maud::{html, Markup};

use crate::error::AppResult;
use crate::state::{Algo, Identity, SharedState};
use crate::ui;

#[derive(serde::Deserialize)]
pub struct CreateIdentity {
    label: String,
    algo: Algo,
}

pub async fn create(
    State(state): State<SharedState>,
    Form(form): Form<CreateIdentity>,
) -> AppResult<Markup> {
    let label = if form.label.trim().is_empty() {
        format!("{} key", form.algo.label())
    } else {
        form.label.trim().to_string()
    };
    let id = state.next_id("id");
    let identity = Identity::generate(id, label, form.algo)?;
    state.add_identity(identity);
    Ok(panel(&state))
}

pub async fn delete(State(state): State<SharedState>, Path(id): Path<String>) -> Markup {
    state.remove_identity(&id);
    panel(&state)
}

/// `GET /panel/identities` — the fragment htmx swaps after a mutation.
pub async fn fragment(State(state): State<SharedState>) -> Markup {
    panel(&state)
}

/// `GET /identities` — the full page.
pub async fn page(State(state): State<SharedState>) -> Markup {
    let body = html! {
        (ui::section(
            "identities",
            "1",
            "Signing identities",
            "Ed25519, P-256 and secp256k1 keys. A signature revision carries no key by \
             reference — the verifier recovers the signer from the signature itself, so the \
             DID shown here is exactly what verification will derive later.",
            panel(&state),
        ))
        (ui::page_nav("identities"))
    };
    ui::page("identities", "Identities", body)
}

pub fn panel(state: &SharedState) -> Markup {
    let identities = state.identities();
    html! {
        div id="identities-panel" {
            form class="row" hx-post="/identities" hx-target="#identities-panel"
                 hx-swap="outerHTML" {
                div class="grow" {
                    label for="id-label" { "Label" }
                    input id="id-label" name="label" placeholder="agent key" {}
                }
                div {
                    label for="id-algo" { "Suite" }
                    select id="id-algo" name="algo" {
                        option value="ed25519" { "Ed25519 → did:key" }
                        option value="p256" { "P-256 → did:key" }
                        option value="secp256k1" { "secp256k1 → did:pkh (EIP-191)" }
                    }
                }
                button class="primary" type="submit" { "Generate key" }
                span class="spinner" { "…" }
            }

            @if identities.is_empty() {
                p class="empty" { "No identities yet. Generate one — signing needs a key." }
            } @else {
                table {
                    thead {
                        tr { th { "Label" } th { "Suite" } th { "DID" } th { "Account" } th {} }
                    }
                    tbody {
                        @for identity in &identities {
                            tr {
                                td { (identity.label) }
                                td {
                                    (ui::badge(identity.algo.label(), "badge-accent"))
                                    div class="muted" { (identity.algo.did_method()) }
                                }
                                td { code class="hash" title=(identity.did) {
                                    (ui::short_str(&identity.did, 18))
                                } }
                                td {
                                    @match &identity.address {
                                        Some(addr) => code class="hash" title=(addr) {
                                            (ui::short_str(addr, 8))
                                        },
                                        None => span class="muted" { "—" },
                                    }
                                }
                                td class="actions" {
                                    button class="small danger"
                                        hx-delete={"/identities/" (identity.id)}
                                        hx-target="#identities-panel" hx-swap="outerHTML" {
                                        "forget"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A `<select>` of the current identities, reused by every panel that signs.
pub fn identity_select(state: &SharedState, name: &str, id: &str) -> Markup {
    let identities = state.identities();
    html! {
        select name=(name) id=(id) {
            @if identities.is_empty() {
                option value="" { "— no identities —" }
            }
            @for identity in &identities {
                option value=(identity.id) {
                    (identity.label) " (" (identity.algo.slug()) ")"
                }
            }
        }
    }
}
