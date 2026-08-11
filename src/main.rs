//! Aqua Studio — a Rust + htmx workbench over `aqua-rs-sdk-core`.
//!
//! Six feature pages, one per capability area of the SDK:
//!
//! 1. `/identities` — Ed25519 / P-256 / secp256k1 signers and the DIDs they resolve to
//! 2. `/trees`      — genesis, signing, verification (async and sync), linking, export
//! 3. `/templates`  — the shipped catalog, authoring a template, typed objects
//! 4. `/disclosure` — redaction, disclosure profiles, selective trees
//! 5. `/registry`   — subscribing to an `aqua-template-registry` publisher
//! 6. `/audit`      — the t1–t8 agentic audit family, end to end
//!
//! Each page is a full server-rendered document. Within a page, htmx swaps the
//! individual `<div id="…-panel">` targets in place — fragments live under
//! `/panel/…` so a page URL is never ambiguous with the fragment that refreshes
//! it, and a swap never reaches across pages.

mod error;
mod routes;
mod state;
mod ui;

use std::sync::Arc;

use axum::extract::State;
use axum::routing::{delete, get, post};
use axum::Router;
use maud::{html, Markup};
use tower_http::trace::TraceLayer;

use crate::state::{AppState, SharedState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aqua_studio=info,tower_http=warn".into()),
        )
        .init();

    let state: SharedState = Arc::new(AppState::new()?);
    let app = router(state);

    let addr = std::env::var("AQUA_STUDIO_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("aqua-studio listening on http://{addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

fn router(state: SharedState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/static/htmx.min.js", get(htmx))
        // ── pages ────────────────────────────────────────────────────────
        .route("/identities", get(routes::identities::page))
        .route("/trees", get(routes::trees::page))
        .route("/trees/{id}", get(routes::trees::detail_page))
        .route("/templates", get(routes::templates::page))
        .route("/disclosure", get(routes::disclosure::page))
        .route("/registry", get(routes::registry::page))
        .route("/audit", get(routes::audit::page))
        // ── htmx fragments ───────────────────────────────────────────────
        .route("/panel/identities", get(routes::identities::fragment))
        .route("/panel/trees", get(routes::trees::fragment))
        .route("/panel/templates", get(routes::templates::fragment))
        .route("/panel/registry", get(routes::registry::fragment))
        .route(
            "/panel/disclosure/revisions",
            get(routes::disclosure::revisions),
        )
        // ── actions ──────────────────────────────────────────────────────
        .route("/identities", post(routes::identities::create))
        .route("/identities/{id}", delete(routes::identities::delete))
        .route("/trees", post(routes::trees::create))
        .route("/trees/sign", post(routes::trees::sign))
        .route("/trees/link", post(routes::trees::link))
        .route("/trees/export", post(routes::trees::export))
        .route("/trees/{id}", delete(routes::trees::delete))
        .route("/trees/{id}/verify", post(routes::trees::verify))
        .route("/trees/{id}/verify-sync", post(routes::trees::verify_sync))
        .route("/trees/{id}/undo", post(routes::trees::undo))
        .route("/trees/{id}/export.json", get(routes::trees::download))
        .route("/templates", post(routes::templates::create))
        .route("/templates/object", post(routes::templates::create_object))
        .route("/disclosure/redact", post(routes::disclosure::redact))
        .route("/disclosure/export", post(routes::disclosure::export))
        .route("/registry/config", post(routes::registry::configure))
        .route("/registry/probe", post(routes::registry::probe))
        .route("/registry/sync", post(routes::registry::sync))
        .route("/audit/run", post(routes::audit::run))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// htmx is vendored rather than pulled from a CDN so the workbench runs with no
/// network at all — which matters, since the registry panel is the only part
/// that is supposed to talk to anything.
async fn htmx() -> impl axum::response::IntoResponse {
    (
        [("content-type", "application/javascript; charset=utf-8")],
        include_str!("../static/htmx.min.js"),
    )
}

/// One tile per feature, with a live count so the home page reports the state
/// of the workbench rather than being a bare menu.
struct Tile {
    path: &'static str,
    number: &'static str,
    title: &'static str,
    blurb: &'static str,
    status: String,
    calls: &'static [&'static str],
}

async fn home(State(state): State<SharedState>) -> Markup {
    let identities = state.identities().len();
    let trees = state.trees().len();
    let templates = state.templates().len();
    let registry = state.registry_config();

    let plural = |n: usize, one: &str, many: &str| {
        if n == 1 {
            format!("1 {one}")
        } else {
            format!("{n} {many}")
        }
    };

    let tiles = [
        Tile {
            path: "/identities",
            number: "1",
            title: "Signing identities",
            blurb: "Three signature suites and the DID methods they resolve to. A signature \
                    revision carries no key by reference — the verifier recovers the signer.",
            status: if identities == 0 {
                "no keys yet — start here".to_string()
            } else {
                plural(identities, "key", "keys")
            },
            calls: &["generate_ed25519", "derive_did", "derive_did_pkh"],
        },
        Tile {
            path: "/trees",
            number: "2",
            title: "Aqua trees",
            blurb: "Hash bytes into a genesis revision, sign it, run the full verification \
                    pipeline, anchor trees together, and export a self-descriptive artifact.",
            status: if trees == 0 {
                "no trees yet".to_string()
            } else {
                plural(trees, "tree", "trees")
            },
            calls: &[
                "create_genesis_revision",
                "sign_aqua_tree",
                "verify_aqua_tree",
                "link_aqua_tree",
                "export_tree",
            ],
        },
        Tile {
            path: "/templates",
            number: "3",
            title: "Templates and typed objects",
            blurb: "A typed object names its type by hash alone. Author a template, then see \
                    what validated creation catches that unvalidated creation does not.",
            status: if templates == 0 {
                "built-in catalog only".to_string()
            } else {
                plural(templates, "template", "templates") + " beyond the built-ins"
            },
            calls: &[
                "create_template",
                "create_object_validated",
                "shipped_template_hashes",
            ],
        },
        Tile {
            path: "/disclosure",
            number: "4",
            title: "Selective disclosure",
            blurb: "Withhold payload fields while the revision hash stays provable — by preset, \
                    by lineage-classified profile, or by explicit path list.",
            status: if trees == 0 {
                "needs a tree first".to_string()
            } else {
                format!("{trees} tree(s) available")
            },
            calls: &[
                "redact_revision",
                "verify_redacted_revision",
                "export_selective_tree",
            ],
        },
        Tile {
            path: "/registry",
            number: "5",
            title: "Template registry",
            blurb: "Follow one publisher DID, verify its signed feed head, and import only what \
                    the local pin file allows. The distribution layer the SDK leaves out.",
            status: if registry.publisher_did.is_empty() {
                "no publisher configured".to_string()
            } else {
                format!("following {}", ui::short_str(&registry.publisher_did, 12))
            },
            calls: &["Subscriber::sync", "ImportPolicy", "PinMode"],
        },
        Tile {
            path: "/audit",
            number: "6",
            title: "Agentic audit trail",
            blurb: "One turn of an AI agent as ten separately signed trees across four keys, \
                    sealed with a Merkle commitment over every artifact.",
            status: "t1–t8 walkthrough".to_string(),
            calls: &["t1–t8 templates", "merkle::merkle_root", "AuditRoundAnchor"],
        },
    ];

    let body = html! {
        div class="lede" {
            h1 { "A workbench over " code { "aqua-rs-sdk-core" } }
            p class="muted" {
                "Six pages, one per capability area. Every button is a single SDK call, named \
                 in the interface, with the SDK's own verification log rendered verbatim. \
                 Nothing is mocked: when a page says " em { "verified" } ", "
                code { "verify_aqua_tree" } " returned " code { "Verified" } "."
            }
            p class="muted" {
                "Work through them in order the first time — each page uses what the previous \
                 one produced."
            }
        }
        div class="tiles" {
            @for tile in &tiles {
                a class="tile" href=(tile.path) {
                    div class="tile-head" {
                        span class="card-num" { (tile.number) }
                        h2 { (tile.title) }
                        (ui::badge(&tile.status, "badge-neutral"))
                    }
                    p { (tile.blurb) }
                    div class="tile-calls" {
                        @for call in tile.calls { code { (call) } }
                    }
                }
            }
        }
    };

    ui::page("", "Aqua Studio", body)
}
