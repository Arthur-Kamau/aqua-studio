//! One error type for every handler, rendered as an htmx-swappable fragment.
//!
//! Handlers return `Result<Markup, AppError>`; a failure is not a dead 500 page
//! but a red panel that lands in the same target the success would have, so the
//! user sees *why* the SDK refused an operation. Most of the interesting output
//! of this app is a refusal (schema violation, unresolved template, redaction of
//! `/nonce`), so the error path is a first-class view.

use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use maud::html;

#[derive(Debug)]
pub struct AppError {
    pub kind: &'static str,
    pub message: String,
}

impl AppError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// The caller asked for something that does not exist in the workbench.
    pub fn not_found(what: impl Into<String>) -> Self {
        Self::new("not found", what)
    }

    /// The request was well-formed but the inputs do not make sense together.
    pub fn bad_request(what: impl Into<String>) -> Self {
        Self::new("bad request", what)
    }

    /// The SDK said no. This is the interesting case.
    pub fn sdk(err: impl std::fmt::Display) -> Self {
        Self::new("sdk", err.to_string())
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for AppError {}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let markup = html! {
            div class="panel panel-error" {
                div class="panel-head" {
                    span class="badge badge-fail" { "refused" }
                    span class="panel-title" { (self.kind) }
                }
                pre class="errtext" { (self.message) }
            }
        };
        // 200, deliberately: htmx swaps 2xx by default, and the fragment above
        // IS the answer to the request. A 4xx here would need extra client
        // wiring to render the very thing the user asked to see.
        (StatusCode::OK, Html(markup.into_string())).into_response()
    }
}

pub type AppResult<T> = std::result::Result<T, AppError>;
