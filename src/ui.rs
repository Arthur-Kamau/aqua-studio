//! The page shell, the stylesheet, and the markup fragments shared by more
//! than one panel.

use std::str::FromStr;

use aqua_rs_sdk_core::primitives::log::LogType;
use aqua_rs_sdk_core::primitives::RevisionLink;
use aqua_rs_sdk_core::schema::AnyRevision;
use aqua_rs_sdk_core::{Aquafier, VerificationResult};
use maud::{html, Markup, PreEscaped, DOCTYPE};

/// Abbreviate a hash for display without losing the ability to copy it: the
/// full value stays in `title` and in the `data-full` attribute.
pub fn short_hash(link: &RevisionLink) -> String {
    let s = link.to_string();
    if s.len() <= 20 {
        return s;
    }
    format!("{}…{}", &s[..10], &s[s.len() - 6..])
}

pub fn short_str(s: &str, keep: usize) -> String {
    if s.chars().count() <= keep * 2 + 1 {
        return s.to_string();
    }
    let head: String = s.chars().take(keep).collect();
    let tail: String = s
        .chars()
        .skip(s.chars().count().saturating_sub(keep))
        .collect();
    format!("{head}…{tail}")
}

/// A monospace hash chip that reveals the full value on hover.
pub fn hash_chip(link: &RevisionLink) -> Markup {
    let full = link.to_string();
    html! { code class="hash" title=(full) { (short_hash(link)) } }
}

pub fn badge(text: &str, class: &str) -> Markup {
    html! { span class={"badge " (class)} { (text) } }
}

/// The structural kind of a revision — which of the four things it is.
pub fn revision_kind(revision: &AnyRevision) -> &'static str {
    match revision {
        AnyRevision::Typed(_) => "object",
        AnyRevision::Template(_) => "template",
        AnyRevision::Signature(_) => "signature",
        AnyRevision::Anchor(_) => "anchor",
    }
}

/// The revision's *type*, resolved to a name where the crate knows the hash.
///
/// `AnyRevision::get_revision_type` returns the type link, not a label — for a
/// typed object that link is the whole point, but a hash is not a column
/// heading, so built-ins are named and everything else is abbreviated.
pub fn revision_type_name(revision: &AnyRevision) -> String {
    let raw = revision.get_revision_type();
    let named = RevisionLink::from_str(&raw)
        .ok()
        .and_then(|link| link.bare_digest())
        .and_then(|digest| Aquafier::builtin_template_name(&digest));

    match named {
        Some(name) => name.to_string(),
        None => short_str(&raw, 10),
    }
}

/// Render a `VerificationResult`: the outcome badge plus the SDK's own log
/// stream, which is where the interesting detail lives on a failure.
pub fn verification_panel(title: &str, result: &VerificationResult) -> Markup {
    let verified = result.is_verified();
    let warnings = result.warnings().len();
    html! {
        div class={"panel " @if verified { "panel-ok" } @else { "panel-error" }} {
            div class="panel-head" {
                @if verified {
                    (badge("verified", "badge-ok"))
                } @else {
                    (badge("not verified", "badge-fail"))
                }
                span class="panel-title" { (title) }
                @if warnings > 0 {
                    (badge(&format!("{warnings} warning(s)"), "badge-warn"))
                }
            }
            @if result.logs.is_empty() {
                p class="muted" { "No log output." }
            } @else {
                ol class="logs" {
                    @for entry in &result.logs {
                        li class={"log log-" (log_class(&entry.log_type))} {
                            span class="log-emoji" { (entry.log_type.emoji()) }
                            span class="log-text" { (entry.log.trim()) }
                        }
                    }
                }
            }
        }
    }
}

fn log_class(t: &LogType) -> &'static str {
    match t {
        LogType::Error | LogType::FinalError => "err",
        LogType::Warning => "warn",
        LogType::Success => "ok",
        LogType::Hint => "hint",
        _ => "info",
    }
}

/// A neutral result panel for operations that are not verifications.
pub fn note_panel(title: &str, ok: bool, body: Markup) -> Markup {
    html! {
        div class={"panel " @if ok { "panel-ok" } @else { "panel-error" }} {
            div class="panel-head" {
                @if ok { (badge("ok", "badge-ok")) } @else { (badge("refused", "badge-fail")) }
                span class="panel-title" { (title) }
            }
            (body)
        }
    }
}

pub fn section(id: &str, number: &str, title: &str, blurb: &str, body: Markup) -> Markup {
    html! {
        section class="card" id=(id) {
            header class="card-head" {
                span class="card-num" { (number) }
                div {
                    h2 { (title) }
                    p class="muted" { (blurb) }
                }
            }
            div class="card-body" { (body) }
        }
    }
}

/// The six feature pages, in the order they make sense to work through:
/// `(path, nav key, number, short label, page title)`.
pub const NAV: &[(&str, &str, &str, &str)] = &[
    ("/identities", "identities", "1", "Identities"),
    ("/trees", "trees", "2", "Trees"),
    ("/templates", "templates", "3", "Templates"),
    ("/disclosure", "disclosure", "4", "Disclosure"),
    ("/registry", "registry", "5", "Registry"),
    ("/audit", "audit", "6", "Audit trail"),
];

/// Previous/next links along [`NAV`], so a first-time reader can walk the six
/// features in order without going back to the home page each time.
pub fn page_nav(active: &str) -> Markup {
    let index = NAV.iter().position(|(_, key, _, _)| *key == active);
    html! {
        div class="pagenav" {
            div {
                @if let Some(i) = index {
                    @if i > 0 {
                        @let (path, _, number, label) = NAV[i - 1];
                        a href=(path) { "← " (number) " · " (label) }
                    }
                }
            }
            div {
                @if let Some(i) = index {
                    @if i + 1 < NAV.len() {
                        @let (path, _, number, label) = NAV[i + 1];
                        a href=(path) { (number) " · " (label) " →" }
                    }
                }
            }
        }
    }
}

/// The full document for one feature page.
///
/// `active` is the nav key of the page being rendered, so the nav can mark
/// where you are; pass `""` on the home page. Within a page, htmx swaps the
/// individual `<div id="…-panel">` targets in place — it never crosses pages.
pub fn page(active: &str, heading: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title {
                    @if active.is_empty() { "Aqua Studio" }
                    @else { (heading) " — Aqua Studio" }
                }
                style { (PreEscaped(STYLE)) }
                script src="/static/htmx.min.js" {}
            }
            body {
                header class="masthead" {
                    div class="masthead-inner" {
                        a class="brand" href="/" { "Aqua Studio" }
                        nav class="toc" {
                            @for (path, key, number, label) in NAV {
                                a href=(path) class=[(*key == active).then_some("current")] {
                                    span class="nav-num" { (number) }
                                    (label)
                                }
                            }
                        }
                    }
                }
                main { (body) }
                footer class="muted" {
                    "Keys are generated per process and held in memory only. "
                    "Trees are exportable as self-descriptive JSON — that is the durable artifact."
                }
            }
        }
    }
}

const STYLE: &str = r#"
:root {
  --bg: #0f1115;
  --bg-raised: #161a21;
  --bg-sunken: #0b0d11;
  --line: #262c36;
  --line-soft: #1d222a;
  --fg: #dfe4ec;
  --fg-muted: #8a94a6;
  --accent: #5eb0ef;
  --ok: #56d19a;
  --warn: #e5b567;
  --err: #f2777a;
  --mono: ui-monospace, "SFMono-Regular", "JetBrains Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
}
main { max-width: 1120px; margin: 0 auto; padding: 0 24px 80px; }
h1 { font-size: 22px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 17px; margin: 0; letter-spacing: -0.01em; }
h3 { font-size: 14px; margin: 20px 0 8px; text-transform: uppercase;
     letter-spacing: 0.08em; color: var(--fg-muted); font-weight: 600; }
p { margin: 4px 0; }
a { color: var(--accent); }
code, pre { font-family: var(--mono); font-size: 12.5px; }
.muted { color: var(--fg-muted); font-size: 13px; }

.masthead {
  border-bottom: 1px solid var(--line); background: var(--bg-sunken);
  padding: 0 24px; margin-bottom: 28px; position: sticky; top: 0; z-index: 10;
}
.masthead-inner {
  max-width: 1120px; margin: 0 auto; display: flex; align-items: center;
  gap: 28px; flex-wrap: wrap; min-height: 56px;
}
.brand {
  font-weight: 650; font-size: 15px; color: var(--fg); text-decoration: none;
  letter-spacing: -0.01em; white-space: nowrap;
}
.brand:hover { color: var(--accent); }
.toc { display: flex; gap: 4px; flex-wrap: wrap; font-size: 13px; }
.toc a {
  text-decoration: none; color: var(--fg-muted); padding: 6px 10px;
  border-radius: 6px; display: flex; align-items: center; gap: 7px;
  border: 1px solid transparent;
}
.toc a:hover { color: var(--fg); background: var(--bg-raised); }
.toc a.current {
  color: var(--fg); background: var(--bg-raised); border-color: var(--line);
}
.toc a.current .nav-num { color: var(--accent); border-color: #24445e; }
.nav-num {
  font: 600 10px/16px var(--mono); color: var(--fg-muted);
  border: 1px solid var(--line-soft); border-radius: 4px;
  min-width: 17px; height: 17px; text-align: center;
}

/* Home page */
.lede { max-width: 720px; margin: 4px 0 26px; }
.lede h1 { font-size: 26px; margin-bottom: 8px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 14px; }
.tile {
  display: block; text-decoration: none; color: inherit;
  background: var(--bg-raised); border: 1px solid var(--line);
  border-radius: 10px; padding: 16px 18px;
}
.tile:hover { border-color: var(--accent); background: #1a1f28; }
.tile-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.tile-head h2 { flex: 1; }
.tile p { font-size: 13px; color: var(--fg-muted); margin: 0 0 10px; }
.tile-calls { display: flex; flex-wrap: wrap; gap: 5px; }
.tile-calls code {
  font-size: 11px; color: var(--fg-muted); background: var(--bg-sunken);
  border: 1px solid var(--line-soft); border-radius: 4px; padding: 2px 6px;
}
.crumb { font-size: 13px; color: var(--fg-muted); margin-bottom: 14px; }
.crumb a { text-decoration: none; }
.pagenav {
  display: flex; justify-content: space-between; gap: 16px;
  margin-top: 26px; padding-top: 18px; border-top: 1px solid var(--line-soft);
  font-size: 13px;
}
.pagenav a { text-decoration: none; }

.card {
  background: var(--bg-raised); border: 1px solid var(--line);
  border-radius: 10px; margin-bottom: 22px; overflow: hidden;
}
.card-head {
  display: flex; gap: 14px; align-items: flex-start;
  padding: 16px 20px; border-bottom: 1px solid var(--line-soft);
}
.card-num {
  font: 600 12px/22px var(--mono); color: var(--accent);
  border: 1px solid var(--line); border-radius: 6px;
  min-width: 26px; height: 24px; text-align: center; flex: none;
}
.card-body { padding: 18px 20px; }

form.row { display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-end; }
form.stack { display: flex; flex-direction: column; gap: 10px; }
label { display: block; font-size: 12px; color: var(--fg-muted); margin-bottom: 4px; }
input, select, textarea, button {
  font: inherit; color: var(--fg); background: var(--bg-sunken);
  border: 1px solid var(--line); border-radius: 6px; padding: 7px 10px;
}
textarea { font-family: var(--mono); font-size: 12.5px; width: 100%; resize: vertical; }
input[type=file] { padding: 5px; }
input[type=checkbox] { width: auto; vertical-align: middle; }
button {
  cursor: pointer; background: #1e2530; border-color: #303947; font-weight: 500;
}
button:hover { background: #263041; border-color: var(--accent); }
button.primary { background: #1b3a55; border-color: #2c6188; color: #d6ecff; }
button.primary:hover { background: #22496b; }
button.danger { color: var(--err); border-color: #46292c; }
button.small, .button-link.small { padding: 4px 8px; font-size: 12px; }
.button-link {
  display: inline-block; cursor: pointer; text-decoration: none;
  background: #1e2530; border: 1px solid #303947; border-radius: 6px;
  padding: 7px 10px; color: var(--fg); font-weight: 500; font-size: 15px;
}
.button-link:hover { background: #263041; border-color: var(--accent); color: var(--fg); }
.grow { flex: 1 1 220px; }
.full { flex: 1 1 100%; }

table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line-soft); vertical-align: top; }
th { color: var(--fg-muted); font-weight: 600; font-size: 11px;
     text-transform: uppercase; letter-spacing: 0.06em; }
tr:last-child td { border-bottom: none; }
td.actions { white-space: nowrap; text-align: right; }
td.actions form { display: inline; }

.hash { color: var(--accent); background: var(--bg-sunken);
        padding: 1px 5px; border-radius: 4px; border: 1px solid var(--line-soft); }
.badge {
  display: inline-block; font: 600 10.5px/1 var(--mono); text-transform: uppercase;
  letter-spacing: 0.06em; padding: 4px 7px; border-radius: 4px; border: 1px solid;
}
.badge-ok { color: var(--ok); border-color: #1f4535; background: #10231b; }
.badge-fail { color: var(--err); border-color: #4a2a2c; background: #241417; }
.badge-warn { color: var(--warn); border-color: #4a3d22; background: #241e10; }
.badge-neutral { color: var(--fg-muted); border-color: var(--line); background: var(--bg-sunken); }
.badge-accent { color: var(--accent); border-color: #24445e; background: #101c26; }

.panel { border: 1px solid var(--line); border-radius: 8px;
         padding: 12px 14px; margin-top: 14px; background: var(--bg-sunken); }
.panel-ok { border-left: 3px solid var(--ok); }
.panel-error { border-left: 3px solid var(--err); }
.panel-head { display: flex; gap: 10px; align-items: center; margin-bottom: 8px; }
.panel-title { font-weight: 600; font-size: 13px; }
.errtext { white-space: pre-wrap; color: var(--err); margin: 0; }

.logs { list-style: none; margin: 8px 0 0; padding: 0;
        max-height: 320px; overflow-y: auto; }
.log { display: flex; gap: 8px; padding: 3px 0; font-family: var(--mono); font-size: 12px;
       border-top: 1px solid var(--line-soft); }
.log:first-child { border-top: none; }
.log-emoji { flex: none; width: 18px; }
.log-text { white-space: pre-wrap; word-break: break-word; }
.log-err .log-text { color: var(--err); }
.log-warn .log-text { color: var(--warn); }
.log-ok .log-text { color: var(--ok); }
.log-hint .log-text { color: var(--fg-muted); }

.leaves { list-style: none; margin: 8px 0 0; padding: 0; font-family: var(--mono); font-size: 12px; }
.leaf { display: flex; gap: 10px; padding: 4px 0; border-top: 1px solid var(--line-soft); }
.leaf:first-child { border-top: none; }
.leaf-disclosed .leaf-val { color: var(--ok); }
.leaf-redacted .leaf-val { color: var(--fg-muted); font-style: italic; }
.leaf-path { flex: none; width: 260px; color: var(--accent); word-break: break-all; }
.leaf-val { word-break: break-all; }

pre.json {
  background: var(--bg-sunken); border: 1px solid var(--line-soft); border-radius: 6px;
  padding: 10px 12px; overflow-x: auto; max-height: 340px; margin: 8px 0 0;
}
.empty { color: var(--fg-muted); font-style: italic; padding: 12px 0; }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
@media (max-width: 820px) { .split { grid-template-columns: 1fr; } }
.htmx-request .spinner { visibility: visible; }
.spinner { visibility: hidden; color: var(--accent); font-size: 12px; margin-left: 6px; }
fieldset { border: 1px solid var(--line-soft); border-radius: 8px; padding: 12px 14px; margin: 0; }
legend { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--fg-muted); padding: 0 6px; }
"#;
