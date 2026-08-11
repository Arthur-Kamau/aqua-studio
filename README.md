# Aqua Studio

A Rust backend with an htmx frontend that exercises the capabilities of
[`aqua-rs-sdk-core`](https://github.com/inblockio/aqua-rs-sdk-core), plus the
distribution half the SDK deliberately leaves out —
[`aqua-template-registry`](https://github.com/inblockio/aqua-template-registry).

Six pages, one per capability area. Every button is one SDK call, named in the
UI, with the SDK's own verification log rendered verbatim. Nothing is mocked and
nothing is stubbed: when a page says "verified", `verify_aqua_tree` returned
`VerificationOutcome::Verified`.

```
cargo run
# → http://127.0.0.1:3000
```

`AQUA_STUDIO_ADDR` overrides the bind address. htmx is vendored in `static/`, so
the app needs no network at all — the registry page is the only part that is
supposed to talk to anything.

## Pages

| Route | What it is |
|---|---|
| `/` | Overview: one tile per feature, with a live count of what the workbench holds |
| `/identities` | 1 · signing identities |
| `/trees` | 2 · Aqua trees |
| `/trees/{id}` | one tree: revision DAG, the SDK calls applied to it, wire form |
| `/templates` | 3 · templates and typed objects |
| `/disclosure` | 4 · selective disclosure (`?tree=…` preselects) |
| `/registry` | 5 · template registry |
| `/audit` | 6 · agentic audit trail |

Each page is a full server-rendered document with a persistent nav and
previous/next links, so the six features can be walked in order. Within a page,
htmx swaps individual `<div id="…-panel">` targets in place; those fragments
live under `/panel/…` so a page URL is never ambiguous with the fragment that
refreshes it, and a swap never reaches across pages. Where one feature produces
something another consumes, the result panel links to it — a registry sync
points at `/templates`, an audit run points at the T2 tree's disclosure page.

Work through the pages in order the first time: each one uses what the previous
produced.

## What each page demonstrates

**1 · Identities** (`/identities`) — `generate_ed25519`, `P256Signer::derive_did`,
`Secp256k1Signer::derive_did_pkh`. The three signature suites the crate ships
with the `native` feature on, and the DID methods they resolve to (`did:key`
z6Mk…/zDn…, `did:pkh` eip155). A signature revision carries no key by
reference — the verifier *recovers* the signer — so the DID shown here is
exactly what verification derives later.

**2 · Trees** (`/trees`) — `create_genesis_revision`, `create_minimal_genesis_revision`,
`sign_aqua_tree`, `verify_aqua_tree`, `verify_tree_sync`,
`verify_aqua_tree_with_linked_trees`, `link_aqua_tree`, `delete_last_revision`,
`export_tree`, `missing_templates`. Upload a file or type content, hash it into
a genesis revision, sign it, and run the full L1–L3 pipeline. Each tree gets its own page at `/trees/{id}`: the revision DAG in order with
each revision's kind, resolved type, and parent, the SDK calls that were applied
to it, and its wire form.

Export is the interesting one: a self-descriptive export is filed as its own
tree entry carrying **no** template sources, so verifying that entry is the
proof that the artifact stands alone.

**3 · Templates** (`/templates`) — `create_template`, `create_object`,
`create_object_validated`, `shipped_template_hashes`, `builtin_template_hashes`.
Author a template from a JSON Schema and create typed objects against it. The
"skip validation" checkbox is the point of the page: `create_object` validates
only the crate's built-ins, so for any other type it creates the revision
unvalidated and the mistake surfaces at the *receiver's* verification.
`create_object_validated` closes that by making the caller say where the
template lives, and fails closed three ways — unresolvable template,
unresolvable ancestor, or schema violation with per-field errors:

```
payload does not satisfy template 0x1620143f…3614:
  - /amount_cents: 0 is less than the minimum of 1
  - /currency: "GBP" is not one of "EUR" or "USD"
```

The shipped ledger at the bottom separates the templates that are *resolvable*
from the verification catalog from the ones that merely ship — the latter must
be supplied as a source or embedded by `export_tree` before anyone can check a
payload against them.

**4 · Selective disclosure** (`/disclosure`) — `DisclosurePolicy::pseudonymous`,
`DisclosurePolicy::with_profile` + `DisclosureProfile::audit`,
`redact_revision`, `verify_redacted_revision`, `export_selective_tree`,
`verify_selective_tree`. Tree-method revisions hash each payload field as a
salted Merkle leaf, so a field can be withheld while the revision hash stays
provable. Every redaction is immediately re-verified — that is the only thing
that makes any of it meaningful.

Asking to disclose `/nonce` is refused, and the refusal explains itself: the
per-leaf salts are HKDF-derived from the nonce, so disclosing it would make
every sealed commitment brute-forceable.

**5 · Registry** (`/registry`) — `Subscriber::sync`, `ImportPolicy`, `PinMode`, `ImportStore`,
`RegistryClient`. Follow one publisher DID, verify its signed feed head, and
import only what the local pin file allows. Imported templates are adopted as
usable types on `/templates`, so a registry-sourced template validates payloads and
verifies objects exactly like a local one.

`PinnedOnly` can never widen what gets imported; `ApproveNew` additionally
accepts not-yet-pinned templates and writes the pins back. A failed head check
aborts the whole sync — nothing is imported and the cursor does not move —
because if the view the registry just served cannot be trusted, neither can any
part of it.

**6 · Agentic audit trail** (`/audit`) — the t1–t8 template family end to end. One turn of
an AI agent recorded as ten separately signed trees, across four keys:

| Key | Signs |
|---|---|
| server | opens the turn (T1), seals the round anchor and session close |
| user session | the prompt (T2) and the human approval (T7) |
| agent | thinking (T3), tool call (T4), tool result (T6), answer (T8) |
| API attestor | the observed third-party response (T5) |

Splitting the keys is the whole point: the agent cannot restate what the user
approved, and it cannot restate what the API returned. The server closes the
turn with an RFC-6962-style Merkle root over the seven artifacts
(`merkle::batch_leaf_hash`, `merkle::merkle_root`).

`audit_round_anchor` and `audit_session_close` are *not* in the verification
catalog, so they are exported self-descriptive — and still verify with no side
inputs, because `export_tree` embedded their template revisions.

All ten land under `/trees`, and the result links straight to T2's disclosure
page. Apply the pseudonymous preset there: `prompt_text` seals, `signer_did` / `session_id` /
`turn_id` / `created_at` stay visible, and the revision hash still verifies.

## Trying the registry page for real

The registry page degrades gracefully with nothing running. To exercise it,
stand up a registry beside this app:

```bash
git clone https://github.com/inblockio/aqua-template-registry
git clone https://github.com/inblockio/aqua-rs-sdk-core   # sibling checkout

cd aqua-template-registry
cargo build --bin registryd --bin publish-audit-set

# publish the eleven inblockio audit templates
./target/debug/publish-audit-set --key /tmp/publisher.key --data-dir /tmp/regdata \
  --core ../aqua-rs-sdk-core --vendor inblockio

REGISTRY_DATA_DIR=/tmp/regdata ./target/debug/registryd
```

Then on `/registry`: "Probe registry" to confirm it is reachable, paste
the publisher DID from `GET /vendors`, and "Sync now". Eleven templates import,
the feed head verifies, and all eleven appear as usable types on `/templates`.

## Notes on scope

Keys are generated per process and held in memory only; the subscriber's pin
file, cursor, and template store live in a temp directory that dies with the
process. Neither is how you would run this in production — but a trust policy
you never had to look at is a trust policy you did not make, and a workbench
that quietly persisted one would be teaching the wrong lesson.

Trees are exportable as self-descriptive JSON (`GET /trees/{id}/export.json`).
That is the durable artifact; the server holds nothing worth keeping.

## Layout

```
src/main.rs               router, home page, state wiring, graceful shutdown
src/state.rs              identities, trees, templates, registry workspace
src/error.rs              AppError → a red panel in the same htmx target
src/ui.rs                 page shell, stylesheet, shared fragments
src/routes/identities.rs  page 1
src/routes/trees.rs       page 2
src/routes/templates.rs   page 3
src/routes/disclosure.rs  page 4
src/routes/registry.rs    page 5
src/routes/audit.rs       page 6
```

Each module exposes `page` (a full document) and `fragment` (the htmx target),
sharing one `panel` builder — so what a swap returns is byte-identical to what a
fresh page load renders, and there is no client-side state to drift out of sync
with the SDK's.

## Licence

Apache-2.0 — see [LICENSE](LICENSE), matching `aqua-rs-sdk-core` and
`aqua-template-registry`.

`static/htmx.min.js` is [htmx](https://htmx.org) 2.0.4, vendored verbatim and
distributed under the Zero-Clause BSD licence.
