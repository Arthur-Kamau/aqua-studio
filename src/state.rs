//! In-process workbench state: identities, trees, templates, registry workspace.
//!
//! Nothing here is a database. The point of the app is to exercise
//! `aqua-rs-sdk-core`, and every durable thing the SDK produces is already a
//! self-describing Aqua tree you can export as JSON — so the store is a map and
//! the "save" button is `GET /trees/{id}/export.json`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use aqua_rs_sdk_core::core::signature::sign_did::DIDSigner;
use aqua_rs_sdk_core::core::signature::sign_p256::P256Signer;
use aqua_rs_sdk_core::primitives::RevisionLink;
use aqua_rs_sdk_core::schema::tree::Tree;
use aqua_rs_sdk_core::schema::{AquaTreeWrapper, FileData, SigningCredentials};
use aqua_rs_sdk_core::{generate_ed25519, Aquafier, Secp256k1Signer};

use crate::error::{AppError, AppResult};

// ── Identities ───────────────────────────────────────────────────────────

/// The three signature suites this crate can produce with the `native` feature
/// on. Each maps to a `SigningCredentials` variant and a different DID method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Algo {
    Ed25519,
    P256,
    Secp256k1,
}

impl Algo {
    pub fn label(&self) -> &'static str {
        match self {
            Algo::Ed25519 => "Ed25519",
            Algo::P256 => "P-256",
            Algo::Secp256k1 => "secp256k1 / EIP-191",
        }
    }

    pub fn did_method(&self) -> &'static str {
        match self {
            Algo::Ed25519 => "did:key (z6Mk…)",
            Algo::P256 => "did:key (zDn…)",
            Algo::Secp256k1 => "did:pkh (eip155)",
        }
    }

    pub fn slug(&self) -> &'static str {
        match self {
            Algo::Ed25519 => "ed25519",
            Algo::P256 => "p256",
            Algo::Secp256k1 => "secp256k1",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub id: String,
    pub label: String,
    pub algo: Algo,
    /// Raw 32-byte private scalar. In-memory only, and regenerated every boot.
    secret: Vec<u8>,
    /// The DID this key resolves to — what a verifier recovers from a signature.
    pub did: String,
    /// Only populated for secp256k1: the 20-byte EIP-155 account address.
    pub address: Option<String>,
}

impl Identity {
    /// Generate a fresh key for `algo` and derive the identifier a verifier
    /// will recover from its signatures.
    pub fn generate(id: String, label: String, algo: Algo) -> AppResult<Self> {
        let (secret, did, address) = match algo {
            Algo::Ed25519 => {
                let (secret, did) = generate_ed25519();
                (secret.to_vec(), did, None)
            }
            Algo::P256 => {
                // A uniformly random 32-byte string is a valid P-256 scalar with
                // overwhelming probability; retry rather than assume.
                let mut last = String::new();
                let mut found = None;
                for _ in 0..8 {
                    let secret: [u8; 32] = rand::random();
                    match P256Signer::new().derive_did(&secret) {
                        Ok(did) => {
                            found = Some((secret.to_vec(), did, None));
                            break;
                        }
                        Err(e) => last = e.to_string(),
                    }
                }
                found.ok_or_else(|| AppError::sdk(format!("P-256 keygen failed: {last}")))?
            }
            Algo::Secp256k1 => {
                let mut last = String::new();
                let mut found = None;
                for _ in 0..8 {
                    let secret: [u8; 32] = rand::random();
                    match Secp256k1Signer::new(secret.to_vec()).derive_did_pkh() {
                        Ok((did, addr)) => {
                            found = Some((
                                secret.to_vec(),
                                did,
                                Some(format!("0x{}", hex::encode(addr))),
                            ));
                            break;
                        }
                        Err(e) => last = e.to_string(),
                    }
                }
                found.ok_or_else(|| AppError::sdk(format!("secp256k1 keygen failed: {last}")))?
            }
        };

        Ok(Self {
            id,
            label,
            algo,
            secret,
            did,
            address,
        })
    }

    /// Rebuild an identity from a known 32-byte seed. Used by the audit demo so
    /// its four participants are reproducible across runs.
    pub fn from_seed(id: String, label: String, seed: [u8; 32]) -> AppResult<Self> {
        let did = DIDSigner
            .derive_did(&seed)
            .map_err(|e| AppError::sdk(e.to_string()))?;
        Ok(Self {
            id,
            label,
            algo: Algo::Ed25519,
            secret: seed.to_vec(),
            did,
            address: None,
        })
    }

    pub fn credentials(&self) -> SigningCredentials {
        match self.algo {
            Algo::Ed25519 => SigningCredentials::Did {
                did_key: self.secret.clone(),
            },
            Algo::P256 => SigningCredentials::P256 {
                p256_key: self.secret.clone(),
            },
            Algo::Secp256k1 => SigningCredentials::Secp256k1 {
                secp256k1_key: self.secret.clone(),
            },
        }
    }
}

// ── Trees ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// `create_genesis_revision` over uploaded bytes.
    File,
    /// `create_object` / `create_object_validated` against a template.
    Object,
    /// Produced by the t1–t8 audit walkthrough.
    Audit,
    /// `export_tree` output, kept beside its input for comparison.
    Export,
}

impl Origin {
    pub fn label(&self) -> &'static str {
        match self {
            Origin::File => "file",
            Origin::Object => "object",
            Origin::Audit => "audit",
            Origin::Export => "export",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub id: String,
    pub label: String,
    pub origin: Origin,
    pub tree: Tree,
    /// Present for file-genesis trees: verification recomputes the content hash
    /// from these bytes, so they have to travel with the tree.
    pub file: Option<FileData>,
    /// One-revision template trees this tree's types resolve from. Empty when
    /// every type is a built-in. Fed to `create_object_validated`, `export_tree`
    /// and `verify_aqua_tree_with_linked_trees`.
    pub template_sources: Vec<Tree>,
    /// Human-readable journal of what was done to this tree, newest last.
    pub journal: Vec<String>,
}

impl TreeEntry {
    pub fn wrapper(&self) -> AquaTreeWrapper {
        AquaTreeWrapper::new(self.tree.clone(), self.file.clone(), None)
    }

    /// The template sources as linked-tree wrappers, for the verification call
    /// that resolves non-built-in types.
    pub fn linked_wrappers(&self) -> Vec<AquaTreeWrapper> {
        self.template_sources
            .iter()
            .map(|t| AquaTreeWrapper::new(t.clone(), None, None))
            .collect()
    }

    pub fn file_objects(&self) -> Vec<FileData> {
        self.file.clone().into_iter().collect()
    }

    pub fn tip(&self) -> Option<RevisionLink> {
        self.tree.get_latest_revision_link()
    }
}

// ── Templates ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum TemplateOrigin {
    /// Built with `Aquafier::create_template` in this process.
    Local,
    /// Imported from an `aqua-template-registry` instance.
    Registry {
        qualified_name: String,
        publisher_did: String,
    },
}

#[derive(Debug, Clone)]
pub struct TemplateEntry {
    pub id: String,
    pub name: String,
    /// The full multihash link — the type id objects carry in `revision_type`.
    pub link: RevisionLink,
    /// The portable one-revision template tree, keyed by `link`.
    pub source: Tree,
    pub schema: serde_json::Value,
    pub origin: TemplateOrigin,
}

impl TemplateEntry {
    /// The bare 64-hex digest form, which is how ledgers and registry records
    /// write a template hash.
    pub fn bare_hex(&self) -> String {
        self.link
            .bare_digest_hex()
            .unwrap_or_else(|| self.link.to_string())
    }
}

// ── Registry ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub url: String,
    pub publisher_did: String,
    /// `false` → `PinMode::PinnedOnly`; `true` → `PinMode::ApproveNew`, which
    /// writes newly accepted `<vendor>/<name>` → hash pins back to the policy.
    pub approve_new: bool,
    pub max_head_age_secs: Option<u64>,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:8088".to_string(),
            publisher_did: String::new(),
            approve_new: true,
            max_head_age_secs: None,
        }
    }
}

/// Where the subscriber keeps its three files. A temp dir, because a workbench
/// that survives a restart would hide the fact that a trust policy is a file
/// you are supposed to review.
pub struct RegistryWorkspace {
    root: PathBuf,
    _guard: tempfile::TempDir,
}

impl RegistryWorkspace {
    pub fn new() -> std::io::Result<Self> {
        let guard = tempfile::Builder::new().prefix("aqua-studio-").tempdir()?;
        let root = guard.path().to_path_buf();
        std::fs::create_dir_all(root.join("store"))?;
        Ok(Self {
            root,
            _guard: guard,
        })
    }

    pub fn store_dir(&self) -> PathBuf {
        self.root.join("store")
    }

    pub fn policy_path(&self) -> PathBuf {
        self.root.join("policy.json")
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("subscription.json")
    }
}

// ── The app state ────────────────────────────────────────────────────────

pub struct AppState {
    /// `create_template` mutates the instance's template map, so the facade
    /// lives behind a lock even though it is otherwise `Clone + Send + Sync`.
    aquafier: RwLock<Aquafier>,
    identities: RwLock<Vec<Identity>>,
    trees: RwLock<BTreeMap<String, TreeEntry>>,
    templates: RwLock<BTreeMap<String, TemplateEntry>>,
    registry: RwLock<RegistryConfig>,
    /// Last sync's human-readable outcome, rendered under the registry panel.
    registry_log: RwLock<Vec<String>>,
    pub workspace: RegistryWorkspace,
    counter: AtomicU64,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            aquafier: RwLock::new(Aquafier::new()),
            identities: RwLock::new(Vec::new()),
            trees: RwLock::new(BTreeMap::new()),
            templates: RwLock::new(BTreeMap::new()),
            registry: RwLock::new(RegistryConfig::default()),
            registry_log: RwLock::new(Vec::new()),
            workspace: RegistryWorkspace::new()?,
            counter: AtomicU64::new(1),
        })
    }

    pub fn next_id(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.counter.fetch_add(1, Ordering::Relaxed))
    }

    /// A snapshot clone. `Aquafier` is `Clone + Send + Sync` by design, so the
    /// lock is never held across an `.await`.
    pub fn aquafier(&self) -> Aquafier {
        self.aquafier.read().expect("aquafier lock").clone()
    }

    /// Run `f` against the mutable facade — the only path that needs it is
    /// `create_template`, which registers the result on the instance.
    pub fn with_aquafier_mut<T>(&self, f: impl FnOnce(&mut Aquafier) -> T) -> T {
        f(&mut self.aquafier.write().expect("aquafier lock"))
    }

    // -- identities --

    pub fn identities(&self) -> Vec<Identity> {
        self.identities.read().expect("identities lock").clone()
    }

    pub fn identity(&self, id: &str) -> AppResult<Identity> {
        self.identities()
            .into_iter()
            .find(|i| i.id == id)
            .ok_or_else(|| AppError::not_found(format!("no identity {id}")))
    }

    pub fn add_identity(&self, identity: Identity) {
        self.identities
            .write()
            .expect("identities lock")
            .push(identity);
    }

    pub fn remove_identity(&self, id: &str) {
        self.identities
            .write()
            .expect("identities lock")
            .retain(|i| i.id != id);
    }

    // -- trees --

    pub fn trees(&self) -> Vec<TreeEntry> {
        self.trees
            .read()
            .expect("trees lock")
            .values()
            .cloned()
            .collect()
    }

    pub fn tree(&self, id: &str) -> AppResult<TreeEntry> {
        self.trees
            .read()
            .expect("trees lock")
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::not_found(format!("no tree {id}")))
    }

    pub fn put_tree(&self, entry: TreeEntry) -> String {
        let id = entry.id.clone();
        self.trees
            .write()
            .expect("trees lock")
            .insert(id.clone(), entry);
        id
    }

    pub fn remove_tree(&self, id: &str) {
        self.trees.write().expect("trees lock").remove(id);
    }

    /// Replace a tree's body and append a journal line, keeping identity and
    /// template sources intact.
    pub fn update_tree(
        &self,
        id: &str,
        tree: Tree,
        note: impl Into<String>,
    ) -> AppResult<TreeEntry> {
        let mut guard = self.trees.write().expect("trees lock");
        let entry = guard
            .get_mut(id)
            .ok_or_else(|| AppError::not_found(format!("no tree {id}")))?;
        entry.tree = tree;
        entry.journal.push(note.into());
        Ok(entry.clone())
    }

    // -- templates --

    pub fn templates(&self) -> Vec<TemplateEntry> {
        self.templates
            .read()
            .expect("templates lock")
            .values()
            .cloned()
            .collect()
    }

    pub fn template(&self, id: &str) -> AppResult<TemplateEntry> {
        self.templates
            .read()
            .expect("templates lock")
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::not_found(format!("no template {id}")))
    }

    pub fn put_template(&self, entry: TemplateEntry) -> String {
        let id = entry.id.clone();
        self.templates
            .write()
            .expect("templates lock")
            .insert(id.clone(), entry);
        id
    }

    /// Every locally known template tree, for use as export/validation sources.
    pub fn template_sources(&self) -> Vec<Tree> {
        self.templates().into_iter().map(|t| t.source).collect()
    }

    // -- registry --

    pub fn registry_config(&self) -> RegistryConfig {
        self.registry.read().expect("registry lock").clone()
    }

    pub fn set_registry_config(&self, config: RegistryConfig) {
        *self.registry.write().expect("registry lock") = config;
    }

    pub fn registry_log(&self) -> Vec<String> {
        self.registry_log.read().expect("registry log lock").clone()
    }

    pub fn push_registry_log(&self, line: impl Into<String>) {
        let mut guard = self.registry_log.write().expect("registry log lock");
        guard.push(line.into());
        let len = guard.len();
        if len > 40 {
            guard.drain(0..len - 40);
        }
    }
}
