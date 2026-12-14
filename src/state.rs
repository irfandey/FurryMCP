use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use fs2::FileExt;
use once_cell::sync::Lazy;
use regex::Regex;
use schemars::JsonSchema;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use crate::{report::FindingInput, workspace::Workspace};

pub const STATE_SCHEMA_VERSION: u32 = 1;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static LABELED_PRIVATE_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(private[_ -]?key|secret[_ -]?key|mnemonic|seed[ _-]?phrase)[\\"'\s]*[:=][\\"'\s]*(?:0x)?[0-9a-f]{64}\b"#).unwrap()
});
static LABELED_MNEMONIC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(mnemonic|seed[ _-]?phrase)[\\"'\s]*[:=][\\"'\s]*[a-z]+(?:\s+[a-z]+){11,23}\b"#,
    )
    .unwrap()
});
static PEM_PRIVATE_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----").unwrap()
});
static URL_CREDENTIALS: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)https?://[^/\s:@]+:[^/@\s]+@").unwrap());

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeState {
    pub schema_version: u32,
    pub revision: u64,
    pub next_sequence: u64,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceRecord>,
    #[serde(default)]
    pub chunks: BTreeMap<String, ChunkRecord>,
    #[serde(default)]
    pub nodes: BTreeMap<String, GraphNode>,
    #[serde(default)]
    pub edges: BTreeMap<String, GraphEdge>,
    #[serde(default)]
    pub programs: BTreeMap<String, ProgramRecord>,
    #[serde(default)]
    pub tasks: BTreeMap<String, TaskRecord>,
    #[serde(default)]
    pub findings: BTreeMap<String, FindingRecord>,
    #[serde(default)]
    pub handoffs: BTreeMap<String, HandoffRecord>,
}

impl Default for KnowledgeState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            revision: 0,
            next_sequence: 1,
            sources: BTreeMap::new(),
            chunks: BTreeMap::new(),
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            programs: BTreeMap::new(),
            tasks: BTreeMap::new(),
            findings: BTreeMap::new(),
            handoffs: BTreeMap::new(),
        }
    }
}

impl KnowledgeState {
    pub fn sequence_id(&mut self, prefix: &str) -> String {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        format!("{prefix}:{sequence}")
    }

    pub fn validate_provenance(&self, provenance: &[Provenance]) -> Result<(), String> {
        if provenance.len() > 100 {
            return Err("at most 100 provenance entries are accepted".into());
        }
        for item in provenance {
            if item.source_id.is_none() && item.chunk_id.is_none() && item.reference.is_none() {
                return Err(
                    "each provenance entry needs source_id, chunk_id, or an external reference"
                        .into(),
                );
            }
            if let Some(source_id) = &item.source_id {
                let source = self
                    .sources
                    .get(source_id)
                    .ok_or_else(|| format!("unknown provenance source_id '{source_id}'"))?;
                if let Some(chunk_id) = &item.chunk_id {
                    let chunk = self
                        .chunks
                        .get(chunk_id)
                        .ok_or_else(|| format!("unknown provenance chunk_id '{chunk_id}'"))?;
                    if chunk.source_id != source.id {
                        return Err(format!(
                            "chunk '{chunk_id}' does not belong to source '{source_id}'"
                        ));
                    }
                }
            } else if let Some(chunk_id) = &item.chunk_id {
                if !self.chunks.contains_key(chunk_id) {
                    return Err(format!("unknown provenance chunk_id '{chunk_id}'"));
                }
            }
            if let Some(reference) = &item.reference {
                validate_text("provenance reference", reference, 2048, false)?;
            }
            if let Some(note) = &item.note {
                validate_text("provenance note", note, 10_000, false)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRecord {
    pub id: String,
    pub root_index: usize,
    pub path: String,
    pub language: String,
    pub size_bytes: usize,
    pub content_sha256: String,
    pub chunk_ids: Vec<String>,
    pub ingested_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRecord {
    pub id: String,
    pub source_id: String,
    pub ordinal: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
    pub content_sha256: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct Provenance {
    /// Source ID returned by knowledge_ingest or knowledge_status.
    pub source_id: Option<String>,
    /// Exact chunk ID returned by knowledge_search or knowledge_fetch.
    pub chunk_id: Option<String>,
    /// External URL, report identifier, command output locator, or other inspectable reference.
    pub reference: Option<String>,
    /// Explain what this source supports and any limitations.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub summary: String,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
    pub status: Option<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: String,
    pub note: Option<String>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScopeItem {
    pub id: String,
    /// asset, repository, contract, account, object, url, or other.
    pub kind: String,
    /// Exact address, path, repository, object ID, or URL copied from program rules.
    pub locator: String,
    /// in_scope, out_of_scope, conditional, or known_issue.
    pub status: String,
    pub conditions: Option<String>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct KnownIssue {
    pub id: String,
    pub title: String,
    pub locator: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub url: Option<String>,
    pub authorization: String,
    pub authorization_confirmed: bool,
    pub status: String,
    pub scope: Vec<ScopeItem>,
    pub known_issues: Vec<KnownIssue>,
    pub known_issues_reviewed: bool,
    pub notes: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub program_id: String,
    pub title: String,
    pub phase: String,
    pub status: String,
    pub priority: String,
    pub depends_on: Vec<String>,
    pub assigned_agent: Option<String>,
    pub next_action: String,
    pub notes: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub id: String,
    pub finding_id: String,
    pub kind: String,
    pub path: Option<String>,
    pub execution_status: String,
    pub command: Option<String>,
    pub observed_result: Option<String>,
    pub not_executed_reason: Option<String>,
    pub notes: String,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRecord {
    pub program_id: String,
    pub finding: FindingInput,
    pub lifecycle: String,
    pub triage_reason: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRecord>,
    pub created_at: u64,
    pub updated_at: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffRecord {
    pub id: String,
    pub program_id: String,
    pub from_agent: String,
    pub to_agent: Option<String>,
    pub summary: String,
    pub completed: Vec<String>,
    pub next_actions: Vec<String>,
    pub open_questions: Vec<String>,
    pub task_ids: Vec<String>,
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
    pub created_at: u64,
    pub updated_at: u64,
    pub revision: u64,
}

#[derive(Clone)]
pub struct StateStore {
    workspace: Workspace,
    max_state_bytes: usize,
}

impl StateStore {
    pub fn new(workspace: Workspace, max_state_bytes: usize) -> Self {
        Self {
            workspace,
            max_state_bytes,
        }
    }

    pub fn read<T>(
        &self,
        operation: impl FnOnce(&KnowledgeState) -> Result<T, String>,
    ) -> Result<T, String> {
        let directory = self.workspace.state_directory()?;
        let _lock = StateLock::acquire(&directory, false)?;
        let state = self.load_unlocked(&directory)?;
        operation(&state)
    }

    pub fn mutate<T>(
        &self,
        operation: impl FnOnce(&mut KnowledgeState) -> Result<T, String>,
    ) -> Result<T, String> {
        let directory = self.workspace.state_directory()?;
        let _lock = StateLock::acquire(&directory, true)?;
        let mut state = self.load_unlocked(&directory)?;
        let previous_revision = state.revision;
        let result = operation(&mut state)?;
        state.schema_version = STATE_SCHEMA_VERSION;
        state.revision = previous_revision.saturating_add(1);
        self.save_unlocked(&directory, &state)?;
        Ok(result)
    }

    pub fn state_file_display(&self) -> String {
        ".furrymcp/state/state.json".into()
    }

    fn load_unlocked(&self, directory: &Path) -> Result<KnowledgeState, String> {
        let path = directory.join("state.json");
        if !path.exists() {
            return Ok(KnowledgeState::default());
        }
        reject_symlink(&path)?;
        let metadata = fs::metadata(&path).map_err(|error| error.to_string())?;
        if metadata.len() > self.max_state_bytes as u64 {
            return Err(format!(
                "knowledge state exceeds the {} byte limit; increase --max-knowledge-bytes or use a fresh workspace",
                self.max_state_bytes
            ));
        }
        let bytes = fs::read(&path).map_err(|error| format!("cannot read state: {error}"))?;
        let state: KnowledgeState = serde_json::from_slice(&bytes)
            .map_err(|error| format!("knowledge state is corrupt or incompatible: {error}"))?;
        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported knowledge state schema {}; expected {}",
                state.schema_version, STATE_SCHEMA_VERSION
            ));
        }
        Ok(state)
    }

    fn save_unlocked(&self, directory: &Path, state: &KnowledgeState) -> Result<(), String> {
        let mut bytes = serde_json::to_vec_pretty(state)
            .map_err(|error| format!("cannot serialize knowledge state: {error}"))?;
        bytes.push(b'\n');
        if bytes.len() > self.max_state_bytes {
            return Err(format!(
                "knowledge state would exceed the {} byte limit; no changes were written",
                self.max_state_bytes
            ));
        }
        let destination = directory.join("state.json");
        reject_symlink(&destination)?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = directory.join(format!(
            ".state.json.{}.{}.tmp",
            std::process::id(),
            sequence
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| format!("cannot create atomic state temporary file: {error}"))?;
        set_private_file_permissions(&file)?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("cannot write atomic state temporary file: {error}"));
        }
        drop(file);
        if let Err(error) = fs::rename(&temporary, &destination) {
            let _ = fs::remove_file(&temporary);
            return Err(format!(
                "cannot atomically replace knowledge state: {error}"
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))
                .map_err(|error| format!("cannot restrict state permissions: {error}"))?;
        }
        Ok(())
    }
}

struct StateLock {
    file: File,
}

impl StateLock {
    fn acquire(directory: &Path, exclusive: bool) -> Result<Self, String> {
        let path = directory.join("state.lock");
        reject_symlink(&path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| format!("cannot open state lock: {error}"))?;
        set_private_file_permissions(&file)?;
        if exclusive {
            FileExt::lock_exclusive(&file)
        } else {
            FileExt::lock_shared(&file)
        }
        .map_err(|error| format!("cannot lock knowledge state: {error}"))?;
        Ok(Self { file })
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

pub fn load_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|error| error.to_string())
}

pub fn validate_payload<T: Serialize>(value: &T) -> Result<(), String> {
    let encoded = serde_json::to_string(value)
        .map_err(|error| format!("cannot validate request: {error}"))?;
    if LABELED_PRIVATE_KEY.is_match(&encoded)
        || LABELED_MNEMONIC.is_match(&encoded)
        || PEM_PRIVATE_KEY.is_match(&encoded)
        || URL_CREDENTIALS.is_match(&encoded)
    {
        return Err(
            "possible private key, mnemonic, or URL credential detected; remove secrets before storing audit state"
                .into(),
        );
    }
    Ok(())
}

pub fn validate_id(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("{field} must contain 1-128 bytes"));
    }
    if !value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "._:-".contains(character))
        || !value
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphanumeric())
    {
        return Err(format!(
            "{field} must start with an ASCII letter/number and contain only letters, numbers, '.', '_', ':', or '-'"
        ));
    }
    Ok(())
}

pub fn validate_text(
    field: &str,
    value: &str,
    maximum: usize,
    allow_empty: bool,
) -> Result<(), String> {
    if !allow_empty && value.trim().is_empty() {
        return Err(format!("{field} cannot be empty"));
    }
    if value.len() > maximum {
        return Err(format!("{field} exceeds {maximum} bytes"));
    }
    if value.contains('\0') {
        return Err(format!("{field} contains a NUL byte"));
    }
    Ok(())
}

pub fn validate_choice(field: &str, value: &str, choices: &[&str]) -> Result<(), String> {
    if choices.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be one of: {}; received '{value}'",
            choices.join(", ")
        ))
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "state path cannot be a symlink: {}",
            path.display()
        )),
        Ok(metadata) if !metadata.is_file() => {
            Err(format!("state path is not a file: {}", path.display()))
        }
        _ => Ok(()),
    }
}

fn set_private_file_permissions(_file: &File) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        _file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("cannot restrict state file permissions: {error}"))?;
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_obvious_secret_material() {
        let payload = format!("private_key = \"0x{}\"", "a".repeat(64));
        assert!(validate_payload(&payload).is_err());
        assert!(validate_payload(&format!("commit = \"0x{}\"", "a".repeat(64))).is_ok());
        assert!(validate_payload(&"-----BEGIN PRIVATE KEY-----").is_err());
        assert!(validate_payload(&"https://user:password@example.com/rpc").is_err());
        assert!(validate_payload(&"https://example.com/public-program").is_ok());
    }

    #[test]
    fn validates_stable_identifiers() {
        assert!(validate_id("finding:F-001", "id").is_ok());
        assert!(validate_id("../escape", "id").is_err());
        assert!(validate_id("has spaces", "id").is_err());
    }
}
