use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use once_cell::sync::Lazy;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    state::{
        now, sha256_hex, validate_payload, validate_text, ChunkRecord, GraphNode, KnowledgeState,
        Provenance, SourceRecord, StateStore,
    },
    workspace::Workspace,
};

const MAX_CHUNK_BYTES: usize = 5000;
const MAX_CHUNK_LINES: usize = 80;
static TOKEN: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9_]+").unwrap());

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestRequest {
    /// UTF-8 source/document file or directory inside an allowed root.
    pub path: String,
    /// Maximum documents to ingest (1-500). Defaults to 100.
    pub max_files: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchRequest {
    /// Natural-language or technical terms. Matching is lexical, not embedding-based.
    pub query: String,
    /// Maximum direct cited results (1-50). Defaults to 8.
    pub limit: Option<usize>,
    /// Optional relative path prefix such as src/ or docs/.
    pub path_prefix: Option<String>,
    /// Follow explicit provenance links and graph neighbors for related evidence.
    #[serde(default = "default_true")]
    pub graph_expansion: bool,
    /// Graph traversal depth (1-2). Defaults to 1.
    pub graph_depth: Option<usize>,
    /// Maximum returned bytes per direct chunk (200-5000). Defaults to 2400.
    pub max_chunk_chars: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FetchRequest {
    /// Exact chunk IDs returned by ingestion, search, graph results, or provenance.
    pub chunk_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
struct PreparedDocument {
    source: SourceRecord,
    chunks: Vec<ChunkRecord>,
}

pub fn ingest(
    store: &StateStore,
    workspace: &Workspace,
    request: IngestRequest,
) -> Result<Value, String> {
    validate_payload(&request.path)?;
    let collection = workspace.collect_document_files(
        &request.path,
        request.max_files.unwrap_or(100).clamp(1, 500),
    )?;
    if collection.files.is_empty() {
        return Err("no supported UTF-8 documents found to ingest".into());
    }
    let mut prepared = Vec::new();
    for file in &collection.files {
        let path_string = file.path.to_string_lossy().into_owned();
        let (path, content) = workspace.read_document(&path_string)?;
        validate_payload(&content).map_err(|error| format!("{}: {error}", file.display_path))?;
        let (root_index, relative_path) = workspace.path_identity(&path)?;
        let content_hash = sha256_hex(content.as_bytes());
        let identity = format!("{root_index}:{relative_path}");
        let source_id = format!("source:{}", &sha256_hex(identity.as_bytes())[..24]);
        let raw_chunks = chunk_text(&content);
        let chunks = raw_chunks
            .into_iter()
            .enumerate()
            .map(|(index, (start_line, end_line, text))| {
                let id = format!(
                    "chunk:{}:{}:{:04}",
                    &source_id[7..],
                    &content_hash[..12],
                    index + 1
                );
                ChunkRecord {
                    content_sha256: sha256_hex(text.as_bytes()),
                    id,
                    source_id: source_id.clone(),
                    ordinal: index + 1,
                    start_line,
                    end_line,
                    text,
                    active: true,
                }
            })
            .collect::<Vec<_>>();
        let timestamp = now();
        let source = SourceRecord {
            id: source_id,
            root_index,
            path: relative_path,
            language: file.language.clone(),
            size_bytes: content.len(),
            content_sha256: content_hash,
            chunk_ids: chunks.iter().map(|chunk| chunk.id.clone()).collect(),
            ingested_at: timestamp,
            updated_at: timestamp,
        };
        prepared.push(PreparedDocument { source, chunks });
    }

    let skipped = collection.skipped.clone();
    let truncated = collection.truncated;
    store.mutate(|state| {
        let mut ingested = 0;
        let mut unchanged = 0;
        let mut archived_chunks = 0;
        let mut pruned_chunks = 0;
        let mut sources = Vec::new();
        for document in &prepared {
            let source = &document.source;
            if state
                .sources
                .get(&source.id)
                .is_some_and(|current| current.content_sha256 == source.content_sha256)
            {
                unchanged += 1;
                sources.push(source_summary(source, "unchanged"));
                continue;
            }
            let referenced = referenced_chunks(state);
            if let Some(previous) = state.sources.get(&source.id).cloned() {
                for old_id in previous.chunk_ids {
                    if referenced.contains(&old_id) {
                        if let Some(old) = state.chunks.get_mut(&old_id) {
                            old.active = false;
                            archived_chunks += 1;
                        }
                    } else if state.chunks.remove(&old_id).is_some() {
                        pruned_chunks += 1;
                    }
                }
            }
            let mut stored_source = source.clone();
            if let Some(previous) = state.sources.get(&source.id) {
                stored_source.ingested_at = previous.ingested_at;
            }
            for chunk in &document.chunks {
                state.chunks.insert(chunk.id.clone(), chunk.clone());
            }
            upsert_source_node(state, &stored_source);
            state.sources.insert(source.id.clone(), stored_source);
            ingested += 1;
            sources.push(source_summary(source, "current"));
        }
        Ok(json!({
            "status": "indexed",
            "documents_ingested": ingested,
            "documents_unchanged": unchanged,
            "chunks_ingested": prepared.iter().filter(|document| sources.iter().any(|source| source["source_id"] == document.source.id && source["status"] == "current")).map(|document| document.chunks.len()).sum::<usize>(),
            "current_chunk_total": state.chunks.values().filter(|chunk| chunk.active).count(),
            "chunks_archived_for_provenance": archived_chunks,
            "unreferenced_obsolete_chunks_pruned": pruned_chunks,
            "sources": sources,
            "skipped": skipped,
            "truncated": truncated,
            "state_file": store.state_file_display(),
            "warnings": [
                "Secret detection is a guardrail, not a guarantee. Never ingest wallet keys, mnemonics, private RPC credentials, or confidential material into an untrusted workspace.",
                "Re-ingesting changed content archives referenced old chunks for audit provenance; only current chunks are used for direct search."
            ]
        }))
    })
}

pub fn search(store: &StateStore, request: SearchRequest) -> Result<Value, String> {
    validate_payload(&request.query)?;
    validate_text("query", &request.query, 2000, false)?;
    if let Some(prefix) = &request.path_prefix {
        validate_text("path_prefix", prefix, 2000, true)?;
        if prefix.contains("..") || prefix.starts_with('/') {
            return Err("path_prefix must be a relative prefix without '..'".into());
        }
    }
    let query_terms = tokenize(&request.query);
    if query_terms.is_empty() {
        return Err("query has no searchable alphanumeric terms".into());
    }
    let limit = request.limit.unwrap_or(8).clamp(1, 50);
    let excerpt_limit = request
        .max_chunk_chars
        .unwrap_or(2400)
        .clamp(200, MAX_CHUNK_BYTES);
    let graph_depth = request.graph_depth.unwrap_or(1).clamp(1, 2);

    store.read(|state| {
        let mut documents = Vec::new();
        for chunk in state.chunks.values().filter(|chunk| chunk.active) {
            let Some(source) = state.sources.get(&chunk.source_id) else {
                continue;
            };
            if request
                .path_prefix
                .as_ref()
                .is_some_and(|prefix| !source.path.starts_with(prefix))
            {
                continue;
            }
            let tokens = tokenize(&chunk.text);
            let mut frequencies = HashMap::new();
            for token in &tokens {
                *frequencies.entry(token.clone()).or_insert(0_usize) += 1;
            }
            documents.push((chunk, tokens.len(), frequencies));
        }
        let document_count = documents.len();
        if document_count == 0 {
            return Ok(json!({
                "query": request.query,
                "results": [],
                "graph_context": {"nodes": [], "edges": []},
                "expanded_results": [],
                "message": "No current chunks match the optional path filter. Ingest authorized local documents first."
            }));
        }
        let average_length = documents
            .iter()
            .map(|(_, length, _)| *length)
            .sum::<usize>() as f64
            / document_count as f64;
        let mut document_frequency = BTreeMap::new();
        for term in &query_terms {
            let frequency = documents
                .iter()
                .filter(|(_, _, frequencies)| frequencies.contains_key(term))
                .count();
            document_frequency.insert(term, frequency);
        }
        let phrase = request.query.trim().to_ascii_lowercase();
        let mut ranked = documents
            .iter()
            .filter_map(|(chunk, length, frequencies)| {
                let mut score = 0.0;
                for term in &query_terms {
                    let frequency = frequencies.get(term).copied().unwrap_or(0) as f64;
                    if frequency == 0.0 {
                        continue;
                    }
                    let df = document_frequency.get(term).copied().unwrap_or(0) as f64;
                    let inverse_frequency = ((document_count as f64 - df + 0.5)
                        / (df + 0.5)
                        + 1.0)
                        .ln();
                    let denominator = frequency
                        + 1.5 * (0.25 + 0.75 * (*length as f64 / average_length.max(1.0)));
                    score += inverse_frequency * (frequency * 2.5 / denominator);
                }
                if phrase.len() >= 4 && chunk.text.to_ascii_lowercase().contains(&phrase) {
                    score *= 1.15;
                }
                (score > 0.0).then_some((*chunk, score))
            })
            .collect::<Vec<_>>();
        ranked.sort_by(|(left, left_score), (right, right_score)| {
            right_score
                .total_cmp(left_score)
                .then_with(|| left.id.cmp(&right.id))
        });
        let direct = ranked
            .into_iter()
            .take(limit)
            .map(|(chunk, score)| chunk_result(state, chunk, excerpt_limit, Some(score)))
            .collect::<Vec<_>>();
        let direct_ids = direct
            .iter()
            .filter_map(|result| result["chunk_id"].as_str().map(str::to_string))
            .collect::<BTreeSet<_>>();
        let (nodes, edges, expanded) = if request.graph_expansion {
            graph_expand(state, &direct_ids, graph_depth, limit.saturating_mul(2), excerpt_limit)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        Ok(json!({
            "query": request.query,
            "retrieval_method": "Local BM25-style lexical ranking with optional explicit-provenance graph expansion; no embeddings, vector database, network request, or external AI call.",
            "documents_searched": document_count,
            "results": direct,
            "graph_context": {"nodes": nodes, "edges": edges},
            "expanded_results": expanded,
            "generation_contract": "Ground claims only in returned text and inspectable references. Cite path:start_line-end_line and chunk_id for every factual claim. Label inference separately, report archived evidence as historical, and say when evidence is insufficient."
        }))
    })
}

pub fn fetch(store: &StateStore, request: FetchRequest) -> Result<Value, String> {
    if request.chunk_ids.is_empty() || request.chunk_ids.len() > 20 {
        return Err("chunk_ids must contain 1-20 IDs".into());
    }
    validate_payload(&request.chunk_ids)?;
    store.read(|state| {
        let mut chunks = Vec::new();
        let mut missing = Vec::new();
        for id in &request.chunk_ids {
            if let Some(chunk) = state.chunks.get(id) {
                chunks.push(chunk_result(state, chunk, MAX_CHUNK_BYTES, None));
            } else {
                missing.push(id);
            }
        }
        Ok(json!({
            "chunks": chunks,
            "missing": missing,
            "note": "Archived chunks are historical provenance, not current file content. Verify current source before relying on them."
        }))
    })
}

pub fn status(store: &StateStore) -> Result<Value, String> {
    store.read(|state| {
        let active = state.chunks.values().filter(|chunk| chunk.active).count();
        let archived = state.chunks.len().saturating_sub(active);
        let sources = state
            .sources
            .values()
            .take(100)
            .map(|source| {
                json!({
                    "source_id": source.id,
                    "root_index": source.root_index,
                    "path": source.path,
                    "language": source.language,
                    "content_sha256": source.content_sha256,
                    "current_chunks": source.chunk_ids.len(),
                    "updated_at": source.updated_at,
                })
            })
            .collect::<Vec<_>>();
        Ok(json!({
            "schema_version": state.schema_version,
            "revision": state.revision,
            "state_file": store.state_file_display(),
            "serialized_state_bytes": serde_json::to_vec(state).map_err(|error| error.to_string())?.len(),
            "sources": sources,
            "source_count": state.sources.len(),
            "source_list_truncated": state.sources.len() > 100,
            "current_chunks": active,
            "archived_chunks": archived,
            "graph": {"nodes": state.nodes.len(), "edges": state.edges.len()},
            "management": {"programs": state.programs.len(), "tasks": state.tasks.len(), "findings": state.findings.len(), "handoffs": state.handoffs.len()},
            "persistence": "Schema-versioned local JSON with interprocess locking and atomic replacement. Use one logical audit workspace per state file and back it up privately.",
            "secret_warning": "Do not treat automated secret rejection as complete. Review all material before ingestion and keep state files out of Git."
        }))
    })
}

fn chunk_text(content: &str) -> Vec<(usize, usize, String)> {
    let mut chunks = Vec::new();
    let mut buffer = String::new();
    let mut start_line = 1;
    let mut buffered_lines = 0;
    for (index, line) in content.lines().enumerate() {
        let line_number = index + 1;
        if !buffer.is_empty()
            && (buffered_lines >= MAX_CHUNK_LINES
                || buffer.len() + line.len() + 1 > MAX_CHUNK_BYTES)
        {
            flush_chunk(
                &mut chunks,
                &mut buffer,
                start_line,
                line_number - 1,
                &mut buffered_lines,
            );
        }
        if buffer.is_empty() {
            start_line = line_number;
        }
        if line.len() > MAX_CHUNK_BYTES && buffer.is_empty() {
            let mut remaining = line;
            while !remaining.is_empty() {
                let end = floor_char_boundary(remaining, MAX_CHUNK_BYTES);
                let (part, rest) = remaining.split_at(end);
                chunks.push((line_number, line_number, part.to_string()));
                remaining = rest;
            }
            continue;
        }
        if !buffer.is_empty() {
            buffer.push('\n');
        }
        buffer.push_str(line);
        buffered_lines += 1;
    }
    if !buffer.is_empty() {
        let end = start_line + buffered_lines.saturating_sub(1);
        flush_chunk(
            &mut chunks,
            &mut buffer,
            start_line,
            end,
            &mut buffered_lines,
        );
    }
    chunks
}

fn flush_chunk(
    chunks: &mut Vec<(usize, usize, String)>,
    buffer: &mut String,
    start: usize,
    end: usize,
    buffered_lines: &mut usize,
) {
    if !buffer.is_empty() {
        chunks.push((start, end, std::mem::take(buffer)));
        *buffered_lines = 0;
    }
}

fn tokenize(text: &str) -> Vec<String> {
    TOKEN
        .find_iter(text)
        .map(|token| token.as_str().to_ascii_lowercase())
        .collect()
}

fn chunk_result(
    state: &KnowledgeState,
    chunk: &ChunkRecord,
    excerpt_limit: usize,
    score: Option<f64>,
) -> Value {
    let source = state.sources.get(&chunk.source_id);
    let (text, truncated) = truncate_bytes(&chunk.text, excerpt_limit);
    json!({
        "chunk_id": chunk.id,
        "source_id": chunk.source_id,
        "score": score,
        "citation": {
            "root_index": source.map(|source| source.root_index),
            "path": source.map(|source| source.path.as_str()).unwrap_or("<missing source>"),
            "start_line": chunk.start_line,
            "end_line": chunk.end_line,
            "chunk_id": chunk.id,
            "source_sha256": source.map(|source| source.content_sha256.as_str()),
            "chunk_sha256": chunk.content_sha256,
        },
        "archived": !chunk.active,
        "text": text,
        "truncated": truncated,
        "full_chunk_bytes": chunk.text.len(),
    })
}

fn graph_expand(
    state: &KnowledgeState,
    direct_ids: &BTreeSet<String>,
    depth: usize,
    limit: usize,
    excerpt_limit: usize,
) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let mut node_ids = BTreeSet::new();
    for (id, node) in &state.nodes {
        if node.provenance.iter().any(|item| {
            item.chunk_id
                .as_ref()
                .is_some_and(|chunk| direct_ids.contains(chunk))
                || item.source_id.as_ref().is_some_and(|source| {
                    direct_ids.iter().any(|chunk_id| {
                        state
                            .chunks
                            .get(chunk_id)
                            .is_some_and(|chunk| &chunk.source_id == source)
                    })
                })
        }) {
            node_ids.insert(id.clone());
        }
    }
    let mut queue = node_ids
        .iter()
        .map(|id| (id.clone(), 0_usize))
        .collect::<VecDeque<_>>();
    let mut edge_ids = BTreeSet::new();
    while let Some((id, current_depth)) = queue.pop_front() {
        if current_depth >= depth || node_ids.len() >= 100 {
            continue;
        }
        for edge in state
            .edges
            .values()
            .filter(|edge| edge.source == id || edge.target == id)
        {
            edge_ids.insert(edge.id.clone());
            let neighbor = if edge.source == id {
                &edge.target
            } else {
                &edge.source
            };
            if state.nodes.contains_key(neighbor) && node_ids.insert(neighbor.clone()) {
                queue.push_back((neighbor.clone(), current_depth + 1));
            }
            if node_ids.len() >= 100 {
                break;
            }
        }
    }
    let nodes = node_ids
        .iter()
        .filter_map(|id| state.nodes.get(id))
        .map(|node| serde_json::to_value(node).unwrap_or_else(|_| json!({"id": node.id})))
        .collect::<Vec<_>>();
    let edges = edge_ids
        .iter()
        .filter_map(|id| state.edges.get(id))
        .map(|edge| serde_json::to_value(edge).unwrap_or_else(|_| json!({"id": edge.id})))
        .collect::<Vec<_>>();
    let mut expanded_ids = BTreeSet::new();
    for id in &node_ids {
        if let Some(node) = state.nodes.get(id) {
            for item in &node.provenance {
                if let Some(chunk_id) = &item.chunk_id {
                    if !direct_ids.contains(chunk_id) {
                        expanded_ids.insert(chunk_id.clone());
                    }
                }
            }
        }
    }
    let expanded = expanded_ids
        .iter()
        .filter_map(|id| state.chunks.get(id))
        .take(limit)
        .map(|chunk| {
            let mut result = chunk_result(state, chunk, excerpt_limit, None);
            result["retrieval_reason"] = json!(
                "Explicit provenance from graph-related node; not an independent lexical match"
            );
            result
        })
        .collect::<Vec<_>>();
    (nodes, edges, expanded)
}

fn upsert_source_node(state: &mut KnowledgeState, source: &SourceRecord) {
    let provenance = Provenance {
        source_id: Some(source.id.clone()),
        chunk_id: None,
        reference: None,
        note: Some("Current ingested local document".into()),
    };
    let node = GraphNode {
        id: source.id.clone(),
        kind: "source".into(),
        label: source.path.clone(),
        summary: format!(
            "{} document with SHA-256 {}",
            source.language, source.content_sha256
        ),
        properties: BTreeMap::from([
            ("path".into(), json!(source.path)),
            ("root_index".into(), json!(source.root_index)),
            ("content_sha256".into(), json!(source.content_sha256)),
            ("language".into(), json!(source.language)),
        ]),
        provenance: vec![provenance],
        status: Some("current".into()),
        updated_at: source.updated_at,
    };
    state.nodes.insert(source.id.clone(), node);
}

fn source_summary(source: &SourceRecord, status: &str) -> Value {
    json!({
        "source_id": source.id,
        "path": source.path,
        "root_index": source.root_index,
        "language": source.language,
        "content_sha256": source.content_sha256,
        "chunks": source.chunk_ids.len(),
        "first_chunk_id": source.chunk_ids.first(),
        "status": status,
    })
}

fn referenced_chunks(state: &KnowledgeState) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for provenance in state
        .nodes
        .values()
        .flat_map(|node| node.provenance.iter())
        .chain(state.edges.values().flat_map(|edge| edge.provenance.iter()))
        .chain(
            state
                .findings
                .values()
                .flat_map(|finding| finding.evidence.iter())
                .flat_map(|evidence| evidence.provenance.iter()),
        )
        .chain(
            state
                .handoffs
                .values()
                .flat_map(|handoff| handoff.provenance.iter()),
        )
        .chain(
            state
                .programs
                .values()
                .flat_map(|program| program.scope.iter())
                .flat_map(|scope| scope.provenance.iter()),
        )
    {
        if let Some(id) = &provenance.chunk_id {
            ids.insert(id.clone());
        }
    }
    ids
}

fn floor_char_boundary(text: &str, maximum: usize) -> usize {
    if text.len() <= maximum {
        return text.len();
    }
    let mut boundary = maximum;
    while !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    boundary
}

fn truncate_bytes(text: &str, maximum: usize) -> (String, bool) {
    if text.len() <= maximum {
        return (text.to_string(), false);
    }
    let boundary = floor_char_boundary(text, maximum);
    (format!("{}…", &text[..boundary]), true)
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Workspace, StateStore) {
        let root = tempfile::tempdir().unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let store = StateStore::new(workspace.clone(), 2 * 1024 * 1024);
        (root, workspace, store)
    }

    #[test]
    fn chunks_have_exact_lines_and_long_lines_are_bounded() {
        let content = format!("first\n{}\nlast", "x".repeat(6000));
        let chunks = chunk_text(&content);
        assert_eq!(chunks[0].0, 1);
        assert_eq!(chunks.last().unwrap().1, 3);
        assert!(chunks.iter().all(|chunk| chunk.2.len() <= MAX_CHUNK_BYTES));
    }

    #[test]
    fn ingestion_search_and_archived_provenance_are_honest() {
        let (root, workspace, store) = fixture();
        std::fs::write(
            root.path().join("policy.md"),
            "Reentrancy is in scope.\nUse a local fork.",
        )
        .unwrap();
        let ingested = ingest(
            &store,
            &workspace,
            IngestRequest {
                path: "policy.md".into(),
                max_files: None,
            },
        )
        .unwrap();
        let first_chunk = ingested["sources"][0]["first_chunk_id"]
            .as_str()
            .unwrap()
            .to_string();
        let found = search(
            &store,
            SearchRequest {
                query: "reentrancy local fork".into(),
                limit: None,
                path_prefix: None,
                graph_expansion: false,
                graph_depth: None,
                max_chunk_chars: None,
            },
        )
        .unwrap();
        assert_eq!(found["results"][0]["citation"]["start_line"], 1);
        std::fs::write(
            root.path().join("policy.md"),
            "Oracle review is now required.",
        )
        .unwrap();
        ingest(
            &store,
            &workspace,
            IngestRequest {
                path: "policy.md".into(),
                max_files: None,
            },
        )
        .unwrap();
        let old = store
            .read(|state| Ok(state.chunks.get(&first_chunk).cloned()))
            .unwrap();
        // Unreferenced obsolete chunks are pruned rather than presented as current.
        assert!(old.is_none());
        assert_eq!(
            search(
                &store,
                SearchRequest {
                    query: "reentrancy".into(),
                    limit: None,
                    path_prefix: None,
                    graph_expansion: false,
                    graph_depth: None,
                    max_chunk_chars: None
                }
            )
            .unwrap()["results"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn rejects_indexing_obvious_private_keys() {
        let (root, workspace, store) = fixture();
        std::fs::write(
            root.path().join("secret.txt"),
            format!("private_key = 0x{}", "a".repeat(64)),
        )
        .unwrap();
        assert!(ingest(
            &store,
            &workspace,
            IngestRequest {
                path: "secret.txt".into(),
                max_files: None,
            },
        )
        .is_err());
    }
}
