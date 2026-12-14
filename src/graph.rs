use std::collections::{BTreeMap, BTreeSet, VecDeque};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::state::{
    now, sha256_hex, validate_choice, validate_id, validate_payload, validate_text, GraphEdge,
    GraphNode, Provenance, StateStore,
};

pub const NODE_KINDS: &[&str] = &[
    "agent",
    "asset",
    "contract",
    "evidence",
    "exclusion",
    "finding",
    "function",
    "handoff",
    "known_issue",
    "poc",
    "program",
    "reference",
    "report",
    "scope",
    "source",
    "task",
    "tool",
    "other",
];
pub const EDGE_KINDS: &[&str] = &[
    "affects",
    "blocks",
    "contains",
    "depends_on",
    "derived_from",
    "disproves",
    "duplicates",
    "excludes",
    "handoff_to",
    "mitigates",
    "owns",
    "proves",
    "references",
    "related_to",
    "reports",
    "supports",
];

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GraphUpdateRequest {
    #[serde(default)]
    pub nodes: Vec<GraphNodeInput>,
    #[serde(default)]
    pub edges: Vec<GraphEdgeInput>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GraphNodeInput {
    pub id: String,
    /// Typed category such as asset, finding, evidence, poc, task, reference, tool, or report.
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
    /// Workflow status such as current, draft, confirmed, dismissed, or deprecated.
    pub status: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GraphEdgeInput {
    /// Optional stable ID. Otherwise derived from source, target, and relationship kind.
    pub id: Option<String>,
    pub source: String,
    pub target: String,
    /// Typed relationship such as affects, depends_on, proves, supports, or references.
    pub kind: String,
    pub note: Option<String>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GraphQueryRequest {
    /// Center node for neighbor traversal. Omit to filter/list nodes.
    pub id: Option<String>,
    pub kind: Option<String>,
    /// Case-insensitive text filter over ID, label, summary, and properties.
    pub query: Option<String>,
    /// Neighbor depth (1-3), used with id. Defaults to 1.
    pub depth: Option<usize>,
    /// Maximum returned nodes (1-200). Defaults to 50.
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GraphPathRequest {
    pub source: String,
    pub target: String,
    /// Maximum edge hops (1-8). Defaults to 6.
    pub max_depth: Option<usize>,
    /// Follow only source-to-target edge direction. Defaults to false for impact exploration.
    #[serde(default)]
    pub directed: bool,
}

pub fn update(store: &StateStore, request: GraphUpdateRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    if request.nodes.is_empty() && request.edges.is_empty() {
        return Err("provide at least one graph node or edge".into());
    }
    if request.nodes.len() > 200 || request.edges.len() > 400 {
        return Err("at most 200 nodes and 400 edges are accepted per update".into());
    }
    for node in &request.nodes {
        validate_id(&node.id, "node id")?;
        validate_choice("node kind", &node.kind, NODE_KINDS)?;
        validate_text("node label", &node.label, 1000, false)?;
        validate_text("node summary", &node.summary, 20_000, true)?;
        if node.id.starts_with("source:") {
            return Err("source: nodes are managed by knowledge_ingest".into());
        }
        if node.properties.len() > 100 {
            return Err(format!("{}: at most 100 properties are accepted", node.id));
        }
        if let Some(status) = &node.status {
            validate_text("node status", status, 100, false)?;
        }
    }
    for edge in &request.edges {
        if let Some(id) = &edge.id {
            validate_id(id, "edge id")?;
        }
        validate_id(&edge.source, "edge source")?;
        validate_id(&edge.target, "edge target")?;
        if edge.source == edge.target {
            return Err("self-referential graph edges are not accepted".into());
        }
        validate_choice("edge kind", &edge.kind, EDGE_KINDS)?;
        if let Some(note) = &edge.note {
            validate_text("edge note", note, 10_000, false)?;
        }
    }

    store.mutate(|state| {
        for node in &request.nodes {
            state.validate_provenance(&node.provenance)?;
        }
        for edge in &request.edges {
            state.validate_provenance(&edge.provenance)?;
            if !state.nodes.contains_key(&edge.source) && !request.nodes.iter().any(|node| node.id == edge.source) {
                return Err(format!("edge source node '{}' does not exist", edge.source));
            }
            if !state.nodes.contains_key(&edge.target) && !request.nodes.iter().any(|node| node.id == edge.target) {
                return Err(format!("edge target node '{}' does not exist", edge.target));
            }
        }
        let timestamp = now();
        let mut node_ids = Vec::new();
        for input in &request.nodes {
            let node = GraphNode {
                id: input.id.clone(),
                kind: input.kind.clone(),
                label: input.label.clone(),
                summary: input.summary.clone(),
                properties: input.properties.clone(),
                provenance: input.provenance.clone(),
                status: input.status.clone(),
                updated_at: timestamp,
            };
            state.nodes.insert(input.id.clone(), node);
            node_ids.push(input.id.clone());
        }
        let mut edge_ids = Vec::new();
        for input in &request.edges {
            let id = input.id.clone().unwrap_or_else(|| {
                let identity = format!("{}\0{}\0{}", input.source, input.target, input.kind);
                format!("edge:{}", &sha256_hex(identity.as_bytes())[..24])
            });
            if let Some(existing) = state.edges.get(&id) {
                if existing.source != input.source
                    || existing.target != input.target
                    || existing.kind != input.kind
                {
                    return Err(format!("edge ID '{id}' already identifies a different relationship"));
                }
            }
            state.edges.insert(
                id.clone(),
                GraphEdge {
                    id: id.clone(),
                    source: input.source.clone(),
                    target: input.target.clone(),
                    kind: input.kind.clone(),
                    note: input.note.clone(),
                    provenance: input.provenance.clone(),
                    updated_at: timestamp,
                },
            );
            edge_ids.push(id);
        }
        let missing_provenance = request
            .nodes
            .iter()
            .filter(|node| node.provenance.is_empty())
            .map(|node| node.id.clone())
            .chain(
                request
                    .edges
                    .iter()
                    .filter(|edge| edge.provenance.is_empty())
                    .map(|edge| {
                        edge.id.clone().unwrap_or_else(|| {
                            format!("{}-{}->{}", edge.source, edge.kind, edge.target)
                        })
                    }),
            )
            .collect::<Vec<_>>();
        Ok(json!({
            "status": "updated",
            "node_ids": node_ids,
            "edge_ids": edge_ids,
            "missing_provenance": missing_provenance,
            "warning": "Relationships without provenance are reviewer assertions, not verified facts. Add chunk/source references whenever possible."
        }))
    })
}

pub fn query(store: &StateStore, request: GraphQueryRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    if let Some(kind) = &request.kind {
        validate_choice("node kind", kind, NODE_KINDS)?;
    }
    if let Some(query) = &request.query {
        validate_text("graph query", query, 2000, false)?;
    }
    let limit = request.limit.unwrap_or(50).clamp(1, 200);
    store.read(|state| {
        let mut node_ids = BTreeSet::new();
        let mut edge_ids = BTreeSet::new();
        if let Some(center) = &request.id {
            validate_id(center, "node id")?;
            if !state.nodes.contains_key(center) {
                return Err(format!("unknown graph node '{center}'"));
            }
            let depth_limit = request.depth.unwrap_or(1).clamp(1, 3);
            let mut queue = VecDeque::from([(center.clone(), 0_usize)]);
            node_ids.insert(center.clone());
            while let Some((id, depth)) = queue.pop_front() {
                if depth >= depth_limit || node_ids.len() >= limit {
                    continue;
                }
                for edge in state.edges.values().filter(|edge| edge.source == id || edge.target == id) {
                    edge_ids.insert(edge.id.clone());
                    let neighbor = if edge.source == id { &edge.target } else { &edge.source };
                    if state.nodes.contains_key(neighbor) && node_ids.len() < limit && node_ids.insert(neighbor.clone()) {
                        queue.push_back((neighbor.clone(), depth + 1));
                    }
                }
            }
        } else {
            let needle = request.query.as_ref().map(|query| query.to_ascii_lowercase());
            for node in state.nodes.values() {
                if request.kind.as_ref().is_some_and(|kind| &node.kind != kind) {
                    continue;
                }
                if let Some(needle) = &needle {
                    let properties = serde_json::to_string(&node.properties).unwrap_or_default();
                    let haystack = format!("{} {} {} {}", node.id, node.label, node.summary, properties).to_ascii_lowercase();
                    if !haystack.contains(needle) {
                        continue;
                    }
                }
                node_ids.insert(node.id.clone());
                if node_ids.len() >= limit {
                    break;
                }
            }
            for edge in state.edges.values() {
                if node_ids.contains(&edge.source) && node_ids.contains(&edge.target) {
                    edge_ids.insert(edge.id.clone());
                }
            }
        }
        let nodes = node_ids.iter().filter_map(|id| state.nodes.get(id)).collect::<Vec<_>>();
        let edges = edge_ids.iter().filter_map(|id| state.edges.get(id)).collect::<Vec<_>>();
        Ok(json!({
            "nodes": nodes,
            "edges": edges,
            "returned_nodes": nodes.len(),
            "truncated": state.nodes.len() > nodes.len() && request.id.is_none(),
            "note": "Graph nodes are reviewer/system assertions. Inspect each provenance entry and archived/current citation before treating a relationship as established."
        }))
    })
}

pub fn path(store: &StateStore, request: GraphPathRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    validate_id(&request.source, "source")?;
    validate_id(&request.target, "target")?;
    let maximum_depth = request.max_depth.unwrap_or(6).clamp(1, 8);
    store.read(|state| {
        if !state.nodes.contains_key(&request.source) {
            return Err(format!("unknown source node '{}'", request.source));
        }
        if !state.nodes.contains_key(&request.target) {
            return Err(format!("unknown target node '{}'", request.target));
        }
        let mut queue = VecDeque::from([(request.source.clone(), 0_usize)]);
        let mut visited = BTreeSet::from([request.source.clone()]);
        let mut parent: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut found = false;
        while let Some((id, depth)) = queue.pop_front() {
            if id == request.target {
                found = true;
                break;
            }
            if depth >= maximum_depth || visited.len() >= 1000 {
                continue;
            }
            for edge in state.edges.values() {
                let neighbor = if edge.source == id {
                    edge.target.clone()
                } else if !request.directed && edge.target == id {
                    edge.source.clone()
                } else {
                    continue;
                };
                if visited.insert(neighbor.clone()) {
                    parent.insert(neighbor.clone(), (id.clone(), edge.id.clone()));
                    queue.push_back((neighbor, depth + 1));
                }
            }
        }
        if !found && !visited.contains(&request.target) {
            return Ok(json!({
                "found": false,
                "source": request.source,
                "target": request.target,
                "max_depth": maximum_depth,
                "message": "No bounded relationship path exists. This is not proof that no relationship exists outside the recorded graph."
            }));
        }
        let mut node_ids = vec![request.target.clone()];
        let mut edge_ids = Vec::new();
        let mut current = request.target.clone();
        while current != request.source {
            let (previous, edge) = parent
                .get(&current)
                .ok_or_else(|| "failed to reconstruct graph path".to_string())?;
            edge_ids.push(edge.clone());
            node_ids.push(previous.clone());
            current = previous.clone();
        }
        node_ids.reverse();
        edge_ids.reverse();
        let nodes = node_ids.iter().filter_map(|id| state.nodes.get(id)).collect::<Vec<_>>();
        let edges = edge_ids.iter().filter_map(|id| state.edges.get(id)).collect::<Vec<_>>();
        Ok(json!({"found": true, "hops": edges.len(), "nodes": nodes, "edges": edges, "directed": request.directed}))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::Workspace;

    fn store() -> (tempfile::TempDir, StateStore) {
        let root = tempfile::tempdir().unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let store = StateStore::new(workspace, 1024 * 1024);
        (root, store)
    }

    fn node(id: &str) -> GraphNodeInput {
        GraphNodeInput {
            id: id.into(),
            kind: "asset".into(),
            label: id.into(),
            summary: "test".into(),
            properties: BTreeMap::new(),
            provenance: vec![Provenance {
                source_id: None,
                chunk_id: None,
                reference: Some("local synthetic fixture".into()),
                note: None,
            }],
            status: None,
        }
    }

    #[test]
    fn traverses_typed_relationships() {
        let (_root, store) = store();
        update(
            &store,
            GraphUpdateRequest {
                nodes: vec![node("asset:a"), node("asset:b")],
                edges: vec![GraphEdgeInput {
                    id: None,
                    source: "asset:a".into(),
                    target: "asset:b".into(),
                    kind: "affects".into(),
                    note: None,
                    provenance: vec![],
                }],
            },
        )
        .unwrap();
        let result = path(
            &store,
            GraphPathRequest {
                source: "asset:a".into(),
                target: "asset:b".into(),
                max_depth: None,
                directed: true,
            },
        )
        .unwrap();
        assert_eq!(result["hops"], 1);
    }

    #[test]
    fn rejects_missing_edge_endpoints() {
        let (_root, store) = store();
        assert!(update(
            &store,
            GraphUpdateRequest {
                nodes: vec![],
                edges: vec![GraphEdgeInput {
                    id: None,
                    source: "asset:a".into(),
                    target: "asset:b".into(),
                    kind: "affects".into(),
                    note: None,
                    provenance: vec![]
                }],
            }
        )
        .is_err());
    }
}
