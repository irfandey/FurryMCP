use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    graph,
    report::{self, FindingInput},
    state::{
        now, sha256_hex, validate_choice, validate_id, validate_payload, validate_text,
        EvidenceRecord, FindingRecord, GraphEdge, GraphNode, HandoffRecord, KnowledgeState,
        KnownIssue, ProgramRecord, Provenance, ScopeItem, StateStore, TaskRecord,
    },
};

const PROGRAM_STATUSES: &[&str] = &["draft", "active", "paused", "completed"];
const SCOPE_STATUSES: &[&str] = &["in_scope", "out_of_scope", "conditional", "known_issue"];
const SCOPE_KINDS: &[&str] = &[
    "asset",
    "repository",
    "contract",
    "account",
    "object",
    "url",
    "other",
];
const TASK_STATUSES: &[&str] = &["backlog", "in_progress", "blocked", "done", "cancelled"];
const TASK_PHASES: &[&str] = &[
    "scope_recon",
    "static_triage",
    "manual_hunting",
    "poc_validation",
    "severity_validity",
    "private_reporting",
    "other",
];
const PRIORITIES: &[&str] = &["low", "medium", "high", "critical"];
const LIFECYCLES: &[&str] = &[
    "lead",
    "confirmed",
    "dismissed",
    "submitted",
    "resolved",
    "duplicate",
    "out_of_scope",
    "known_issue",
];
const EVIDENCE_KINDS: &[&str] = &[
    "source_review",
    "static_analysis",
    "local_poc",
    "balance_trace",
    "negative_control",
    "external_reference",
    "other",
];
const EXECUTION_STATUSES: &[&str] = &[
    "executed_passed",
    "executed_failed",
    "not_executed",
    "not_required",
];

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProgramUpsertRequest {
    pub id: String,
    pub name: String,
    /// immunefi, sherlock, cantina, hackenproof, code4rena_legacy, generic, or another label.
    pub platform: String,
    pub url: Option<String>,
    /// Exact authorization/contest/owner permission statement and where it was recorded.
    pub authorization: String,
    /// Must be true only after the reviewer checked the current program rules.
    pub authorization_confirmed: bool,
    /// draft, active, paused, or completed. Active requires authorization and scope.
    pub status: String,
    #[serde(default)]
    pub scope: Vec<ScopeItem>,
    #[serde(default)]
    pub known_issues: Vec<KnownIssue>,
    /// Confirm that current known/acknowledged issues and previous reports were reviewed.
    pub known_issues_reviewed: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProgramQueryRequest {
    /// Omit when only one program exists. Use knowledge_status for global counts.
    pub program_id: Option<String>,
    /// Optionally classify an exact locator against recorded scope; no match means unknown.
    pub asset: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct TaskUpsertRequest {
    pub id: String,
    pub program_id: String,
    pub title: String,
    pub phase: String,
    pub status: String,
    pub priority: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    pub assigned_agent: Option<String>,
    /// One concrete action the next agent can perform.
    pub next_action: String,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct TaskQueryRequest {
    pub program_id: Option<String>,
    pub status: Option<String>,
    pub assigned_agent: Option<String>,
    /// Return only unblocked backlog tasks.
    #[serde(default)]
    pub ready_only: bool,
    /// Maximum tasks (1-200). Defaults to 100.
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct FindingUpsertRequest {
    pub program_id: String,
    /// Same finding and PoC schema accepted by create_audit_report.
    pub finding: FindingInput,
    /// lead, confirmed, dismissed, submitted, resolved, duplicate, out_of_scope, or known_issue.
    pub lifecycle: String,
    /// Substantive manual confirmation/dismissal/eligibility reason.
    pub triage_reason: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceAddRequest {
    /// Optional stable evidence ID; otherwise generated from the workspace sequence.
    pub id: Option<String>,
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
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct FindingQueryRequest {
    pub program_id: Option<String>,
    pub lifecycle: Option<String>,
    pub severity: Option<String>,
    #[serde(default)]
    pub submission_ready_only: bool,
    /// Maximum findings (1-200). Defaults to 100.
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct HandoffSaveRequest {
    pub id: String,
    pub program_id: String,
    pub from_agent: String,
    pub to_agent: Option<String>,
    pub summary: String,
    #[serde(default)]
    pub completed: Vec<String>,
    #[serde(default)]
    pub next_actions: Vec<String>,
    #[serde(default)]
    pub open_questions: Vec<String>,
    #[serde(default)]
    pub task_ids: Vec<String>,
    #[serde(default)]
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct HandoffResumeRequest {
    /// Exact handoff ID, or omit to use the latest handoff for a program.
    pub handoff_id: Option<String>,
    pub program_id: Option<String>,
}

pub fn upsert_program(store: &StateStore, request: ProgramUpsertRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    validate_id(&request.id, "program id")?;
    validate_text("program name", &request.name, 500, false)?;
    validate_text("platform", &request.platform, 100, false)?;
    validate_text("authorization", &request.authorization, 20_000, false)?;
    validate_choice("program status", &request.status, PROGRAM_STATUSES)?;
    if let Some(url) = &request.url {
        validate_http_url(url)?;
    }
    if let Some(notes) = &request.notes {
        validate_text("program notes", notes, 30_000, false)?;
    }
    if request.scope.len() > 500 || request.known_issues.len() > 500 {
        return Err("at most 500 scope entries and 500 known issues are accepted".into());
    }
    let mut scope_ids = BTreeSet::new();
    for item in &request.scope {
        validate_id(&item.id, "scope id")?;
        if !scope_ids.insert(&item.id) {
            return Err(format!("duplicate scope ID '{}'", item.id));
        }
        validate_choice("scope kind", &item.kind, SCOPE_KINDS)?;
        validate_choice("scope status", &item.status, SCOPE_STATUSES)?;
        validate_text("scope locator", &item.locator, 5000, false)?;
        if let Some(conditions) = &item.conditions {
            validate_text("scope conditions", conditions, 20_000, false)?;
        }
        if item.status == "conditional" && item.conditions.is_none() {
            return Err(format!(
                "{}: conditional scope requires conditions",
                item.id
            ));
        }
    }
    let mut known_ids = BTreeSet::new();
    for issue in &request.known_issues {
        validate_id(&issue.id, "known issue id")?;
        if !known_ids.insert(&issue.id) {
            return Err(format!("duplicate known-issue ID '{}'", issue.id));
        }
        validate_text("known issue title", &issue.title, 1000, false)?;
        validate_text("known issue reason", &issue.reason, 20_000, false)?;
        if issue.references.len() > 100 {
            return Err(format!("{}: too many known-issue references", issue.id));
        }
        for reference in &issue.references {
            validate_text("known issue reference", reference, 2048, false)?;
        }
    }
    if request.status == "active" {
        if !request.authorization_confirmed {
            return Err("an active program requires authorization_confirmed=true".into());
        }
        if !request.known_issues_reviewed {
            return Err("an active program requires known_issues_reviewed=true".into());
        }
        if !request.scope.iter().any(|item| item.status == "in_scope") {
            return Err("an active program requires at least one exact in_scope entry".into());
        }
    }

    store.mutate(|state| {
        for item in &request.scope {
            state.validate_provenance(&item.provenance)?;
        }
        let timestamp = now();
        let (created_at, revision) = state
            .programs
            .get(&request.id)
            .map(|record| (record.created_at, record.revision.saturating_add(1)))
            .unwrap_or((timestamp, 1));
        let record = ProgramRecord {
            id: request.id.clone(),
            name: request.name.clone(),
            platform: request.platform.clone(),
            url: request.url.clone(),
            authorization: request.authorization.clone(),
            authorization_confirmed: request.authorization_confirmed,
            status: request.status.clone(),
            scope: request.scope.clone(),
            known_issues: request.known_issues.clone(),
            known_issues_reviewed: request.known_issues_reviewed,
            notes: request.notes.clone(),
            created_at,
            updated_at: timestamp,
            revision,
        };
        sync_program_graph(state, &record);
        state.programs.insert(record.id.clone(), record.clone());
        Ok(json!({
            "status": "saved",
            "program": record,
            "authorization_gate": authorization_gate(&record),
            "warning": "FurryMCP records reviewer-supplied authorization; it cannot verify a program's legal authorization. Recheck current program rules before testing or submission."
        }))
    })
}

pub fn program_status(store: &StateStore, request: ProgramQueryRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    store.read(|state| {
        let program = select_program(state, request.program_id.as_deref())?;
        let asset_classification = if let Some(asset) = &request.asset {
            validate_text("asset", asset, 5000, false)?;
            let matches = program
                .scope
                .iter()
                .filter(|item| {
                    item.locator == *asset
                        || (asset.starts_with("0x")
                            && item.locator.eq_ignore_ascii_case(asset))
                })
                .collect::<Vec<_>>();
            let statuses = matches.iter().map(|item| item.status.as_str()).collect::<BTreeSet<_>>();
            let classification = if statuses.is_empty() {
                "unknown_not_listed"
            } else if statuses.len() > 1 {
                "conflicting_scope_entries"
            } else {
                statuses.first().copied().unwrap_or("unknown_not_listed")
            };
            Some(json!({
                "asset": asset,
                "classification": classification,
                "matches": matches,
                "authorization_meaning": "Unknown is not authorization. Conditional requires every recorded condition. Conflicting entries require manual review of current program rules."
            }))
        } else {
            None
        };
        let tasks = state.tasks.values().filter(|task| task.program_id == program.id).collect::<Vec<_>>();
        let findings = state.findings.values().filter(|finding| finding.program_id == program.id).collect::<Vec<_>>();
        Ok(json!({
            "program": program,
            "authorization_gate": authorization_gate(program),
            "asset_classification": asset_classification,
            "task_counts": {
                "total": tasks.len(),
                "done": tasks.iter().filter(|task| task.status == "done").count(),
                "blocked_or_waiting": tasks.iter().filter(|task| !blocked_by(state, task).is_empty()).count(),
            },
            "finding_counts": {
                "total": findings.len(),
                "confirmed": findings.iter().filter(|finding| finding.lifecycle == "confirmed").count(),
                "submission_ready": findings.iter().filter(|finding| submission_gaps(state, finding).is_empty()).count(),
            },
            "next_actions": ready_tasks(state, Some(&program.id), 20),
        }))
    })
}

pub fn upsert_task(store: &StateStore, request: TaskUpsertRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    validate_id(&request.id, "task id")?;
    validate_id(&request.program_id, "program id")?;
    validate_text("task title", &request.title, 1000, false)?;
    validate_choice("task phase", &request.phase, TASK_PHASES)?;
    validate_choice("task status", &request.status, TASK_STATUSES)?;
    validate_choice("task priority", &request.priority, PRIORITIES)?;
    validate_text("next_action", &request.next_action, 20_000, false)?;
    if request.depends_on.len() > 100 {
        return Err("at most 100 task dependencies are accepted".into());
    }
    if request
        .depends_on
        .iter()
        .any(|dependency| dependency == &request.id)
    {
        return Err("a task cannot depend on itself".into());
    }
    for dependency in &request.depends_on {
        validate_id(dependency, "dependency id")?;
    }
    if let Some(agent) = &request.assigned_agent {
        validate_text("assigned_agent", agent, 500, false)?;
    }
    if let Some(notes) = &request.notes {
        validate_text("task notes", notes, 30_000, false)?;
    }
    store.mutate(|state| {
        if !state.programs.contains_key(&request.program_id) {
            return Err(format!("unknown program '{}'", request.program_id));
        }
        for dependency in &request.depends_on {
            let task = state.tasks.get(dependency).ok_or_else(|| format!("unknown dependency task '{dependency}'"))?;
            if task.program_id != request.program_id {
                return Err("task dependencies must belong to the same program".into());
            }
        }
        if request.status == "done" {
            let incomplete = request.depends_on.iter().filter(|dependency| {
                state.tasks.get(*dependency).is_some_and(|task| task.status != "done")
            }).collect::<Vec<_>>();
            if !incomplete.is_empty() {
                return Err(format!("cannot complete task before dependencies are done: {incomplete:?}"));
            }
        }
        if state
            .tasks
            .get(&request.id)
            .is_some_and(|task| task.program_id != request.program_id)
        {
            return Err("a task ID cannot be moved between programs".into());
        }
        let timestamp = now();
        let (created_at, revision) = state.tasks.get(&request.id)
            .map(|task| (task.created_at, task.revision.saturating_add(1)))
            .unwrap_or((timestamp, 1));
        let record = TaskRecord {
            id: request.id.clone(),
            program_id: request.program_id.clone(),
            title: request.title.clone(),
            phase: request.phase.clone(),
            status: request.status.clone(),
            priority: request.priority.clone(),
            depends_on: request.depends_on.clone(),
            assigned_agent: request.assigned_agent.clone(),
            next_action: request.next_action.clone(),
            notes: request.notes.clone(),
            created_at,
            updated_at: timestamp,
            revision,
        };
        if task_would_cycle(state, &record) {
            return Err("task dependency update would create a cycle".into());
        }
        sync_task_graph(state, &record);
        state.tasks.insert(record.id.clone(), record.clone());
        Ok(json!({"status": "saved", "task": record, "blocked_by": blocked_by(state, state.tasks.get(&request.id).unwrap())}))
    })
}

pub fn list_tasks(store: &StateStore, request: TaskQueryRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    if let Some(status) = &request.status {
        validate_choice("task status", status, TASK_STATUSES)?;
    }
    let limit = request.limit.unwrap_or(100).clamp(1, 200);
    store.read(|state| {
        if let Some(program_id) = &request.program_id {
            if !state.programs.contains_key(program_id) {
                return Err(format!("unknown program '{program_id}'"));
            }
        }
        let mut tasks = state.tasks.values().filter(|task| {
            request.program_id.as_ref().is_none_or(|id| &task.program_id == id)
                && request.status.as_ref().is_none_or(|status| &task.status == status)
                && request.assigned_agent.as_ref().is_none_or(|agent| task.assigned_agent.as_ref() == Some(agent))
                && (!request.ready_only || (task.status == "backlog" && blocked_by(state, task).is_empty()))
        }).map(|task| {
            let mut value = serde_json::to_value(task).unwrap_or_else(|_| json!({"id": task.id}));
            value["blocked_by"] = json!(blocked_by(state, task));
            value
        }).collect::<Vec<_>>();
        tasks.sort_by(|left, right| {
            priority_rank(right["priority"].as_str().unwrap_or("low"))
                .cmp(&priority_rank(left["priority"].as_str().unwrap_or("low")))
                .then_with(|| left["id"].as_str().unwrap_or("").cmp(right["id"].as_str().unwrap_or("")))
        });
        let total = tasks.len();
        tasks.truncate(limit);
        Ok(json!({"tasks": tasks, "total_matching": total, "truncated": total > limit, "next_actions": ready_tasks(state, request.program_id.as_deref(), 20)}))
    })
}

pub fn upsert_finding(store: &StateStore, request: FindingUpsertRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    validate_id(&request.program_id, "program id")?;
    validate_id(&request.finding.id, "finding id")?;
    validate_choice("finding lifecycle", &request.lifecycle, LIFECYCLES)?;
    validate_text("triage_reason", &request.triage_reason, 30_000, false)?;
    report::validate_finding(&request.finding)?;
    if request.lifecycle != "lead" && request.triage_reason.trim().len() < 20 {
        return Err(
            "non-lead lifecycle requires a substantive triage_reason of at least 20 bytes".into(),
        );
    }
    store.mutate(|state| {
        let program = state.programs.get(&request.program_id).ok_or_else(|| format!("unknown program '{}'", request.program_id))?;
        if matches!(request.lifecycle.as_str(), "submitted" | "resolved") && !authorization_gate(program).is_empty() {
            return Err("submitted/resolved findings require an active, authorized program with reviewed scope and known issues".into());
        }
        let timestamp = now();
        let existing = state.findings.get(&request.finding.id);
        if let Some(existing) = existing {
            if existing.program_id != request.program_id {
                return Err("a finding ID cannot be moved between programs".into());
            }
        }
        let record = FindingRecord {
            program_id: request.program_id.clone(),
            finding: request.finding.clone(),
            lifecycle: request.lifecycle.clone(),
            triage_reason: request.triage_reason.clone(),
            evidence: existing.map(|record| record.evidence.clone()).unwrap_or_default(),
            created_at: existing.map(|record| record.created_at).unwrap_or(timestamp),
            updated_at: timestamp,
            revision: existing.map(|record| record.revision.saturating_add(1)).unwrap_or(1),
        };
        if matches!(request.lifecycle.as_str(), "submitted" | "resolved") {
            let gaps = submission_gaps(state, &record);
            if !gaps.is_empty() {
                return Err(format!("finding is not submission-ready: {}", gaps.join("; ")));
            }
        }
        sync_finding_graph(state, &record);
        state.findings.insert(record.finding.id.clone(), record.clone());
        Ok(json!({
            "status": "saved",
            "finding": record,
            "submission_gaps": submission_gaps(state, state.findings.get(&request.finding.id).unwrap()),
            "evidence_semantics": "An unexecuted or failed PoC remains provisional. Add evidence separately; recording evidence never changes the report PoC status automatically."
        }))
    })
}

pub fn add_evidence(store: &StateStore, request: EvidenceAddRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    validate_id(&request.finding_id, "finding id")?;
    if let Some(id) = &request.id {
        validate_id(id, "evidence id")?;
    }
    validate_choice("evidence kind", &request.kind, EVIDENCE_KINDS)?;
    validate_choice(
        "execution_status",
        &request.execution_status,
        EXECUTION_STATUSES,
    )?;
    validate_text("evidence notes", &request.notes, 30_000, false)?;
    if let Some(path) = &request.path {
        validate_text("evidence path", path, 5000, false)?;
    }
    if request.kind == "local_poc" && request.path.is_none() {
        return Err("local_poc evidence requires path".into());
    }
    match request.execution_status.as_str() {
        "executed_passed" | "executed_failed" => {
            if request
                .command
                .as_ref()
                .is_none_or(|command| command.trim().is_empty())
            {
                return Err("executed evidence requires the exact local command".into());
            }
            if request
                .observed_result
                .as_ref()
                .is_none_or(|result| result.trim().is_empty())
            {
                return Err("executed evidence requires observed_result".into());
            }
        }
        "not_executed" => {
            if request
                .not_executed_reason
                .as_ref()
                .is_none_or(|reason| reason.trim().is_empty())
            {
                return Err("not_executed evidence requires not_executed_reason".into());
            }
        }
        _ => {}
    }
    for value in [
        &request.command,
        &request.observed_result,
        &request.not_executed_reason,
    ]
    .into_iter()
    .flatten()
    {
        validate_text("evidence detail", value, 30_000, false)?;
    }
    store.mutate(|state| {
        state.validate_provenance(&request.provenance)?;
        if !state.findings.contains_key(&request.finding_id) {
            return Err(format!("unknown finding '{}'", request.finding_id));
        }
        let id = request.id.clone().unwrap_or_else(|| state.sequence_id("evidence"));
        if state.findings.values().flat_map(|finding| finding.evidence.iter()).any(|evidence| evidence.id == id) {
            return Err(format!("evidence ID '{id}' already exists"));
        }
        let evidence = EvidenceRecord {
            id: id.clone(),
            finding_id: request.finding_id.clone(),
            kind: request.kind.clone(),
            path: request.path.clone(),
            execution_status: request.execution_status.clone(),
            command: request.command.clone(),
            observed_result: request.observed_result.clone(),
            not_executed_reason: request.not_executed_reason.clone(),
            notes: request.notes.clone(),
            provenance: request.provenance.clone(),
            created_at: now(),
        };
        let finding = state.findings.get_mut(&request.finding_id).unwrap();
        finding.evidence.push(evidence.clone());
        finding.updated_at = now();
        finding.revision = finding.revision.saturating_add(1);
        let snapshot = finding.clone();
        sync_evidence_graph(state, &snapshot, &evidence);
        Ok(json!({
            "status": "added",
            "evidence": evidence,
            "finding_id": request.finding_id,
            "submission_gaps": submission_gaps(state, &snapshot),
            "warning": "Evidence was appended without changing FindingInput.poc. Update the finding separately with the exact observed status; executed_failed and not_executed never mean a passing PoC."
        }))
    })
}

pub fn list_findings(store: &StateStore, request: FindingQueryRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    if let Some(lifecycle) = &request.lifecycle {
        validate_choice("finding lifecycle", lifecycle, LIFECYCLES)?;
    }
    if let Some(severity) = &request.severity {
        validate_choice(
            "severity",
            severity,
            &["Critical", "High", "Medium", "Low", "Informational"],
        )?;
    }
    let limit = request.limit.unwrap_or(100).clamp(1, 200);
    store.read(|state| {
        let mut records = state.findings.values().filter(|record| {
            request.program_id.as_ref().is_none_or(|id| &record.program_id == id)
                && request.lifecycle.as_ref().is_none_or(|status| &record.lifecycle == status)
                && request.severity.as_ref().is_none_or(|severity| record.finding.severity.eq_ignore_ascii_case(severity))
                && (!request.submission_ready_only || submission_gaps(state, record).is_empty())
        }).collect::<Vec<_>>();
        records.sort_by(|left, right| left.finding.id.cmp(&right.finding.id));
        let total = records.len();
        records.truncate(limit);
        let findings = records.iter().map(|record| {
            let mut value = serde_json::to_value(record).unwrap_or_else(|_| json!({"id": record.finding.id}));
            value["submission_gaps"] = json!(submission_gaps(state, record));
            value
        }).collect::<Vec<_>>();
        Ok(json!({
            "findings": findings,
            "report_findings": records.iter().map(|record| record.finding.clone()).collect::<Vec<_>>(),
            "total_matching": total,
            "truncated": total > limit,
            "report_compatibility": "report_findings uses FindingInput directly and can be supplied to create_audit_report after program rules and evidence are reviewed.",
            "readiness_policy": "Submission-ready requires an active authorized program, eligible lifecycle, valid report schema, and—for Critical/High/disputed Medium—both an executed report PoC and matching executed_passed local_poc evidence."
        }))
    })
}

pub fn save_handoff(store: &StateStore, request: HandoffSaveRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    validate_id(&request.id, "handoff id")?;
    validate_id(&request.program_id, "program id")?;
    validate_text("from_agent", &request.from_agent, 500, false)?;
    validate_text("handoff summary", &request.summary, 30_000, false)?;
    if let Some(agent) = &request.to_agent {
        validate_text("to_agent", agent, 500, false)?;
    }
    for (name, values, maximum) in [
        ("completed", &request.completed, 100),
        ("next_actions", &request.next_actions, 100),
        ("open_questions", &request.open_questions, 100),
        ("task_ids", &request.task_ids, 200),
        ("finding_ids", &request.finding_ids, 200),
    ] {
        if values.len() > maximum {
            return Err(format!("{name} exceeds {maximum} entries"));
        }
        for value in values {
            validate_text(name, value, 30_000, false)?;
        }
    }
    store.mutate(|state| {
        if !state.programs.contains_key(&request.program_id) {
            return Err(format!("unknown program '{}'", request.program_id));
        }
        state.validate_provenance(&request.provenance)?;
        for id in &request.task_ids {
            if state.tasks.get(id).is_none_or(|task| task.program_id != request.program_id) {
                return Err(format!("unknown or cross-program handoff task '{id}'"));
            }
        }
        for id in &request.finding_ids {
            if state.findings.get(id).is_none_or(|finding| finding.program_id != request.program_id) {
                return Err(format!("unknown or cross-program handoff finding '{id}'"));
            }
        }
        let timestamp = now();
        let (created_at, revision) = state.handoffs.get(&request.id)
            .map(|handoff| (handoff.created_at, handoff.revision.saturating_add(1)))
            .unwrap_or((timestamp, 1));
        let record = HandoffRecord {
            id: request.id.clone(), program_id: request.program_id.clone(), from_agent: request.from_agent.clone(),
            to_agent: request.to_agent.clone(), summary: request.summary.clone(), completed: request.completed.clone(),
            next_actions: request.next_actions.clone(), open_questions: request.open_questions.clone(),
            task_ids: request.task_ids.clone(), finding_ids: request.finding_ids.clone(), provenance: request.provenance.clone(),
            created_at, updated_at: timestamp, revision,
        };
        sync_handoff_graph(state, &record);
        state.handoffs.insert(record.id.clone(), record.clone());
        Ok(json!({"status": "saved", "handoff": record, "next_step": "Use handoff_resume with this ID or program ID. Keep the handoff and state file private."}))
    })
}

pub fn resume_handoff(store: &StateStore, request: HandoffResumeRequest) -> Result<Value, String> {
    validate_payload(&request)?;
    store.read(|state| {
        let handoff = if let Some(id) = &request.handoff_id {
            let handoff = state.handoffs.get(id).ok_or_else(|| format!("unknown handoff '{id}'"))?;
            if request.program_id.as_ref().is_some_and(|program| program != &handoff.program_id) {
                return Err("handoff does not belong to requested program".into());
            }
            Some(handoff)
        } else {
            let program = select_program(state, request.program_id.as_deref())?;
            state.handoffs.values().filter(|handoff| handoff.program_id == program.id)
                .max_by(|left, right| left.updated_at.cmp(&right.updated_at).then_with(|| left.id.cmp(&right.id)))
        };
        let program_id = match handoff {
            Some(handoff) => handoff.program_id.clone(),
            None => select_program(state, request.program_id.as_deref())?.id.clone(),
        };
        let program = state.programs.get(&program_id).unwrap();
        let tasks = state.tasks.values().filter(|task| task.program_id == program_id).collect::<Vec<_>>();
        let findings = state.findings.values().filter(|finding| finding.program_id == program_id).collect::<Vec<_>>();
        let finding_status = findings.iter().map(|finding| json!({
            "id": finding.finding.id,
            "title": finding.finding.title,
            "severity": finding.finding.severity,
            "lifecycle": finding.lifecycle,
            "poc_status": finding.finding.poc.as_ref().map(|poc| poc.status.as_str()),
            "submission_gaps": submission_gaps(state, finding),
        })).collect::<Vec<_>>();
        let cited_chunks = handoff.into_iter().flat_map(|handoff| handoff.provenance.iter()).filter_map(|provenance| provenance.chunk_id.as_ref())
            .filter_map(|id| state.chunks.get(id)).map(|chunk| json!({
                "chunk_id": chunk.id, "source_id": chunk.source_id, "start_line": chunk.start_line,
                "end_line": chunk.end_line, "archived": !chunk.active, "text": chunk.text,
            })).collect::<Vec<_>>();
        Ok(json!({
            "handoff": handoff,
            "resume_packet": {
                "program": program,
                "authorization_gaps": authorization_gate(program),
                "open_tasks": tasks.iter().filter(|task| !matches!(task.status.as_str(), "done" | "cancelled")).collect::<Vec<_>>(),
                "ready_tasks": ready_tasks(state, Some(&program_id), 20),
                "findings": finding_status,
                "cited_chunks": cited_chunks,
                "graph": {"nodes": state.nodes.len(), "edges": state.edges.len()},
            },
            "resume_contract": "Recheck current program rules, inspect citations, resume ready tasks, and preserve actual PoC status. Archived citations are historical. Do not disclose findings publicly without permission."
        }))
    })
}

fn select_program<'a>(
    state: &'a KnowledgeState,
    id: Option<&str>,
) -> Result<&'a ProgramRecord, String> {
    if let Some(id) = id {
        return state
            .programs
            .get(id)
            .ok_or_else(|| format!("unknown program '{id}'"));
    }
    if state.programs.len() == 1 {
        Ok(state.programs.values().next().unwrap())
    } else if state.programs.is_empty() {
        Err("no program is recorded; use program_upsert first".into())
    } else {
        Err("program_id is required when multiple programs exist".into())
    }
}

fn authorization_gate(program: &ProgramRecord) -> Vec<String> {
    let mut gaps = Vec::new();
    if program.status != "active" {
        gaps.push(format!("program status is {}, not active", program.status));
    }
    if !program.authorization_confirmed {
        gaps.push("authorization has not been confirmed".into());
    }
    if !program.known_issues_reviewed {
        gaps.push("known issues and previous reports have not been marked reviewed".into());
    }
    if !program.scope.iter().any(|item| item.status == "in_scope") {
        gaps.push("no exact in_scope asset is recorded".into());
    }
    gaps
}

fn blocked_by(state: &KnowledgeState, task: &TaskRecord) -> Vec<String> {
    task.depends_on
        .iter()
        .filter(|dependency| {
            state
                .tasks
                .get(*dependency)
                .is_none_or(|dependency| dependency.status != "done")
        })
        .cloned()
        .collect()
}

fn ready_tasks(state: &KnowledgeState, program_id: Option<&str>, limit: usize) -> Vec<Value> {
    let mut tasks = state
        .tasks
        .values()
        .filter(|task| {
            program_id.is_none_or(|id| task.program_id == id)
                && matches!(task.status.as_str(), "backlog" | "in_progress")
                && blocked_by(state, task).is_empty()
        })
        .collect::<Vec<_>>();
    tasks.sort_by(|left, right| {
        priority_rank(&right.priority)
            .cmp(&priority_rank(&left.priority))
            .then_with(|| left.id.cmp(&right.id))
    });
    tasks.truncate(limit);
    tasks.into_iter().map(|task| json!({"task_id": task.id, "priority": task.priority, "phase": task.phase, "status": task.status, "assigned_agent": task.assigned_agent, "next_action": task.next_action})).collect()
}

fn priority_rank(priority: &str) -> usize {
    match priority {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

fn task_would_cycle(state: &KnowledgeState, proposed: &TaskRecord) -> bool {
    let mut stack = proposed.depends_on.clone();
    let mut visited = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if id == proposed.id {
            return true;
        }
        if !visited.insert(id.clone()) {
            continue;
        }
        if id == proposed.id {
            return true;
        }
        if let Some(task) = state.tasks.get(&id) {
            stack.extend(task.depends_on.clone());
        }
    }
    false
}

fn submission_gaps(state: &KnowledgeState, record: &FindingRecord) -> Vec<String> {
    let mut gaps = Vec::new();
    if let Some(program) = state.programs.get(&record.program_id) {
        gaps.extend(authorization_gate(program));
    } else {
        gaps.push("program record is missing".into());
    }
    if matches!(
        record.lifecycle.as_str(),
        "lead" | "dismissed" | "duplicate" | "out_of_scope" | "known_issue"
    ) {
        gaps.push(format!(
            "lifecycle '{}' is not submission-eligible",
            record.lifecycle
        ));
    }
    if let Err(error) = report::validate_finding(&record.finding) {
        gaps.push(error);
    }
    let severity = record.finding.severity.to_ascii_lowercase();
    let mandatory = severity == "critical"
        || severity == "high"
        || (severity == "medium" && record.finding.disputed);
    if mandatory {
        if record
            .finding
            .poc
            .as_ref()
            .is_none_or(|poc| poc.status != "executed")
        {
            gaps.push("mandatory report PoC is not marked executed with observed results".into());
        }
        let poc_path = record.finding.poc.as_ref().map(|poc| poc.path.as_str());
        if !record.evidence.iter().any(|evidence| {
            evidence.kind == "local_poc"
                && evidence.execution_status == "executed_passed"
                && (poc_path.is_none() || evidence.path.as_deref() == poc_path)
        }) {
            gaps.push("no matching executed_passed local_poc evidence is linked".into());
        }
    }
    gaps
}

fn sync_program_graph(state: &mut KnowledgeState, program: &ProgramRecord) {
    put_node(
        state,
        GraphNode {
            id: program.id.clone(),
            kind: "program".into(),
            label: program.name.clone(),
            summary: program.authorization.clone(),
            properties: BTreeMap::from([
                ("platform".into(), json!(program.platform)),
                ("url".into(), json!(program.url)),
            ]),
            provenance: vec![],
            status: Some(program.status.clone()),
            updated_at: program.updated_at,
        },
    );
    let prefix = format!("{}:scope:", program.id);
    let known_prefix = format!("{}:known:", program.id);
    let current_ids = program
        .scope
        .iter()
        .map(|item| format!("{}:scope:{}", program.id, item.id))
        .chain(
            program
                .known_issues
                .iter()
                .map(|issue| format!("{}:known:{}", program.id, issue.id)),
        )
        .collect::<BTreeSet<_>>();
    for node in state.nodes.values_mut() {
        if (node.id.starts_with(&prefix) || node.id.starts_with(&known_prefix))
            && !current_ids.contains(&node.id)
        {
            node.status = Some("removed_from_current_revision".into());
        }
    }
    state.edges.retain(|_, edge| {
        !(edge.source == program.id
            && matches!(edge.kind.as_str(), "contains" | "excludes")
            && (edge.target.starts_with(&prefix) || edge.target.starts_with(&known_prefix)))
    });
    for item in &program.scope {
        let id = format!("{}:scope:{}", program.id, item.id);
        put_node(
            state,
            GraphNode {
                id: id.clone(),
                kind: if item.status == "out_of_scope" {
                    "exclusion"
                } else if item.status == "known_issue" {
                    "known_issue"
                } else {
                    "scope"
                }
                .into(),
                label: item.locator.clone(),
                summary: item
                    .conditions
                    .clone()
                    .unwrap_or_else(|| item.status.clone()),
                properties: BTreeMap::from([
                    ("locator".into(), json!(item.locator)),
                    ("scope_kind".into(), json!(item.kind)),
                ]),
                provenance: item.provenance.clone(),
                status: Some(item.status.clone()),
                updated_at: program.updated_at,
            },
        );
        put_edge(
            state,
            &program.id,
            &id,
            if item.status == "out_of_scope" {
                "excludes"
            } else {
                "contains"
            },
            &item.provenance,
            program.updated_at,
        );
    }
    for issue in &program.known_issues {
        let id = format!("{}:known:{}", program.id, issue.id);
        let provenance = issue
            .references
            .iter()
            .map(|reference| Provenance {
                source_id: None,
                chunk_id: None,
                reference: Some(reference.clone()),
                note: Some("Known-issue reference supplied by reviewer".into()),
            })
            .collect::<Vec<_>>();
        put_node(
            state,
            GraphNode {
                id: id.clone(),
                kind: "known_issue".into(),
                label: issue.title.clone(),
                summary: issue.reason.clone(),
                properties: BTreeMap::from([
                    ("locator".into(), json!(issue.locator)),
                    ("references".into(), json!(issue.references)),
                ]),
                provenance: provenance.clone(),
                status: Some("known_issue".into()),
                updated_at: program.updated_at,
            },
        );
        put_edge(
            state,
            &program.id,
            &id,
            "contains",
            &provenance,
            program.updated_at,
        );
    }
}

fn sync_task_graph(state: &mut KnowledgeState, task: &TaskRecord) {
    put_node(
        state,
        GraphNode {
            id: task.id.clone(),
            kind: "task".into(),
            label: task.title.clone(),
            summary: task.next_action.clone(),
            properties: BTreeMap::from([
                ("phase".into(), json!(task.phase)),
                ("priority".into(), json!(task.priority)),
                ("assigned_agent".into(), json!(task.assigned_agent)),
            ]),
            provenance: vec![],
            status: Some(task.status.clone()),
            updated_at: task.updated_at,
        },
    );
    put_edge(
        state,
        &task.program_id,
        &task.id,
        "contains",
        &[],
        task.updated_at,
    );
    state
        .edges
        .retain(|_, edge| !(edge.source == task.id && edge.kind == "depends_on"));
    for dependency in &task.depends_on {
        put_edge(
            state,
            &task.id,
            dependency,
            "depends_on",
            &[],
            task.updated_at,
        );
    }
}

fn sync_finding_graph(state: &mut KnowledgeState, record: &FindingRecord) {
    put_node(
        state,
        GraphNode {
            id: record.finding.id.clone(),
            kind: "finding".into(),
            label: record.finding.title.clone(),
            summary: record.finding.impact.clone(),
            properties: BTreeMap::from([
                ("severity".into(), json!(record.finding.severity)),
                (
                    "poc_status".into(),
                    json!(record.finding.poc.as_ref().map(|poc| poc.status.clone())),
                ),
                ("owasp".into(), json!(record.finding.owasp)),
            ]),
            provenance: vec![],
            status: Some(record.lifecycle.clone()),
            updated_at: record.updated_at,
        },
    );
    put_edge(
        state,
        &record.program_id,
        &record.finding.id,
        "contains",
        &[],
        record.updated_at,
    );
    let asset_id = format!(
        "asset:{}",
        &sha256_hex(
            format!(
                "{}\0{}",
                record.program_id, record.finding.affected_location
            )
            .as_bytes()
        )[..24]
    );
    put_node(
        state,
        GraphNode {
            id: asset_id.clone(),
            kind: "asset".into(),
            label: record.finding.affected_location.clone(),
            summary: "Affected location recorded by reviewer".into(),
            properties: BTreeMap::new(),
            provenance: vec![Provenance {
                source_id: None,
                chunk_id: None,
                reference: Some(record.finding.affected_location.clone()),
                note: Some("Reviewer-supplied affected location".into()),
            }],
            status: Some("current".into()),
            updated_at: record.updated_at,
        },
    );
    put_edge(
        state,
        &record.finding.id,
        &asset_id,
        "affects",
        &[],
        record.updated_at,
    );
}

fn sync_evidence_graph(
    state: &mut KnowledgeState,
    finding: &FindingRecord,
    evidence: &EvidenceRecord,
) {
    put_node(
        state,
        GraphNode {
            id: evidence.id.clone(),
            kind: if evidence.kind == "local_poc" {
                "poc"
            } else {
                "evidence"
            }
            .into(),
            label: evidence
                .path
                .clone()
                .unwrap_or_else(|| evidence.kind.clone()),
            summary: evidence.notes.clone(),
            properties: BTreeMap::from([
                ("kind".into(), json!(evidence.kind)),
                ("execution_status".into(), json!(evidence.execution_status)),
                ("command".into(), json!(evidence.command)),
            ]),
            provenance: evidence.provenance.clone(),
            status: Some(evidence.execution_status.clone()),
            updated_at: evidence.created_at,
        },
    );
    put_edge(
        state,
        &evidence.id,
        &finding.finding.id,
        "supports",
        &evidence.provenance,
        evidence.created_at,
    );
}

fn sync_handoff_graph(state: &mut KnowledgeState, handoff: &HandoffRecord) {
    put_node(
        state,
        GraphNode {
            id: handoff.id.clone(),
            kind: "handoff".into(),
            label: format!("Handoff from {}", handoff.from_agent),
            summary: handoff.summary.clone(),
            properties: BTreeMap::from([
                ("from_agent".into(), json!(handoff.from_agent)),
                ("to_agent".into(), json!(handoff.to_agent)),
            ]),
            provenance: handoff.provenance.clone(),
            status: Some("current".into()),
            updated_at: handoff.updated_at,
        },
    );
    state
        .edges
        .retain(|_, edge| !(edge.source == handoff.id && edge.kind == "references"));
    for id in handoff.task_ids.iter().chain(handoff.finding_ids.iter()) {
        put_edge(
            state,
            &handoff.id,
            id,
            "references",
            &handoff.provenance,
            handoff.updated_at,
        );
    }
}

fn put_node(state: &mut KnowledgeState, node: GraphNode) {
    state.nodes.insert(node.id.clone(), node);
}

fn put_edge(
    state: &mut KnowledgeState,
    source: &str,
    target: &str,
    kind: &str,
    provenance: &[Provenance],
    timestamp: u64,
) {
    debug_assert!(graph::EDGE_KINDS.contains(&kind));
    let id = format!(
        "edge:{}",
        &sha256_hex(format!("{source}\0{target}\0{kind}").as_bytes())[..24]
    );
    state.edges.insert(
        id.clone(),
        GraphEdge {
            id,
            source: source.into(),
            target: target.into(),
            kind: kind.into(),
            note: None,
            provenance: provenance.to_vec(),
            updated_at: timestamp,
        },
    );
}

fn validate_http_url(value: &str) -> Result<(), String> {
    validate_text("program URL", value, 2048, false)?;
    let parsed = url::Url::parse(value).map_err(|error| format!("invalid program URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("program URL must be an absolute HTTP(S) URL".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("program URL must not contain username or password credentials".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{report::PocEvidence, workspace::Workspace};

    fn store() -> (tempfile::TempDir, StateStore) {
        let root = tempfile::tempdir().unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        (root, StateStore::new(workspace, 4 * 1024 * 1024))
    }

    fn program(status: &str) -> ProgramUpsertRequest {
        ProgramUpsertRequest {
            id: "program:test".into(),
            name: "Synthetic".into(),
            platform: "generic".into(),
            url: None,
            authorization: "Synthetic local fixture; no live target.".into(),
            authorization_confirmed: true,
            status: status.into(),
            scope: vec![ScopeItem {
                id: "vault".into(),
                kind: "contract".into(),
                locator: "Vault.sol".into(),
                status: "in_scope".into(),
                conditions: None,
                provenance: vec![],
            }],
            known_issues: vec![],
            known_issues_reviewed: true,
            notes: None,
        }
    }

    fn finding() -> FindingInput {
        FindingInput {
            id: "finding:test".into(),
            title: "Synthetic authorization defect".into(),
            severity: "High".into(),
            root_cause: "Synthetic root cause for state testing.".into(),
            impact: "Synthetic impact only; no live target.".into(),
            affected_location: "Vault.sol:1".into(),
            validity_statement: "Local synthetic fixture only.".into(),
            severity_rationale: "Illustrative High for lifecycle testing.".into(),
            preconditions: vec![],
            reproduction_steps: vec!["Run the local synthetic test.".into()],
            poc: Some(PocEvidence {
                path: "test/poc/test.t.sol".into(),
                status: "not_executed".into(),
                command: "forge test --match-path test/poc/test.t.sol".into(),
                observed_result: None,
                not_executed_reason: Some("Lifecycle fixture does not execute a real PoC.".into()),
                profit_and_loss: None,
            }),
            recommendation: "Use explicit authorization.".into(),
            language: Some("solidity".into()),
            affected_code: None,
            fix_diff: None,
            references: vec![],
            owasp: vec!["SC01:2026".into()],
            scwe: vec![],
            disputed: false,
        }
    }

    #[test]
    fn active_program_requires_authorization_and_review() {
        let (_root, store) = store();
        let mut input = program("active");
        input.authorization_confirmed = false;
        assert!(upsert_program(&store, input).is_err());
        assert!(upsert_program(&store, program("active")).is_ok());
    }

    #[test]
    fn task_dependencies_reject_cycles() {
        let (_root, store) = store();
        upsert_program(&store, program("active")).unwrap();
        for id in ["task:a", "task:b"] {
            upsert_task(
                &store,
                TaskUpsertRequest {
                    id: id.into(),
                    program_id: "program:test".into(),
                    title: id.into(),
                    phase: "manual_hunting".into(),
                    status: "backlog".into(),
                    priority: "high".into(),
                    depends_on: vec![],
                    assigned_agent: None,
                    next_action: "Review synthetic fixture.".into(),
                    notes: None,
                },
            )
            .unwrap();
        }
        let a = TaskUpsertRequest {
            id: "task:a".into(),
            program_id: "program:test".into(),
            title: "a".into(),
            phase: "manual_hunting".into(),
            status: "backlog".into(),
            priority: "high".into(),
            depends_on: vec!["task:b".into()],
            assigned_agent: None,
            next_action: "Review.".into(),
            notes: None,
        };
        upsert_task(&store, a).unwrap();
        let b = TaskUpsertRequest {
            id: "task:b".into(),
            program_id: "program:test".into(),
            title: "b".into(),
            phase: "manual_hunting".into(),
            status: "backlog".into(),
            priority: "high".into(),
            depends_on: vec!["task:a".into()],
            assigned_agent: None,
            next_action: "Review.".into(),
            notes: None,
        };
        assert!(upsert_task(&store, b).is_err());
    }

    #[test]
    fn unexecuted_high_poc_is_not_submission_ready() {
        let (_root, store) = store();
        upsert_program(&store, program("active")).unwrap();
        let saved = upsert_finding(
            &store,
            FindingUpsertRequest {
                program_id: "program:test".into(),
                finding: finding(),
                lifecycle: "confirmed".into(),
                triage_reason: "Confirmed only as a synthetic lifecycle fixture.".into(),
            },
        )
        .unwrap();
        assert!(!saved["submission_gaps"].as_array().unwrap().is_empty());
        assert!(upsert_finding(
            &store,
            FindingUpsertRequest {
                program_id: "program:test".into(),
                finding: finding(),
                lifecycle: "submitted".into(),
                triage_reason: "Confirmed only as a synthetic lifecycle fixture.".into()
            }
        )
        .is_err());
    }
}
