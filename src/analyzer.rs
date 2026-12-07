use std::{path::Path, time::Duration};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    process::{self, ProcessOutput},
    workspace::Workspace,
};

#[derive(Debug, Serialize)]
pub struct StaticAnalysisReport {
    pub target: String,
    pub analyzers: Vec<AnalyzerResult>,
    pub candidates: Vec<Candidate>,
    pub triage_required: String,
    pub coverage_note: String,
}

#[derive(Debug, Serialize)]
pub struct AnalyzerResult {
    pub analyzer: String,
    pub status: String,
    pub process: Option<ProcessOutput>,
    pub error: Option<String>,
    pub installation_or_recovery: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub candidate_id: String,
    pub analyzer: String,
    pub detector: String,
    pub title: String,
    pub severity: String,
    pub confidence: Option<String>,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub description: String,
    pub swc_id: Option<String>,
    pub suggested_owasp: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TriageInput {
    /// Stable candidate or finding identifier.
    pub candidate_id: String,
    /// Analyzer or manual review source, such as slither or manual.
    pub source: String,
    pub title: String,
    /// Critical, High, Medium, Low, or Informational.
    pub severity: String,
    /// file:line, instruction, object, or other precise location.
    pub location: String,
    /// confirmed or dismissed. Medium and higher cannot remain pending.
    pub status: String,
    /// One-line evidence-based reason; explain reachability and impact or the dismissing control.
    pub reason: String,
    /// Relevant OWASP IDs, for example SC08:2026.
    #[serde(default)]
    pub owasp: Vec<String>,
    /// Optional PoC path or planned command for confirmed issues.
    pub poc: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TriageReport {
    pub markdown: String,
    pub confirmed: usize,
    pub dismissed: usize,
    pub poc_required: Vec<String>,
}

pub async fn run(
    workspace: &Workspace,
    input: &str,
    analyzers: &[String],
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<StaticAnalysisReport, String> {
    let target = workspace.resolve(input)?;
    let selected = if analyzers.is_empty() {
        vec![
            "slither".to_string(),
            "aderyn".to_string(),
            "mythril".to_string(),
        ]
    } else {
        analyzers
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .collect()
    };
    if selected.is_empty() || selected.len() > 3 {
        return Err("select between one and three analyzers".into());
    }
    for name in &selected {
        if !["slither", "aderyn", "mythril", "myth"].contains(&name.as_str()) {
            return Err(format!(
                "unsupported analyzer '{name}'; use slither, aderyn, or mythril"
            ));
        }
    }

    let mut results = Vec::new();
    let mut candidates = Vec::new();
    for name in selected {
        let canonical_name = if name == "myth" { "mythril" } else { &name };
        let result = run_one(canonical_name, &target, timeout, max_output_bytes).await;
        if let Some(process) = &result.process {
            let mut parsed = match canonical_name {
                "slither" => parse_slither(&process.stdout),
                "aderyn" => parse_aderyn(&process.stdout),
                "mythril" => parse_mythril(&process.stdout),
                _ => Vec::new(),
            };
            candidates.append(&mut parsed);
        }
        results.push(result);
    }
    for (index, candidate) in candidates.iter_mut().enumerate() {
        candidate.candidate_id = format!("SA-{:03}", index + 1);
    }

    Ok(StaticAnalysisReport {
        target: input.into(),
        analyzers: results,
        candidates,
        triage_required: "Confirm or dismiss every Medium/High/Critical candidate with a one-line reason using triage_findings; do not paste raw scanner output into a finding report.".into(),
        coverage_note: "Analyzer failures, timeouts, unsupported language paths, and zero hits are coverage gaps—not evidence of safety. Continue manual review with vulnerability_playbook.".into(),
    })
}

pub async fn run_one(
    analyzer: &str,
    target: &Path,
    timeout: Duration,
    max_output_bytes: usize,
) -> AnalyzerResult {
    let current_dir = if target.is_dir() {
        target
    } else {
        target.parent().unwrap_or(target)
    };
    let target_string = target.to_string_lossy().into_owned();
    let timeout_seconds = timeout.as_secs().clamp(1, 3600).to_string();
    let (program, args, recovery) = match analyzer {
        "slither" => (
            "slither",
            vec![target_string, "--json".into(), "-".into()],
            "Install in an isolated Python environment: python3 -m pip install slither-analyzer. Ensure the required solc version is available.",
        ),
        "aderyn" => (
            "aderyn",
            vec![
                target_string,
                "--stdout".into(),
                "--output".into(),
                "report.json".into(),
                "--no-snippets".into(),
                "--skip-update-check".into(),
            ],
            "Aderyn was retired upstream in November 2026. FurryMCP supports an existing historical installation, but there is no supported installation or upgrade path; continue with Slither/Mythril and manual review.",
        ),
        "mythril" => (
            "myth",
            vec![
                "analyze".into(),
                target_string,
                "--outform".into(),
                "json".into(),
                "--no-onchain-data".into(),
                "--execution-timeout".into(),
                timeout_seconds,
                "--transaction-count".into(),
                "2".into(),
            ],
            "Install in an isolated Python environment: python3 -m pip install mythril. Match solc and import remappings; symbolic execution timeouts are coverage gaps.",
        ),
        _ => {
            return AnalyzerResult {
                analyzer: analyzer.into(),
                status: "unsupported".into(),
                process: None,
                error: Some("unsupported analyzer".into()),
                installation_or_recovery: String::new(),
            }
        }
    };

    match process::run(program, &args, Some(current_dir), timeout, max_output_bytes).await {
        Ok(output) => {
            let status = if output.timed_out {
                "timed_out"
            } else if output.success {
                "completed"
            } else {
                "completed_with_errors"
            };
            AnalyzerResult {
                analyzer: analyzer.into(),
                status: status.into(),
                process: Some(output),
                error: None,
                installation_or_recovery: recovery.into(),
            }
        }
        Err(error) => AnalyzerResult {
            analyzer: analyzer.into(),
            status: "unavailable_or_failed_to_start".into(),
            process: None,
            error: Some(error),
            installation_or_recovery: recovery.into(),
        },
    }
}

pub fn render_triage(mut inputs: Vec<TriageInput>) -> Result<TriageReport, String> {
    if inputs.len() > 1000 {
        return Err("at most 1000 triage entries are accepted".into());
    }
    let mut poc_required = Vec::new();
    let mut confirmed = 0;
    let mut dismissed = 0;
    for input in &mut inputs {
        input.status = input.status.trim().to_ascii_lowercase();
        input.severity = normalize_severity(&input.severity)?;
        if !["confirmed", "dismissed"].contains(&input.status.as_str()) {
            return Err(format!(
                "{}: status must be confirmed or dismissed",
                input.candidate_id
            ));
        }
        validate_line("candidate_id", &input.candidate_id, 128)?;
        validate_line("source", &input.source, 128)?;
        validate_line("title", &input.title, 500)?;
        validate_line("location", &input.location, 2000)?;
        validate_line("reason", &input.reason, 2000)?;
        if input.reason.split_whitespace().count() < 3 {
            return Err(format!(
                "{}: provide a substantive one-line reason",
                input.candidate_id
            ));
        }
        for id in &input.owasp {
            validate_owasp(id)?;
        }
        if input.status == "confirmed" {
            confirmed += 1;
            if ["Critical", "High", "Medium"].contains(&input.severity.as_str()) {
                poc_required.push(input.candidate_id.clone());
            }
        } else {
            dismissed += 1;
        }
    }

    let mut markdown = String::from("# Static-analysis and manual-candidate triage\n\n| ID | Source | Severity | Location | Finding | Status | One-line reason | OWASP | PoC |\n|---|---|---|---|---|---|---|---|---|\n");
    for input in &inputs {
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            cell(&input.candidate_id),
            cell(&input.source),
            input.severity,
            cell(&input.location),
            cell(&input.title),
            input.status,
            cell(&input.reason),
            cell(&input.owasp.join(", ")),
            cell(input.poc.as_deref().unwrap_or(
                if input.status == "confirmed"
                    && ["Critical", "High", "Medium"].contains(&input.severity.as_str())
                {
                    "REQUIRED"
                } else {
                    "not required"
                }
            )),
        ));
    }
    markdown.push_str("\n## Triage completion checks\n\n- [ ] Every Medium/High/Critical candidate is confirmed or dismissed with evidence.\n- [ ] Duplicates are grouped under one root cause.\n- [ ] Every confirmed Critical/High and disputed Medium has a runnable local PoC.\n- [ ] Dismissed candidates and analyzer coverage gaps remain recorded.\n");
    Ok(TriageReport {
        markdown,
        confirmed,
        dismissed,
        poc_required,
    })
}

pub fn classify_owasp(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut ids = Vec::new();
    for (needles, id) in [
        (&["reentrancy", "reentrant"][..], "SC08:2026"),
        (&["oracle", "price manipulation"][..], "SC03:2026"),
        (&["flash loan", "flashloan"][..], "SC04:2026"),
        (
            &["delegatecall", "proxy", "upgrade", "initializer"][..],
            "SC10:2026",
        ),
        (&["overflow", "underflow"][..], "SC09:2026"),
        (
            &["arithmetic", "rounding", "precision", "divide"][..],
            "SC07:2026",
        ),
        (
            &[
                "access control",
                "unauthorized",
                "tx.origin",
                "owner",
                "suicidal",
            ][..],
            "SC01:2026",
        ),
        (
            &["unchecked", "low level call", "external call"][..],
            "SC06:2026",
        ),
        (
            &["signature", "ecrecover", "encodepacked", "input validation"][..],
            "SC05:2026",
        ),
        (
            &["business logic", "incorrect", "timestamp"][..],
            "SC02:2026",
        ),
    ] {
        if needles.iter().any(|needle| lower.contains(needle)) {
            ids.push(id.to_string());
        }
    }
    ids
}

fn parse_slither(stdout: &str) -> Vec<Candidate> {
    let Ok(value) = serde_json::from_str::<Value>(stdout) else {
        return Vec::new();
    };
    value
        .pointer("/results/detectors")
        .and_then(Value::as_array)
        .map(|detectors| detectors.iter().map(candidate_from_slither).collect())
        .unwrap_or_default()
}

fn candidate_from_slither(value: &Value) -> Candidate {
    let detector = string_field(value, &["check", "type", "name"]);
    let title = detector.replace('-', " ");
    let description = string_field(value, &["description", "title"]);
    let first_element = value
        .get("elements")
        .and_then(Value::as_array)
        .and_then(|elements| elements.first());
    let mapping = first_element.and_then(|element| element.get("source_mapping"));
    let file = mapping.and_then(|mapping| {
        string_option(
            mapping,
            &["filename_relative", "filename_absolute", "filename"],
        )
    });
    let line = mapping
        .and_then(|mapping| mapping.get("lines"))
        .and_then(Value::as_array)
        .and_then(|lines| lines.first())
        .and_then(Value::as_u64);
    let severity = normalize_candidate_severity(&string_field(value, &["impact", "severity"]));
    let swc_id = string_option(value, &["swc_id", "swc-id"]);
    let suggested_owasp = classify_owasp(&format!("{detector} {title} {description}"));
    Candidate {
        candidate_id: String::new(),
        analyzer: "slither".into(),
        detector,
        title,
        severity,
        confidence: string_option(value, &["confidence"]),
        file,
        line,
        description,
        swc_id,
        suggested_owasp,
    }
}

fn parse_mythril(stdout: &str) -> Vec<Candidate> {
    let Ok(value) = serde_json::from_str::<Value>(stdout) else {
        return Vec::new();
    };
    value
        .get("issues")
        .and_then(Value::as_array)
        .map(|issues| {
            issues
                .iter()
                .map(|issue| {
                    let title = string_field(issue, &["title", "name"]);
                    let description = string_field(issue, &["description"]);
                    let detector = string_field(issue, &["swc-id", "swc_id", "module"]);
                    Candidate {
                        candidate_id: String::new(),
                        analyzer: "mythril".into(),
                        detector: detector.clone(),
                        severity: normalize_candidate_severity(&string_field(issue, &["severity"])),
                        confidence: None,
                        file: string_option(issue, &["filename", "file"]),
                        line: issue.get("lineno").and_then(Value::as_u64),
                        swc_id: string_option(issue, &["swc-id", "swc_id"]),
                        suggested_owasp: classify_owasp(&format!(
                            "{title} {description} {detector}"
                        )),
                        title,
                        description,
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_aderyn(stdout: &str) -> Vec<Candidate> {
    let Ok(value) = serde_json::from_str::<Value>(stdout) else {
        return Vec::new();
    };
    let mut values = Vec::new();
    collect_aderyn_candidates(&value, &mut values, 0);
    values.truncate(1000);
    values
}

fn collect_aderyn_candidates(value: &Value, output: &mut Vec<Candidate>, depth: usize) {
    if depth > 20 || output.len() >= 1000 {
        return;
    }
    match value {
        Value::Object(map) => {
            let title = string_option(value, &["title"]);
            let severity = string_option(value, &["severity", "impact"]);
            if let (Some(title), Some(severity)) = (title, severity) {
                let detector = string_field(value, &["detector", "name", "id", "check"]);
                let description = string_field(value, &["description", "message"]);
                output.push(Candidate {
                    candidate_id: String::new(),
                    analyzer: "aderyn".into(),
                    detector: detector.clone(),
                    severity: normalize_candidate_severity(&severity),
                    confidence: string_option(value, &["confidence"]),
                    file: string_option(value, &["filename", "file", "path"]),
                    line: value
                        .get("line")
                        .or_else(|| value.get("lineno"))
                        .and_then(Value::as_u64),
                    swc_id: None,
                    suggested_owasp: classify_owasp(&format!("{title} {description} {detector}")),
                    title,
                    description,
                });
            }
            for child in map.values() {
                collect_aderyn_candidates(child, output, depth + 1);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_aderyn_candidates(child, output, depth + 1);
            }
        }
        _ => {}
    }
}

fn string_field(value: &Value, keys: &[&str]) -> String {
    string_option(value, keys).unwrap_or_default()
}

fn string_option(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        value.get(*key).and_then(|value| match value {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        })
    })
}

fn normalize_candidate_severity(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => "Critical".into(),
        "high" => "High".into(),
        "medium" => "Medium".into(),
        "low" => "Low".into(),
        "informational" | "information" | "info" | "optimization" => "Informational".into(),
        _ => "Unrated".into(),
    }
}

fn normalize_severity(value: &str) -> Result<String, String> {
    let normalized = normalize_candidate_severity(value);
    if normalized == "Unrated" {
        Err("severity must be Critical, High, Medium, Low, or Informational".into())
    } else {
        Ok(normalized)
    }
}

fn validate_owasp(value: &str) -> Result<(), String> {
    let valid = matches!(
        value,
        "SC01:2026"
            | "SC02:2026"
            | "SC03:2026"
            | "SC04:2026"
            | "SC05:2026"
            | "SC06:2026"
            | "SC07:2026"
            | "SC08:2026"
            | "SC09:2026"
            | "SC10:2026"
    );
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid OWASP Smart Contract Top 10 2026 ID: {value}"
        ))
    }
}

fn validate_line(name: &str, value: &str, maximum: usize) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > maximum || value.contains(['\r', '\n']) {
        return Err(format!(
            "{name} must be a non-empty single line of at most {maximum} bytes"
        ));
    }
    Ok(())
}

fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn triage(status: &str) -> TriageInput {
        TriageInput {
            candidate_id: "SA-001".into(),
            source: "slither".into(),
            title: "Reentrancy candidate".into(),
            severity: "High".into(),
            location: "Vault.sol:42".into(),
            status: status.into(),
            reason: "The nested call reaches withdrawal before debt is reduced.".into(),
            owasp: vec!["SC08:2026".into()],
            poc: None,
        }
    }

    #[test]
    fn triage_requires_evidence_and_marks_pocs() {
        let report = render_triage(vec![triage("confirmed")]).unwrap();
        assert_eq!(report.confirmed, 1);
        assert_eq!(report.poc_required, vec!["SA-001"]);
        assert!(report.markdown.contains("REQUIRED"));
        assert!(render_triage(vec![triage("pending")]).is_err());
    }

    #[test]
    fn parses_slither_candidates_without_claiming_confirmation() {
        let input = r#"{"results":{"detectors":[{"check":"reentrancy-eth","impact":"High","confidence":"Medium","description":"Reentrancy in withdraw","elements":[{"source_mapping":{"filename_relative":"Vault.sol","lines":[42]}}]}]}}"#;
        let candidates = parse_slither(input);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].severity, "High");
        assert_eq!(candidates[0].suggested_owasp, vec!["SC08:2026"]);
    }

    #[test]
    fn classifies_2026_categories() {
        assert_eq!(classify_owasp("possible reentrancy"), vec!["SC08:2026"]);
        assert!(classify_owasp("unsafe delegatecall in proxy").contains(&"SC10:2026".to_string()));
    }
}
