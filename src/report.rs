use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct AuditCategory {
    pub id: &'static str,
    pub category: &'static str,
    pub checks: &'static [&'static str],
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BugBountyReportInput {
    /// Concise vulnerability title.
    pub title: String,
    /// In-scope protocol, contract, chain, and deployment or commit where applicable.
    pub target: String,
    /// Critical, High, Medium, Low, or Informational.
    pub severity: String,
    /// Technical root cause and affected behavior.
    pub summary: String,
    /// Concrete impact with preconditions and assumptions.
    pub impact: String,
    /// Minimal, safe validation steps performed within program scope.
    #[serde(default)]
    pub reproduction_steps: Vec<String>,
    /// Practical remediation.
    pub recommendation: String,
    /// Optional minimal source excerpt; omit secrets and exploit payloads.
    pub affected_code: Option<String>,
    /// Optional documentation or advisory URLs.
    #[serde(default)]
    pub references: Vec<String>,
}

pub fn checklist() -> Vec<AuditCategory> {
    vec![
        AuditCategory { id: "AC", category: "Access control and initialization", checks: &["Verify every privileged state transition and role grant", "Check initializer, reinitializer, and implementation authorization", "Review msg.sender, tx.origin, delegatecall, and metatransaction assumptions", "Test cross-contract callbacks and unexpected caller contexts", "Confirm pause and emergency powers cannot be abused beyond documented trust"] },
        AuditCategory { id: "RE", category: "Reentrancy and external calls", checks: &["Trace state changes after ETH, token, and arbitrary external calls", "Check single-function, cross-function, read-only, and cross-contract reentrancy", "Verify low-level call return values and returndata handling", "Review callbacks from ERC-777, ERC-1155, ERC-721, hooks, and untrusted integrations", "Confirm reentrancy guards cover view functions and all relevant entry points"] },
        AuditCategory { id: "ACCT", category: "Accounting and asset flows", checks: &["Reconcile shares, assets, debts, rewards, fees, and rounding directions", "Test deposits, withdrawals, redemptions, donations, and direct token transfers", "Check decimal scaling, precision loss, overflow in casts, and signed arithmetic", "Verify insolvency, first-depositor, last-withdrawer, and dust behavior", "Compare actual balances with internal accounting where rebasing or fee-on-transfer tokens exist"] },
        AuditCategory { id: "OR", category: "Oracles and pricing", checks: &["Check freshness, heartbeat, sequencer status, min/max bounds, and fallback behavior", "Assess spot-price and low-liquidity manipulation with realistic capital", "Verify decimal, base/quote, inverse-price, and multi-hop conversions", "Test stale, zero, negative, extreme, and inconsistent oracle answers", "Distinguish donation, flash-loan, and multi-block manipulation assumptions"] },
        AuditCategory { id: "SIG", category: "Signatures and permits", checks: &["Verify domain separator, chain ID, verifying contract, and replay protection", "Check nonce consumption, deadlines, cancellation, and cross-function replay", "Enforce ecrecover zero-address and low-s requirements where relevant", "Review EIP-712 type hashes and dynamic struct encoding", "Test permit front-running, signature malleability, and account-abstraction signers"] },
        AuditCategory { id: "UP", category: "Upgradeability and proxies", checks: &["Compare implementation and proxy storage layouts including gaps", "Verify implementation contracts cannot be initialized or destroyed", "Review admin, beacon, rollback, and upgrade authorization", "Check delegatecall targets, function-selector clashes, and initialization front-running", "Validate state migration and invariants across upgrade sequences"] },
        AuditCategory { id: "MEV", category: "Ordering and incentive attacks", checks: &["Identify sandwich, front-running, back-running, and liquidation incentives", "Check slippage, deadline, minimum-output, and price-bound protections", "Assess block.timestamp, block.number, and prevrandao assumptions", "Review keeper, relayer, and solver rewards for griefing or theft", "Test transaction-order dependence across multiple actors"] },
        AuditCategory { id: "DOS", category: "Denial of service and griefing", checks: &["Find unbounded loops, external calls in iteration, and gas-heavy storage patterns", "Check push-based payouts, blocklists, blackholes, and reverting receivers", "Test small-dust attacks that inflate gas or block accounting", "Review queue, withdrawal, auction, and settlement liveness", "Confirm emergency exits remain available under adversarial conditions"] },
        AuditCategory { id: "INT", category: "Token and protocol integrations", checks: &["Review missing return values, nonstandard decimals, callbacks, and rebasing behavior", "Check approval race, infinite approval, permit, and allowance assumptions", "Verify trusted external addresses can be changed safely", "Test reverting, malicious, upgraded, or paused dependencies", "Confirm native-token and ERC-20 behavior is not accidentally interchanged"] },
        AuditCategory { id: "XCHAIN", category: "Bridges and cross-chain messaging", checks: &["Verify source domain, sender, message ID, and replay validation", "Check finality, reorg, sequencer, and relayer trust assumptions", "Review message ordering, timeout, refund, and failure recovery", "Validate token decimal and address mapping across domains", "Test forged, duplicated, delayed, and out-of-order messages"] },
        AuditCategory { id: "GOV", category: "Governance and configuration", checks: &["Check proposal, voting, timelock, and execution authorization", "Assess flash-acquired voting power and snapshot manipulation", "Verify parameter bounds and dangerous configuration combinations", "Review quorum, threshold, abstention, and vote-extension edge cases", "Confirm emergency actions cannot bypass intended delays or limits"] },
        AuditCategory { id: "WEB3", category: "Web3 and off-chain attack surface", checks: &["Validate chain ID, contract address, calldata, and spender shown to users", "Check RPC failover, malformed responses, stale data, and chain reorganization handling", "Review signature requests, permits, infinite approvals, and misleading simulation results", "Verify API authentication, rate limits, replay protection, and key separation", "Confirm frontend and indexer assumptions match canonical contract state"] },
        AuditCategory { id: "SOLANA", category: "Solana accounts, PDAs, and CPIs", checks: &["Bind every account to its expected owner, signer, discriminator, address, and resource", "Independently derive PDA seeds and canonical bump", "Reject account, mint, sysvar, and program substitution including remaining_accounts", "Verify invoke_signed authority scope and duplicate mutable account handling", "Test on solana-test-validator with unprivileged keypairs and before/after balances"] },
        AuditCategory { id: "MOVE", category: "Sui/Aptos objects, resources, and capabilities", checks: &["Bind signer/capability identity to the exact object, resource, type, and domain", "Review capability creation, storage, transfer, wrapping, and destruction", "Check shared/owned object flows, dynamic fields, hot potatoes, and generic coin types", "Review Aptos object refs, resource accounts, borrow_global/move_from, and signer addresses", "Test with local Sui/Aptos Move tests and explicit unauthorized-user negative controls"] },
        AuditCategory { id: "INV", category: "Protocol-specific economic and safety invariants", checks: &["Write conservation, solvency, authorization, monotonicity, and liveness invariants before hunting", "Include multi-actor and multi-transaction sequences rather than isolated functions only", "State bounded rounding tolerance and all external trust assumptions", "Use negative controls to distinguish expected rejection from exploit prevention", "Record tested, partial, not-tested, and not-applicable status with evidence"] },
    ]
}

pub fn render_report(input: BugBountyReportInput) -> Result<String, String> {
    validate_length("title", &input.title, 200)?;
    validate_length("target", &input.target, 2000)?;
    validate_length("summary", &input.summary, 20_000)?;
    validate_length("impact", &input.impact, 20_000)?;
    validate_length("recommendation", &input.recommendation, 20_000)?;
    if input.reproduction_steps.len() > 100 || input.references.len() > 100 {
        return Err("at most 100 reproduction steps and 100 references are accepted".into());
    }
    if input
        .affected_code
        .as_ref()
        .is_some_and(|code| code.len() > 50_000)
    {
        return Err("affected_code exceeds 50000 bytes".into());
    }
    let severity = match input.severity.to_ascii_lowercase().as_str() {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        "informational" | "info" => "Informational",
        _ => return Err("severity must be Critical, High, Medium, Low, or Informational".into()),
    };

    let mut report = format!(
        "# [{severity}] {}\n\n## Target\n\n{}\n\n## Summary\n\n{}\n\n## Impact\n\n{}\n",
        input.title.trim(),
        input.target.trim(),
        input.summary.trim(),
        input.impact.trim()
    );
    if let Some(code) = input.affected_code.filter(|code| !code.trim().is_empty()) {
        report.push_str(&format!(
            "\n## Affected code\n\n```solidity\n{}\n```\n",
            code.replace("```", "` ` `")
        ));
    }
    report.push_str("\n## Validation / Proof of Concept\n\n> Include only actions performed within explicit program authorization. Prefer local tests or forks; do not expose secrets or unredacted exploit infrastructure.\n\n");
    if input.reproduction_steps.is_empty() {
        report.push_str("1. Describe the minimal local test or transaction trace.\n2. State preconditions, accounts, assets, and expected versus actual results.\n3. Attach only the minimum evidence needed for triage.\n");
    } else {
        for (index, step) in input.reproduction_steps.iter().enumerate() {
            validate_length("reproduction step", step, 10_000)?;
            report.push_str(&format!("{}. {}\n", index + 1, step.trim()));
        }
    }
    report.push_str(&format!(
        "\n## Recommendation\n\n{}\n",
        input.recommendation.trim()
    ));
    if !input.references.is_empty() {
        report.push_str("\n## References\n\n");
        for reference in &input.references {
            validate_length("reference", reference, 2048)?;
            report.push_str(&format!("- {}\n", reference.trim()));
        }
    }
    report.push_str("\n## Severity rationale\n\nState the program-specific impact, likelihood, required privileges, external preconditions, and any assumptions that justify the selected severity.\n");
    Ok(report)
}

fn validate_length(name: &str, value: &str, maximum: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{name} cannot be empty"));
    }
    if value.len() > maximum {
        return Err(format!("{name} exceeds {maximum} bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_safe_report_template() {
        let report = render_report(BugBountyReportInput {
            title: "Incorrect withdrawal accounting".into(),
            target: "ExampleVault at 0x… on a local fork".into(),
            severity: "High".into(),
            summary: "Shares are updated before the withdrawal adjustment.".into(),
            impact: "A user may withdraw more than entitled under stated preconditions.".into(),
            reproduction_steps: vec!["Run the included local regression test.".into()],
            recommendation: "Update accounting atomically and add invariant tests.".into(),
            affected_code: None,
            references: vec![],
        })
        .unwrap();
        assert!(report.starts_with("# [High]"));
        assert!(report.contains("local regression test"));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PocEvidence {
    /// Relative PoC path under poc/, test/poc/, tests/poc/, or the Move tests directory.
    pub path: String,
    /// executed, not_executed, or not_required. executed means an observed passing local proof.
    pub status: String,
    /// Exact reproducible local command. Required unless not_required.
    pub command: String,
    /// Actual observed passing output and balance/invariant result. Required for executed.
    pub observed_result: Option<String>,
    /// Why execution was not possible and what is missing. Required for not_executed.
    pub not_executed_reason: Option<String>,
    /// Gross extraction, fees/costs, net attacker profit, and victim/protocol loss where relevant.
    pub profit_and_loss: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FindingInput {
    pub id: String,
    pub title: String,
    /// Critical, High, Medium, Low, or Informational.
    pub severity: String,
    pub root_cause: String,
    pub impact: String,
    /// Precise file:line, instruction, object/resource, and deployment where applicable.
    pub affected_location: String,
    /// Why this is in scope, eligible, and not a known/acknowledged issue.
    pub validity_statement: String,
    /// Impact/likelihood justification including privileges and external preconditions.
    pub severity_rationale: String,
    #[serde(default)]
    pub preconditions: Vec<String>,
    #[serde(default)]
    pub reproduction_steps: Vec<String>,
    pub poc: Option<PocEvidence>,
    pub recommendation: String,
    /// solidity, vyper, rust, move, typescript, text, etc.
    pub language: Option<String>,
    pub affected_code: Option<String>,
    pub fix_diff: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    /// Official OWASP Smart Contract Top 10 2026 IDs.
    #[serde(default)]
    pub owasp: Vec<String>,
    /// Optional SCWE IDs or notes supplied by the reviewer; no mapping is inferred automatically.
    #[serde(default)]
    pub scwe: Vec<String>,
    /// Set for a disputed Medium to enforce the same PoC requirement as High/Critical.
    #[serde(default)]
    pub disputed: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChecklistStatus {
    /// Checklist category ID or a protocol-specific invariant name.
    pub category: String,
    /// tested, not_tested, not_applicable, or partial.
    pub status: String,
    /// Evidence, negative result, or precise remaining gap.
    pub notes: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditReportInput {
    pub target: String,
    /// immunefi, sherlock, cantina, hackenproof, code4rena_legacy, or generic.
    pub platform: String,
    pub program_url: Option<String>,
    pub commit_or_deployment: String,
    /// Brief statement of explicit bug-bounty/contest/owner authorization.
    pub authorization: String,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub out_of_scope: Vec<String>,
    pub known_issues_reviewed: bool,
    pub executive_summary: String,
    #[serde(default)]
    pub findings: Vec<FindingInput>,
    /// Markdown emitted by triage_findings, if available.
    pub triage_markdown: Option<String>,
    #[serde(default)]
    pub checklist: Vec<ChecklistStatus>,
    #[serde(default)]
    pub coverage_gaps: Vec<String>,
    #[serde(default)]
    pub unexplored_leads: Vec<String>,
    /// New output path inside an allowed root. Defaults to audit-report.md; never overwrites.
    pub output_path: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RenderedAuditReport {
    pub output_path: String,
    pub markdown: String,
    pub chat_summary: String,
    pub platform_guidance: String,
    pub automatic_coverage_gaps: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SeverityAssessmentInput {
    pub in_scope: bool,
    pub known_or_acknowledged_issue: bool,
    pub direct_protocol_or_user_loss: bool,
    pub permanent_freeze_takeover_or_insolvency: bool,
    pub temporary_liveness_or_bounded_griefing: bool,
    pub requires_only_unprivileged_attacker: bool,
    pub has_speculative_external_preconditions: bool,
    /// executed, not_executed, or not_required.
    pub poc_status: String,
    pub impact: String,
    pub likelihood_and_preconditions: String,
}

#[derive(Debug, Serialize)]
pub struct SeverityAssessment {
    pub eligibility: String,
    pub suggested_starting_point: String,
    pub evidence_confidence: String,
    pub downgrade_and_invalidation_checks: Vec<String>,
    pub rationale: String,
}

pub fn assess_severity(input: SeverityAssessmentInput) -> Result<SeverityAssessment, String> {
    validate_length("impact", &input.impact, 10_000)?;
    validate_length(
        "likelihood_and_preconditions",
        &input.likelihood_and_preconditions,
        10_000,
    )?;
    let poc_status = normalize_poc_status(&input.poc_status)?;
    if !input.in_scope {
        return Ok(SeverityAssessment {
            eligibility: "Out of scope — do not submit as an in-scope finding".into(),
            suggested_starting_point: "Not applicable".into(),
            evidence_confidence: "Not assessed".into(),
            downgrade_and_invalidation_checks: severity_checks(),
            rationale: "Scope controls eligibility regardless of technical impact. Consider only an authorized coordinated-disclosure channel where appropriate.".into(),
        });
    }
    if input.known_or_acknowledged_issue {
        return Ok(SeverityAssessment {
            eligibility: "Likely ineligible known/acknowledged issue — verify current program rules".into(),
            suggested_starting_point: "Not applicable unless the program explicitly accepts it".into(),
            evidence_confidence: "Not assessed".into(),
            downgrade_and_invalidation_checks: severity_checks(),
            rationale: "Previous audit reports, known-issues lists, and acknowledged behavior are commonly excluded; check the exact program before submission.".into(),
        });
    }
    let severity = if input.direct_protocol_or_user_loss
        && input.permanent_freeze_takeover_or_insolvency
        && input.requires_only_unprivileged_attacker
        && !input.has_speculative_external_preconditions
    {
        "Critical candidate"
    } else if input.direct_protocol_or_user_loss || input.permanent_freeze_takeover_or_insolvency {
        "High candidate"
    } else if input.temporary_liveness_or_bounded_griefing {
        "Medium candidate"
    } else {
        "Low/Informational candidate unless a concrete security impact is missing from the assessment"
    };
    let evidence_confidence = match poc_status.as_str() {
        "executed" => "Executable local evidence supplied; independently verify that assertions demonstrate the claimed impact",
        "not_executed" => "Provisional — impact is not yet supported by an observed passing PoC",
        _ => "No PoC marked required; document the code evidence and why execution is unnecessary",
    };
    Ok(SeverityAssessment {
        eligibility: "Potential candidate — recheck the current program's scope, known issues, severity definitions, and submission rules".into(),
        suggested_starting_point: severity.into(),
        evidence_confidence: evidence_confidence.into(),
        downgrade_and_invalidation_checks: severity_checks(),
        rationale: "This is a conservative triage starting point, not a platform decision. Final severity follows concrete impact, likelihood, privileges, external assumptions, and the program's current rules.".into(),
    })
}

pub fn render_audit_report(input: &AuditReportInput) -> Result<RenderedAuditReport, String> {
    validate_length("target", &input.target, 2000)?;
    validate_length("commit_or_deployment", &input.commit_or_deployment, 2000)?;
    validate_length("authorization", &input.authorization, 5000)?;
    validate_length("executive_summary", &input.executive_summary, 20_000)?;
    if let Some(url) = &input.program_url {
        validate_length("program_url", url, 2048)?;
    }
    if let Some(triage) = &input.triage_markdown {
        validate_length("triage_markdown", triage, 200_000)?;
    }
    validate_string_list("scope", &input.scope, 500, 5000)?;
    validate_string_list("out_of_scope", &input.out_of_scope, 500, 5000)?;
    validate_string_list("coverage_gaps", &input.coverage_gaps, 500, 10_000)?;
    validate_string_list("unexplored_leads", &input.unexplored_leads, 500, 10_000)?;
    if input.findings.len() > 200 || input.checklist.len() > 500 {
        return Err("report contains too many findings or checklist entries".into());
    }
    for item in &input.checklist {
        validate_line("checklist category", &item.category, 500)?;
        validate_line("checklist status", &item.status, 32)?;
        if !["tested", "not_tested", "not_applicable", "partial"].contains(&item.status.as_str()) {
            return Err(format!("invalid checklist status: {}", item.status));
        }
        validate_length("checklist notes", &item.notes, 20_000)?;
    }
    let platform = normalize_platform(&input.platform)?;
    if !input.known_issues_reviewed {
        return Err("known_issues_reviewed must be true after checking audits, known issues, and acknowledged behavior".into());
    }
    let mut severities = Vec::new();
    for finding in &input.findings {
        validate_finding(finding)?;
        severities.push(normalize_report_severity(&finding.severity)?);
    }
    let automatic_coverage_gaps = coverage_gaps(input, &severities);
    let output_path = input
        .output_path
        .clone()
        .unwrap_or_else(|| "audit-report.md".into());
    if output_path.trim().is_empty() || output_path.contains('\0') || output_path.len() > 2000 {
        return Err("output_path is invalid or exceeds 2000 bytes".into());
    }

    let mut markdown = String::new();
    markdown.push_str(&format!(
        "# Security audit report — {}\n\n",
        input.target.trim()
    ));
    markdown.push_str("> **Private disclosure draft.** Submit only through the authorized program/contest channel. Do not publish before the program permits it.\n\n");
    markdown.push_str("## Engagement metadata\n\n");
    markdown.push_str(&format!("- **Target:** {}\n", input.target.trim()));
    markdown.push_str(&format!(
        "- **Report format:** {}\n",
        platform_display(&platform)
    ));
    if let Some(url) = &input.program_url {
        markdown.push_str(&format!("- **Program/contest:** {}\n", url.trim()));
    }
    markdown.push_str(&format!(
        "- **Commit/deployment:** {}\n",
        input.commit_or_deployment.trim()
    ));
    markdown.push_str(&format!(
        "- **Authorization:** {}\n",
        input.authorization.trim()
    ));
    markdown.push_str("- **Validation policy:** Local tests/forks only; no mainnet or unauthorized public-testnet transactions.\n");
    markdown.push_str("\n## Scope and validity preflight\n\n");
    markdown.push_str("- [x] Previous audits, known issues, and acknowledged behavior reviewed.\n");
    markdown.push_str("- [ ] Current program rules and severity definitions rechecked immediately before submission.\n");
    push_list(&mut markdown, "In scope", &input.scope);
    push_list(
        &mut markdown,
        "Out of scope / exclusions",
        &input.out_of_scope,
    );
    markdown.push_str("\n## Executive summary\n\n");
    markdown.push_str(input.executive_summary.trim());
    markdown.push_str(
        "\n\n| ID | Severity | Finding | PoC execution | OWASP 2026 |\n|---|---|---|---|---|\n",
    );
    for (finding, severity) in input.findings.iter().zip(&severities) {
        let poc = finding
            .poc
            .as_ref()
            .map(|poc| poc.status.as_str())
            .unwrap_or("missing");
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            cell(&finding.id),
            severity,
            cell(&finding.title),
            poc,
            cell(&finding.owasp.join(", "))
        ));
    }

    for (finding, severity) in input.findings.iter().zip(&severities) {
        markdown.push_str(&format!(
            "\n## {} — [{}] {}\n\n",
            cell(&finding.id),
            severity,
            finding.title.trim()
        ));
        markdown.push_str(&format!(
            "**Affected location:** {}\n\n",
            finding.affected_location.trim()
        ));
        if !finding.owasp.is_empty() {
            markdown.push_str(&format!("**OWASP:** {}\n\n", finding.owasp.join(", ")));
        }
        if !finding.scwe.is_empty() {
            markdown.push_str(&format!(
                "**SCWE reviewer mapping:** {}\n\n",
                finding.scwe.join(", ")
            ));
        }
        markdown.push_str(&format!(
            "### Root cause\n\n{}\n\n### Impact\n\n{}\n",
            finding.root_cause.trim(),
            finding.impact.trim()
        ));
        push_list(
            &mut markdown,
            "Preconditions and assumptions",
            &finding.preconditions,
        );
        if let Some(code) = &finding.affected_code {
            let language = finding.language.as_deref().unwrap_or("text");
            markdown.push_str(&format!(
                "\n### Affected code\n\n```{}\n{}\n```\n",
                sanitize_fence_language(language),
                code.replace("```", "` ` `")
            ));
        }
        markdown.push_str("\n### Validation / Proof of Concept\n\n");
        if finding.reproduction_steps.is_empty() {
            markdown.push_str("No reproduction steps supplied — **report incomplete**.\n");
        } else {
            for (index, step) in finding.reproduction_steps.iter().enumerate() {
                markdown.push_str(&format!("{}. {}\n", index + 1, step.trim()));
            }
        }
        if let Some(poc) = &finding.poc {
            markdown.push_str(&format!("\n- **PoC path:** `{}`\n- **Execution status:** `{}`\n- **Exact local command:** `{}`\n", poc.path.replace('`', "'"), poc.status, poc.command.replace('`', "'")));
            if let Some(result) = &poc.observed_result {
                markdown.push_str(&format!("- **Observed result:** {}\n", result.trim()));
            }
            if let Some(reason) = &poc.not_executed_reason {
                markdown.push_str(&format!("- **Not executed because:** {}\n", reason.trim()));
            }
            if let Some(profit) = &poc.profit_and_loss {
                markdown.push_str(&format!(
                    "- **Profit/loss accounting:** {}\n",
                    profit.trim()
                ));
            }
            if poc.status == "not_executed" {
                markdown.push_str("\n> This PoC is **not executed**. It is a reproducible validation artifact, not an observed passing exploit.\n");
            }
        }
        markdown.push_str(&format!("\n### Severity rationale\n\n{}\n\n### Validity statement\n\n{}\n\n### Recommendation\n\n{}\n", finding.severity_rationale.trim(), finding.validity_statement.trim(), finding.recommendation.trim()));
        if let Some(diff) = &finding.fix_diff {
            markdown.push_str(&format!(
                "\n### Suggested fix diff\n\n```diff\n{}\n```\n",
                diff.replace("```", "` ` `")
            ));
        }
        push_list(&mut markdown, "References", &finding.references);
    }

    if let Some(triage) = &input.triage_markdown {
        markdown.push_str("\n## Static-analysis and candidate triage\n\n");
        markdown.push_str(triage.trim());
        markdown.push('\n');
    }
    markdown.push_str("\n## Running audit checklist\n\n| Category/invariant | Status | Evidence or remaining gap |\n|---|---|---|\n");
    for item in &input.checklist {
        markdown.push_str(&format!(
            "| {} | {} | {} |\n",
            cell(&item.category),
            cell(&item.status),
            cell(&item.notes)
        ));
    }
    markdown.push_str("\n## OWASP Smart Contract Top 10 2026 coverage\n\n| ID | Category | Finding IDs | Coverage assessment |\n|---|---|---|---|\n");
    for category in crate::playbooks::owasp_top_10_2026() {
        let ids = input
            .findings
            .iter()
            .filter(|finding| finding.owasp.contains(&category.id.to_string()))
            .map(|finding| finding.id.clone())
            .collect::<Vec<_>>()
            .join(", ");
        let checklist_evidence = input
            .checklist
            .iter()
            .filter(|item| item.category.contains(category.id) || item.notes.contains(category.id))
            .map(|item| item.category.clone())
            .collect::<Vec<_>>()
            .join(", ");
        let assessment = if !ids.is_empty() || !checklist_evidence.is_empty() {
            format!(
                "Evidence supplied{}{}",
                if checklist_evidence.is_empty() {
                    ""
                } else {
                    "; checklist: "
                },
                checklist_evidence
            )
        } else {
            "GAP — no finding or explicit checklist evidence supplied; not a claim of safety".into()
        };
        markdown.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            category.id,
            category.title,
            cell(&ids),
            cell(&assessment)
        ));
    }
    markdown.push_str("\n## Explicit coverage gaps\n\n");
    for gap in input
        .coverage_gaps
        .iter()
        .chain(automatic_coverage_gaps.iter())
    {
        markdown.push_str(&format!("- [ ] {}\n", gap.trim()));
    }
    push_list(
        &mut markdown,
        "Promising unexplored leads",
        &input.unexplored_leads,
    );
    markdown.push_str("\n## Submission checklist\n\n- [ ] Every High/Critical and disputed Medium has a runnable PoC; execution status matches observed output.\n- [ ] Severity and eligibility follow the current program rules, not this template alone.\n- [ ] Reproduction uses local state or a pinned local fork only.\n- [ ] Secrets, private keys, unnecessary exploit infrastructure, and out-of-scope actions are excluded.\n- [ ] Submit privately and wait for permission before public disclosure.\n");

    let mut chat_summary = String::from("Findings:\n");
    if input.findings.is_empty() {
        chat_summary.push_str("- No confirmed findings supplied; review the coverage gaps before concluding safety.\n");
    }
    for (finding, severity) in input.findings.iter().zip(&severities) {
        let poc = finding
            .poc
            .as_ref()
            .map(|poc| poc.status.as_str())
            .unwrap_or("missing");
        chat_summary.push_str(&format!(
            "- [{severity}] {}: {} — PoC: {}.\n",
            finding.id, finding.title, poc
        ));
    }
    chat_summary.push_str("Promising unexplored leads:\n");
    if input.unexplored_leads.is_empty() {
        chat_summary.push_str("- None supplied; this itself is a coverage gap.\n");
    } else {
        for lead in &input.unexplored_leads {
            chat_summary.push_str(&format!("- {lead}\n"));
        }
    }
    Ok(RenderedAuditReport {
        output_path,
        markdown,
        chat_summary,
        platform_guidance: platform_guidance(&platform).into(),
        automatic_coverage_gaps,
    })
}

pub(crate) fn validate_finding(finding: &FindingInput) -> Result<(), String> {
    validate_line("finding id", &finding.id, 64)?;
    validate_length("finding title", &finding.title, 500)?;
    validate_length("root_cause", &finding.root_cause, 30_000)?;
    validate_length("impact", &finding.impact, 30_000)?;
    validate_length("affected_location", &finding.affected_location, 5000)?;
    validate_length("validity_statement", &finding.validity_statement, 20_000)?;
    validate_length("severity_rationale", &finding.severity_rationale, 20_000)?;
    validate_length("recommendation", &finding.recommendation, 30_000)?;
    if finding.reproduction_steps.is_empty() {
        return Err(format!("{}: reproduction_steps are required", finding.id));
    }
    validate_string_list("preconditions", &finding.preconditions, 100, 10_000)?;
    validate_string_list(
        "reproduction_steps",
        &finding.reproduction_steps,
        100,
        10_000,
    )?;
    validate_string_list("references", &finding.references, 100, 2048)?;
    validate_string_list("scwe", &finding.scwe, 50, 256)?;
    if finding.owasp.len() > 20 {
        return Err(format!("{}: too many OWASP mappings", finding.id));
    }
    if let Some(language) = &finding.language {
        validate_line("language", language, 30)?;
    }
    if let Some(code) = &finding.affected_code {
        validate_length("affected_code", code, 50_000)?;
    }
    if let Some(diff) = &finding.fix_diff {
        validate_length("fix_diff", diff, 100_000)?;
    }
    for id in &finding.owasp {
        if !crate::playbooks::owasp_top_10_2026()
            .iter()
            .any(|category| category.id == id)
        {
            return Err(format!("{}: invalid OWASP 2026 ID {id}", finding.id));
        }
    }
    let severity = normalize_report_severity(&finding.severity)?;
    let poc_mandatory =
        severity == "Critical" || severity == "High" || (severity == "Medium" && finding.disputed);
    if poc_mandatory && finding.poc.is_none() {
        return Err(format!(
            "{}: Critical/High and disputed Medium findings require PoC evidence",
            finding.id
        ));
    }
    if let Some(poc) = &finding.poc {
        validate_length("PoC path", &poc.path, 2000)?;
        let status = normalize_poc_status(&poc.status)?;
        if poc_mandatory && status == "not_required" {
            return Err(format!(
                "{}: a mandatory PoC cannot be not_required",
                finding.id
            ));
        }
        if status != "not_required" {
            validate_length("PoC command", &poc.command, 10_000)?;
        }
        if let Some(result) = &poc.observed_result {
            validate_length("observed_result", result, 30_000)?;
        }
        if let Some(reason) = &poc.not_executed_reason {
            validate_length("not_executed_reason", reason, 10_000)?;
        }
        if let Some(profit) = &poc.profit_and_loss {
            validate_length("profit_and_loss", profit, 20_000)?;
        }
        match status.as_str() {
            "executed" => {
                let result = poc.observed_result.as_ref().ok_or_else(|| {
                    format!("{}: executed PoC requires observed_result", finding.id)
                })?;
                validate_length("observed_result", result, 30_000)?;
            }
            "not_executed" => {
                let reason = poc.not_executed_reason.as_ref().ok_or_else(|| {
                    format!(
                        "{}: not_executed PoC requires not_executed_reason",
                        finding.id
                    )
                })?;
                validate_length("not_executed_reason", reason, 10_000)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn coverage_gaps(input: &AuditReportInput, severities: &[String]) -> Vec<String> {
    let mut gaps = Vec::new();
    if input.scope.is_empty() {
        gaps.push("Exact in-scope files/accounts/objects/deployments were not enumerated.".into());
    }
    if input.checklist.is_empty() {
        gaps.push(
            "No running checklist evidence supplied; all manual categories remain unverified."
                .into(),
        );
    }
    for category in crate::playbooks::owasp_top_10_2026() {
        let finding_covers = input
            .findings
            .iter()
            .any(|finding| finding.owasp.contains(&category.id.to_string()));
        let checklist_covers = input
            .checklist
            .iter()
            .any(|item| item.category.contains(category.id) || item.notes.contains(category.id));
        if !finding_covers && !checklist_covers {
            gaps.push(format!(
                "{} {} lacks explicit review evidence.",
                category.id, category.title
            ));
        }
    }
    for (finding, severity) in input.findings.iter().zip(severities) {
        if matches!(
            finding.poc.as_ref().map(|poc| poc.status.as_str()),
            Some("not_executed")
        ) {
            gaps.push(format!(
                "{} ({severity}) has not been validated by an observed passing PoC.",
                finding.id
            ));
        }
    }
    gaps
}

fn normalize_platform(value: &str) -> Result<String, String> {
    let normalized = value.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match normalized.as_str() {
        "immunefi" | "sherlock" | "cantina" | "hackenproof" | "generic" | "code4rena_legacy" => Ok(normalized),
        "code4rena" | "c4" => Ok("code4rena_legacy".into()),
        _ => Err("platform must be immunefi, sherlock, cantina, hackenproof, code4rena_legacy, or generic".into()),
    }
}

fn platform_display(platform: &str) -> &'static str {
    match platform {
        "immunefi" => "Immunefi private bug-bounty submission",
        "sherlock" => "Sherlock contest/judging format",
        "cantina" => "Cantina competition format",
        "hackenproof" => "HackenProof private program submission",
        "code4rena_legacy" => "Code4rena-style legacy format (not an active-platform assumption)",
        _ => "Generic private security report",
    }
}

fn platform_guidance(platform: &str) -> &'static str {
    match platform {
        "immunefi" => "Follow the specific Boost/program scope, asset and impact definitions, severity rules, PoC policy, KYC requirements, and private submission process. Do not assume a universal reward or severity formula.",
        "sherlock" => "Follow the exact contest README, scope, known issues, judging, duplication, escalation, and PoC rules. A report template cannot determine contest validity.",
        "cantina" => "Follow the exact competition's scope, judging, submission, duplication, and severity rules and use the private competition workflow.",
        "hackenproof" => "Follow the specific program policy, scope, severity taxonomy, safe-testing rules, and private submission requirements.",
        "code4rena_legacy" => "This is a formatting compatibility option only. Code4rena-style headings do not imply an active venue or current submission rules; confirm where the report should actually be submitted.",
        _ => "Use coordinated private disclosure and the project/program's current rules. Keep evidence local and minimal.",
    }
}

fn normalize_report_severity(value: &str) -> Result<String, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok("Critical".into()),
        "high" => Ok("High".into()),
        "medium" => Ok("Medium".into()),
        "low" => Ok("Low".into()),
        "informational" | "info" => Ok("Informational".into()),
        _ => Err("severity must be Critical, High, Medium, Low, or Informational".into()),
    }
}

fn normalize_poc_status(value: &str) -> Result<String, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "executed" => Ok("executed".into()),
        "not_executed" | "not-executed" | "not_run" => Ok("not_executed".into()),
        "not_required" | "not-required" => Ok("not_required".into()),
        _ => Err("PoC status must be executed, not_executed, or not_required".into()),
    }
}

fn severity_checks() -> Vec<String> {
    [
        "Remove if out of scope, known, acknowledged, duplicated, or based only on a lint warning.",
        "Downgrade if exploitation needs already-trusted admin behavior without violating an additional trust assumption.",
        "Downgrade if the claimed loss requires unrealistic liquidity, victim behavior, timing, oracle state, or external preconditions.",
        "Separate gross extracted assets from fees, repayment, gas, swap cost, and net attacker profit.",
        "Do not claim Critical/High solely from unauthorized state mutation; demonstrate concrete asset, authority, insolvency, or liveness impact.",
        "An unexecuted scaffold is not proof; label the finding provisional until a local test passes.",
    ].into_iter().map(str::to_string).collect()
}

fn push_list(markdown: &mut String, heading: &str, values: &[String]) {
    markdown.push_str(&format!("\n### {heading}\n\n"));
    if values.is_empty() {
        markdown.push_str("- None supplied.\n");
    } else {
        for value in values {
            markdown.push_str(&format!("- {}\n", value.trim()));
        }
    }
}

fn validate_string_list(
    name: &str,
    values: &[String],
    maximum_items: usize,
    maximum_bytes: usize,
) -> Result<(), String> {
    if values.len() > maximum_items {
        return Err(format!("{name} exceeds {maximum_items} entries"));
    }
    for value in values {
        validate_length(name, value, maximum_bytes)?;
    }
    Ok(())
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

fn sanitize_fence_language(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '+')
        .take(30)
        .collect()
}

#[cfg(test)]
mod audit_report_tests {
    use super::*;

    fn finding(status: &str) -> FindingInput {
        FindingInput {
            id: "F-001".into(),
            title: "Unauthorized withdrawal".into(),
            severity: "High".into(),
            root_cause: "The owner check is missing.".into(),
            impact: "An unprivileged account can withdraw protocol assets.".into(),
            affected_location: "programs/vault/src/lib.rs:42".into(),
            validity_statement: "In-scope synthetic local program with no known-issue overlap."
                .into(),
            severity_rationale: "Direct protocol loss is reachable by an unprivileged attacker."
                .into(),
            preconditions: vec!["The vault holds assets".into()],
            reproduction_steps: vec!["Run the local Anchor test.".into()],
            poc: Some(PocEvidence {
                path: "tests/poc/f_001.ts".into(),
                status: status.into(),
                command: "anchor test".into(),
                observed_result: (status == "executed")
                    .then(|| "PASS: attacker gained 10 lamports and vault lost 10 lamports".into()),
                not_executed_reason: (status == "not_executed")
                    .then(|| "Anchor is not installed in the review environment".into()),
                profit_and_loss: Some("Gross 10, fees 0, net 10; vault loss 10".into()),
            }),
            recommendation: "Require and verify the exact vault authority signer.".into(),
            language: Some("rust".into()),
            affected_code: None,
            fix_diff: None,
            references: vec![],
            owasp: vec!["SC01:2026".into()],
            scwe: vec![],
            disputed: false,
        }
    }

    fn input(finding: FindingInput) -> AuditReportInput {
        AuditReportInput {
            target: "Local Vault".into(),
            platform: "immunefi".into(),
            program_url: None,
            commit_or_deployment: "local commit".into(),
            authorization: "Synthetic authorized local test".into(),
            scope: vec!["programs/vault".into()],
            out_of_scope: vec![],
            known_issues_reviewed: true,
            executive_summary: "One local test finding.".into(),
            findings: vec![finding],
            triage_markdown: None,
            checklist: vec![],
            coverage_gaps: vec![],
            unexplored_leads: vec!["CPI authority reuse".into()],
            output_path: None,
        }
    }

    #[test]
    fn high_findings_require_poc_and_honest_execution_evidence() {
        let mut missing = finding("executed");
        missing.poc = None;
        assert!(render_audit_report(&input(missing)).is_err());

        let mut unobserved = finding("executed");
        unobserved.poc.as_mut().unwrap().observed_result = None;
        assert!(render_audit_report(&input(unobserved)).is_err());

        let rendered = render_audit_report(&input(finding("executed"))).unwrap();
        assert_eq!(rendered.output_path, "audit-report.md");
        assert!(rendered.markdown.contains("PASS: attacker gained 10"));
        assert!(rendered.chat_summary.contains("PoC: executed"));
    }

    #[test]
    fn unexecuted_poc_remains_an_explicit_coverage_gap() {
        let rendered = render_audit_report(&input(finding("not_executed"))).unwrap();
        assert!(rendered.markdown.contains("This PoC is **not executed**"));
        assert!(rendered
            .automatic_coverage_gaps
            .iter()
            .any(|gap| gap.contains("not been validated")));
        assert!(rendered
            .automatic_coverage_gaps
            .iter()
            .any(|gap| gap.contains("SC08:2026")));
    }

    #[test]
    fn severity_assessment_does_not_submit_known_or_out_of_scope_issues() {
        let base = SeverityAssessmentInput {
            in_scope: true,
            known_or_acknowledged_issue: true,
            direct_protocol_or_user_loss: true,
            permanent_freeze_takeover_or_insolvency: true,
            temporary_liveness_or_bounded_griefing: false,
            requires_only_unprivileged_attacker: true,
            has_speculative_external_preconditions: false,
            poc_status: "executed".into(),
            impact: "Direct loss".into(),
            likelihood_and_preconditions: "Unprivileged and immediate".into(),
        };
        let result = assess_severity(base).unwrap();
        assert!(result.eligibility.contains("ineligible"));
    }
}
