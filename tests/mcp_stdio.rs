use std::{process::Stdio, time::Duration};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

struct McpProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpProcess {
    async fn spawn(root: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_furry-mcp"))
            .args(["--allowed-root", root.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    async fn send(&mut self, value: Value) {
        let mut encoded = serde_json::to_vec(&value).unwrap();
        encoded.push(b'\n');
        self.stdin.write_all(&encoded).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .await;
        loop {
            let mut line = String::new();
            let count =
                tokio::time::timeout(Duration::from_secs(30), self.stdout.read_line(&mut line))
                    .await
                    .expect("MCP response timed out")
                    .unwrap();
            assert!(count > 0, "MCP server closed stdout");
            let response: Value = serde_json::from_str(&line).unwrap();
            if response.get("id").and_then(Value::as_u64) == Some(id) {
                return response;
            }
        }
    }

    async fn call(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        let response = self
            .request(
                id,
                "tools/call",
                json!({"name": name, "arguments": arguments}),
            )
            .await;
        assert!(
            response.get("error").is_none(),
            "tool {name} failed: {response}"
        );
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap_or_else(|_| json!({"text": text}))
    }

    async fn shutdown(mut self) {
        drop(self.stdin);
        tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("MCP shutdown timed out")
            .unwrap();
    }
}

#[tokio::test]
async fn discovers_and_exercises_multichain_audit_tools_over_stdio() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("Vault.sol"),
        "pragma solidity ^0.8.0; contract Vault { function auth() external view { require(tx.origin == msg.sender); } }",
    )
    .unwrap();
    std::fs::write(
        root.path().join("lib.rs"),
        "use anchor_lang::prelude::*; pub fn withdraw() {} struct Accounts<'info> { account: UncheckedAccount<'info> }",
    )
    .unwrap();
    std::fs::write(
        root.path().join("Move.toml"),
        "[package]\nname='vault'\n[dependencies]\nSui = { git = 'https://github.com/MystenLabs/sui' }",
    )
    .unwrap();
    std::fs::write(
        root.path().join("vault.move"),
        "module 0x1::vault { public entry fun withdraw(cap: &AdminCap) {} }",
    )
    .unwrap();
    let mut mcp = McpProcess::spawn(root.path()).await;

    let initialized = mcp
        .request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "furry-mcp-test", "version": "0.1.0"}
            }),
        )
        .await;
    assert_eq!(initialized["result"]["serverInfo"]["name"], "FurryMCP");
    mcp.send(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    }))
    .await;

    let tools = mcp.request(2, "tools/list", json!({})).await;
    let tools = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 47);
    for expected in [
        "recon",
        "static_analysis",
        "aderyn_scan",
        "mythril_scan",
        "triage_findings",
        "vulnerability_playbook",
        "owasp_coverage",
        "scaffold_poc",
        "run_poc",
        "assess_severity",
        "create_audit_report",
        "solidity_scan",
        "slither_scan",
        "foundry_test",
        "evm_rpc",
        "inspect_contract",
        "create_report_template",
        "ziion_inventory",
        "ziion_tool_info",
        "ziion_doctor",
        "ziion_run",
        "knowledge_ingest",
        "knowledge_search",
        "knowledge_fetch",
        "knowledge_status",
        "graph_update",
        "graph_query",
        "graph_path",
        "program_upsert",
        "program_status",
        "task_upsert",
        "task_list",
        "finding_upsert",
        "finding_add_evidence",
        "finding_list",
        "handoff_save",
        "handoff_resume",
    ] {
        assert!(
            tools.iter().any(|tool| tool["name"] == expected),
            "missing {expected}"
        );
    }

    let selector = mcp
        .call(
            3,
            "evm_selector",
            json!({"signature": "transfer(address,uint256)"}),
        )
        .await;
    assert_eq!(selector["function_selector"], "0xa9059cbb");

    let scan = mcp
        .call(4, "solidity_scan", json!({"path": "Vault.sol"}))
        .await;
    assert!(scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["id"] == "WA001"));

    let recon = mcp.call(5, "recon", json!({"path": "."})).await;
    let ecosystems = recon["recon"]["ecosystems"].as_array().unwrap();
    assert!(ecosystems
        .iter()
        .any(|value| value.as_str().unwrap().contains("Anchor")));
    assert!(ecosystems
        .iter()
        .any(|value| value.as_str().unwrap().contains("Sui")));
    assert!(recon["recon"]["risky_patterns"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["rule"] == "SOLANA-UNCHECKED"));

    let playbook = mcp
        .call(
            6,
            "vulnerability_playbook",
            json!({"class": "flash-loan", "ecosystem": "evm"}),
        )
        .await;
    assert_eq!(playbook["playbooks"][0]["owasp"][0], "SC04:2026");

    let scaffold = mcp
        .call(
            7,
            "scaffold_poc",
            json!({
                "ecosystem": "foundry",
                "project_path": ".",
                "finding_id": "F-001",
                "title": "Origin authorization bypass",
                "severity": "High"
            }),
        )
        .await;
    assert_eq!(scaffold["status"], "not_executed");
    assert_eq!(scaffold["adaptation_required"], true);
    assert!(root.path().join("test/poc/f_001.t.sol").exists());

    let triage = mcp
        .call(
            8,
            "triage_findings",
            json!({
                "findings": [{
                    "candidate_id": "SA-001",
                    "source": "manual",
                    "title": "Origin authorization bypass",
                    "severity": "High",
                    "location": "Vault.sol:1",
                    "status": "confirmed",
                    "reason": "An attacker contract can confuse the origin-based authorization check.",
                    "owasp": ["SC01:2026"],
                    "poc": "test/poc/f_001.t.sol"
                }],
                "output_path": "triage.md"
            }),
        )
        .await;
    assert_eq!(triage["triage"]["confirmed"], 1);
    assert!(root.path().join("triage.md").exists());

    let report = mcp
        .call(
            9,
            "create_audit_report",
            json!({
                "target": "Local test fixture",
                "platform": "immunefi",
                "commit_or_deployment": "local fixture commit",
                "authorization": "Local synthetic fixture only",
                "known_issues_reviewed": true,
                "executive_summary": "One synthetic finding used to verify report generation.",
                "scope": ["Vault.sol"],
                "out_of_scope": ["All public deployments"],
                "findings": [{
                    "id": "F-001",
                    "title": "Origin authorization bypass",
                    "severity": "High",
                    "root_cause": "Authorization trusts tx.origin.",
                    "impact": "A confused externally owned account can trigger an unauthorized call.",
                    "affected_location": "Vault.sol:1",
                    "validity_statement": "Synthetic local fixture; no live target or submission intended.",
                    "severity_rationale": "High is illustrative only and requires target-specific impact validation.",
                    "preconditions": ["A victim interacts with an attacker contract"],
                    "reproduction_steps": ["Adapt and run the local Foundry PoC."],
                    "poc": {
                        "path": "test/poc/f_001.t.sol",
                        "status": "not_executed",
                        "command": "forge test --root . --match-path test/poc/f_001.t.sol -vvv",
                        "not_executed_reason": "The stdio smoke test validates artifact generation, not exploitability.",
                        "profit_and_loss": "Not measured; no exploit claim is made."
                    },
                    "recommendation": "Authorize msg.sender against the intended role.",
                    "language": "solidity",
                    "owasp": ["SC01:2026"]
                }],
                "triage_markdown": "# Triage\n\nSA-001 confirmed for fixture testing.",
                "checklist": [],
                "coverage_gaps": ["No exploitability conclusion is made for this synthetic fixture."],
                "unexplored_leads": ["Cross-function authorization paths remain unreviewed."],
                "output_path": "audit-report.md"
            }),
        )
        .await;
    assert_eq!(report["output_path"], "audit-report.md");
    let markdown = std::fs::read_to_string(root.path().join("audit-report.md")).unwrap();
    assert!(markdown.contains("This PoC is **not executed**"));
    assert!(markdown.contains("OWASP Smart Contract Top 10 2026"));
    assert!(markdown.contains("Promising unexplored leads"));

    mcp.shutdown().await;
}

#[tokio::test]
async fn exercises_cited_agent_memory_and_management_across_restart() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("policy.md"),
        "Reentrancy review is in scope for Vault.sol.\nProve exploits only on a local fork.\nKeep reports private.",
    )
    .unwrap();
    let mut mcp = McpProcess::spawn(root.path()).await;
    mcp.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "agent-state-test", "version": "0.3.0"}
        }),
    )
    .await;
    mcp.send(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    }))
    .await;

    let ingested = mcp
        .call(2, "knowledge_ingest", json!({"path": ".", "max_files": 10}))
        .await;
    assert_eq!(ingested["documents_ingested"], 1);
    let chunk_id = ingested["sources"][0]["first_chunk_id"]
        .as_str()
        .unwrap()
        .to_string();

    let graph = mcp
        .call(
            3,
            "graph_update",
            json!({
                "nodes": [
                    {"id": "asset:vault", "kind": "asset", "label": "Vault.sol", "summary": "Synthetic in-scope asset", "provenance": [{"chunk_id": chunk_id, "note": "Scope policy fixture"}]},
                    {"id": "reference:fork", "kind": "reference", "label": "Local fork rule", "summary": "Validation must remain local", "provenance": [{"chunk_id": chunk_id}]}
                ],
                "edges": [{"source": "asset:vault", "target": "reference:fork", "kind": "references", "provenance": [{"chunk_id": chunk_id}]}]
            }),
        )
        .await;
    assert!(graph["missing_provenance"].as_array().unwrap().is_empty());

    let found = mcp
        .call(
            4,
            "knowledge_search",
            json!({"query": "reentrancy local fork", "graph_expansion": true}),
        )
        .await;
    assert_eq!(found["results"][0]["citation"]["path"], "policy.md");
    assert_eq!(found["results"][0]["citation"]["start_line"], 1);
    assert!(found["graph_context"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| node["id"] == "asset:vault"));

    let program = mcp
        .call(
            5,
            "program_upsert",
            json!({
                "id": "program:local",
                "name": "Synthetic local program",
                "platform": "generic",
                "authorization": "Synthetic fixture only; no live deployment or external target.",
                "authorization_confirmed": true,
                "status": "active",
                "scope": [{"id": "vault", "kind": "contract", "locator": "Vault.sol", "status": "in_scope", "provenance": [{"chunk_id": chunk_id}]}],
                "known_issues": [],
                "known_issues_reviewed": true
            }),
        )
        .await;
    assert!(program["authorization_gate"].as_array().unwrap().is_empty());
    let empty_resume = mcp.call(55, "handoff_resume", json!({})).await;
    assert_eq!(
        empty_resume["resume_packet"]["program"]["id"],
        "program:local"
    );
    assert!(empty_resume["handoff"].is_null());
    let classified = mcp
        .call(
            6,
            "program_status",
            json!({"program_id": "program:local", "asset": "Vault.sol"}),
        )
        .await;
    assert_eq!(
        classified["asset_classification"]["classification"],
        "in_scope"
    );
    let unknown = mcp
        .call(
            7,
            "program_status",
            json!({"program_id": "program:local", "asset": "Outside.sol"}),
        )
        .await;
    assert_eq!(
        unknown["asset_classification"]["classification"],
        "unknown_not_listed"
    );

    for (id, task_id, dependencies) in [
        (8, "task:review", json!([])),
        (9, "task:poc", json!(["task:review"])),
    ] {
        let saved = mcp
            .call(
                id,
                "task_upsert",
                json!({
                    "id": task_id,
                    "program_id": "program:local",
                    "title": task_id,
                    "phase": if task_id == "task:review" { "manual_hunting" } else { "poc_validation" },
                    "status": "backlog",
                    "priority": "high",
                    "depends_on": dependencies,
                    "assigned_agent": "reviewer-a",
                    "next_action": "Perform the next synthetic local review action."
                }),
            )
            .await;
        assert_eq!(saved["status"], "saved");
    }
    let ready = mcp
        .call(
            10,
            "task_list",
            json!({"program_id": "program:local", "ready_only": true}),
        )
        .await;
    assert_eq!(ready["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(ready["tasks"][0]["id"], "task:review");

    let finding = json!({
        "id": "finding:reentrancy",
        "title": "Synthetic reentrancy lead",
        "severity": "High",
        "root_cause": "Synthetic root cause used only to validate agent state.",
        "impact": "No live impact is claimed for this synthetic fixture.",
        "affected_location": "Vault.sol:1",
        "validity_statement": "Local synthetic in-scope fixture; not a submission.",
        "severity_rationale": "Illustrative High solely for lifecycle validation.",
        "preconditions": ["Local synthetic state"],
        "reproduction_steps": ["Adapt and run the local Foundry test; do not target a deployment."],
        "poc": {
            "path": "test/poc/reentrancy.t.sol",
            "status": "not_executed",
            "command": "forge test --match-path test/poc/reentrancy.t.sol -vvv",
            "not_executed_reason": "This MCP state test does not execute an exploit.",
            "profit_and_loss": "Not measured; no exploit claim."
        },
        "recommendation": "Use checks-effects-interactions and a local regression test.",
        "language": "solidity",
        "owasp": ["SC03:2026"]
    });
    let saved = mcp
        .call(
            11,
            "finding_upsert",
            json!({
                "program_id": "program:local",
                "finding": finding,
                "lifecycle": "confirmed",
                "triage_reason": "Confirmed as a synthetic state fixture, not as a live vulnerability."
            }),
        )
        .await;
    assert!(!saved["submission_gaps"].as_array().unwrap().is_empty());
    let evidence = mcp
        .call(
            12,
            "finding_add_evidence",
            json!({
                "id": "evidence:poc-attempt",
                "finding_id": "finding:reentrancy",
                "kind": "local_poc",
                "path": "test/poc/reentrancy.t.sol",
                "execution_status": "not_executed",
                "command": "forge test --match-path test/poc/reentrancy.t.sol -vvv",
                "not_executed_reason": "Runner execution is outside this state-machine test.",
                "notes": "Unexecuted scaffold remains provisional.",
                "provenance": [{"chunk_id": chunk_id}]
            }),
        )
        .await;
    assert_eq!(evidence["evidence"]["execution_status"], "not_executed");
    mcp.call(
        130,
        "graph_update",
        json!({"edges": [{"source": "asset:vault", "target": "finding:reentrancy", "kind": "related_to", "note": "Explicit synthetic review relationship", "provenance": [{"chunk_id": chunk_id}]}]}),
    )
    .await;
    let path = mcp
        .call(
            13,
            "graph_path",
            json!({"source": "asset:vault", "target": "finding:reentrancy", "directed": false}),
        )
        .await;
    assert_eq!(path["found"], true);

    let handoff = mcp
        .call(
            14,
            "handoff_save",
            json!({
                "id": "handoff:reviewer-a",
                "program_id": "program:local",
                "from_agent": "reviewer-a",
                "to_agent": "reviewer-b",
                "summary": "Synthetic review state saved; no live exploit was run.",
                "completed": ["Ingested policy and recorded scope."],
                "next_actions": ["Complete manual review, then run only a local PoC."],
                "open_questions": ["Does the synthetic invariant fail under the local fixture?"],
                "task_ids": ["task:review", "task:poc"],
                "finding_ids": ["finding:reentrancy"],
                "provenance": [{"chunk_id": chunk_id}]
            }),
        )
        .await;
    assert_eq!(handoff["status"], "saved");
    let resume = mcp
        .call(
            15,
            "handoff_resume",
            json!({"handoff_id": "handoff:reviewer-a"}),
        )
        .await;
    assert_eq!(resume["resume_packet"]["program"]["id"], "program:local");
    assert_eq!(
        resume["resume_packet"]["cited_chunks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let rejected = mcp
        .request(
            16,
            "tools/call",
            json!({"name": "ziion_run", "arguments": {"tool": "nmap", "path": "."}}),
        )
        .await;
    assert!(rejected.get("error").is_some() || rejected["result"]["isError"] == true);
    let catalog = mcp
        .call(
            17,
            "ziion_inventory",
            json!({"integration": "safe_cli", "limit": 200}),
        )
        .await;
    assert_eq!(catalog["returned"], 18);
    mcp.shutdown().await;

    // A fresh process must recover the same program and handoff from local state.
    let mut restarted = McpProcess::spawn(root.path()).await;
    restarted
        .request(
            18,
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "agent-state-restart-test", "version": "0.3.0"}
            }),
        )
        .await;
    restarted
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}))
        .await;
    let recovered = restarted
        .call(19, "handoff_resume", json!({"program_id": "program:local"}))
        .await;
    assert_eq!(recovered["handoff"]["id"], "handoff:reviewer-a");

    // Re-ingestion retains the old chunk only as archived evidence because the
    // graph and handoff still reference it.
    std::fs::write(
        root.path().join("policy.md"),
        "Oracle review replaces the old synthetic policy.",
    )
    .unwrap();
    restarted
        .call(20, "knowledge_ingest", json!({"path": "policy.md"}))
        .await;
    let archived = restarted
        .call(21, "knowledge_fetch", json!({"chunk_ids": [chunk_id]}))
        .await;
    assert_eq!(archived["chunks"][0]["archived"], true);
    assert!(archived["chunks"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Reentrancy"));
    restarted.shutdown().await;
}
