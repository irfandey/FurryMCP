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
    assert_eq!(tools.len(), 31);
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

    let inventory = mcp
        .call(
            30,
            "ziion_inventory",
            json!({"integration": "safe_cli", "limit": 200}),
        )
        .await;
    assert_eq!(inventory["official_entry_count"], 143);
    assert_eq!(inventory["official_category_count"], 14);
    assert_eq!(inventory["total_matches"], 18);
    assert!(inventory["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["id"] == "go-tools-gosec"));

    let info = mcp
        .call(31, "ziion_tool_info", json!({"tool": "GoSec"}))
        .await;
    assert_eq!(info["tool"]["adapter"], "gosec");
    assert_eq!(info["tool"]["integration"], "safe_cli");

    let doctor = mcp
        .call(
            32,
            "ziion_doctor",
            json!({"category": "vscodium-extensions"}),
        )
        .await;
    assert_eq!(doctor["total_matches"], 21);
    assert_eq!(doctor["status_counts"]["manual_check_required"], 21);

    let denied = mcp
        .request(
            33,
            "tools/call",
            json!({
                "name": "ziion_run",
                "arguments": {"tool": "web-audit-tools-nmap", "path": "."}
            }),
        )
        .await;
    assert_eq!(denied["error"]["code"], -32602);
    assert!(denied["error"]["message"]
        .as_str()
        .unwrap()
        .contains("safe_cli"));

    mcp.shutdown().await;
}
