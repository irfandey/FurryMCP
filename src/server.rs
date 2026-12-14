use std::{borrow::Cow, sync::Arc};

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ErrorCode, ErrorData as McpError},
    schemars, tool, tool_handler, tool_router, ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    analysis, analyzer,
    config::AppConfig,
    evm::{self, RpcClient},
    graph, knowledge, management, playbooks, poc, process, recon,
    report::{self, AuditReportInput, BugBountyReportInput, SeverityAssessmentInput},
    state::StateStore,
    workspace::Workspace,
    ziion,
};

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SourceCollectionRequest {
    /// Source file or directory, relative to the first allowed root or absolute inside any root.
    pub path: String,
    /// Maximum number of source/project files to process (1-1000).
    pub max_files: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadSourceRequest {
    /// Source file inside an allowed root.
    pub path: String,
    /// One-based first line to return. Defaults to 1.
    pub start_line: Option<usize>,
    /// Maximum lines to return (1-5000). Defaults to 400.
    pub line_limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TargetRequest {
    /// Local analyzer target inside an allowed root.
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReconRequest {
    /// Repository, package, or source directory inside an allowed root.
    pub path: String,
    pub max_files: Option<usize>,
    /// Optional new Markdown path, such as recon.md. Existing files are never overwritten.
    pub output_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct StaticAnalysisRequest {
    /// Foundry/Hardhat project or Solidity target inside an allowed root.
    pub path: String,
    /// Any of slither, aderyn, mythril. Defaults to all three; failures do not stop other analyzers.
    #[serde(default)]
    pub analyzers: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TriageRequest {
    #[serde(default)]
    pub findings: Vec<analyzer::TriageInput>,
    /// Optional new Markdown path, such as triage.md.
    pub output_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlaybookRequest {
    /// Vulnerability class or alias. Omit to return all classes.
    pub class: Option<String>,
    /// Optional ecosystem filter, such as solana, sui, aptos, evm, or vyper.
    pub ecosystem: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OwaspCoverageRequest {
    /// OWASP IDs for which manual evidence has actually been recorded.
    #[serde(default)]
    pub reviewed_ids: Vec<String>,
    /// Evidence notes keyed as 'SC08:2026 = tested nested withdrawal with local PoC'.
    #[serde(default)]
    pub evidence: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FoundryTestRequest {
    /// Foundry project root inside an allowed root.
    pub path: String,
    /// Optional Forge contract-name regex; passed as one argument, never through a shell.
    pub match_contract: Option<String>,
    /// Optional Forge test-name regex; passed as one argument, never through a shell.
    pub match_test: Option<String>,
    /// Optional fuzz run count (1-1000000).
    pub fuzz_runs: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EvmRpcRequest {
    /// HTTP(S) JSON-RPC URL. Omit to use FURRYMCP_RPC_URL.
    pub rpc_url: Option<String>,
    /// One of the advertised read-only JSON-RPC methods.
    pub method: String,
    /// JSON-RPC positional parameters. Defaults to [].
    pub params: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InspectContractRequest {
    /// HTTP(S) JSON-RPC URL. Omit to use FURRYMCP_RPC_URL.
    pub rpc_url: Option<String>,
    /// Twenty-byte EVM address.
    pub address: String,
    /// latest, earliest, pending, safe, finalized, or a hex block quantity.
    pub block: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DisassembleRequest {
    /// Even-length EVM bytecode with an optional 0x prefix, at most 100000 bytes.
    pub bytecode: String,
    /// Maximum instructions to return (1-10000). Defaults to 2000.
    pub max_instructions: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SelectorRequest {
    /// Canonical signature without whitespace, such as transfer(address,uint256).
    pub signature: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ZiionInventoryRequest {
    /// Case-insensitive ID, name, category, or description filter.
    pub query: Option<String>,
    pub category: Option<String>,
    /// native, safe_cli, guided, environment, or ide_extension.
    pub integration: Option<String>,
    /// Maximum entries (1-200). Defaults to 50.
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ZiionToolRequest {
    /// ZIION tool ID or exact name.
    pub tool: String,
}

#[derive(Clone)]
pub struct AuditServer {
    tool_router: ToolRouter<Self>,
    config: Arc<AppConfig>,
    workspace: Workspace,
    rpc: RpcClient,
    state: StateStore,
}

#[tool_router]
impl AuditServer {
    pub fn new(config: AppConfig) -> Result<Self, String> {
        if let Some(rpc_url) = &config.default_rpc_url {
            evm::validate_rpc_url(rpc_url)?;
        }
        let workspace = Workspace::new(config.roots.clone(), config.max_source_bytes);
        let rpc = RpcClient::new(config.max_rpc_response_bytes)?;
        let state = StateStore::new(workspace.clone(), config.max_knowledge_bytes);
        Ok(Self {
            tool_router: Self::tool_router(),
            config: Arc::new(config),
            workspace,
            rpc,
            state,
        })
    }

    #[tool(
        description = "Show FurryMCP roots, safety limits, multichain tool availability, and read-only RPC methods without exposing the RPC URL."
    )]
    async fn workspace_status(&self) -> Result<CallToolResult, McpError> {
        let tools = process::toolchain_status(self.config.max_output_bytes).await;
        json_result(&json!({
            "server": "FurryMCP",
            "binary": "furry-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "allowed_roots": self.workspace.roots(),
            "supported_source_extensions": [".sol", ".vy", ".rs", ".move"],
            "project_manifests": ["Anchor.toml", "Move.toml", "foundry.toml", "Cargo.toml", "hardhat.config.ts", "hardhat.config.js"],
            "max_source_bytes": self.config.max_source_bytes,
            "max_knowledge_bytes": self.config.max_knowledge_bytes,
            "knowledge_state": ".furrymcp/state/state.json (first allowed root; created on first knowledge/management call)",
            "retrieval": "Local cited BM25-style retrieval with optional provenance-graph expansion; no embeddings or external AI service",
            "command_timeout_seconds": self.config.command_timeout.as_secs(),
            "max_output_bytes": self.config.max_output_bytes,
            "default_rpc_configured": self.config.default_rpc_url.is_some(),
            "read_only_rpc_methods": evm::READ_ONLY_METHODS,
            "toolchain": tools,
            "authorization": "Use only on in-scope bug-bounty/contest targets or systems you are explicitly authorized to test. Validation is local-only; no signing or broadcasting tools are provided."
        }))
    }

    #[tool(
        description = "List Solidity, Vyper, Solana Rust, and Sui/Aptos Move sources plus key project manifests with bounded filesystem confinement."
    )]
    fn list_source_files(
        &self,
        Parameters(request): Parameters<SourceCollectionRequest>,
    ) -> Result<CallToolResult, McpError> {
        let collection = self
            .workspace
            .collect_source_files(&request.path, request.max_files.unwrap_or(300))
            .map_err(invalid_params)?;
        json_result(&collection)
    }

    #[tool(
        description = "Read a bounded, line-numbered excerpt from a .sol, .vy, .rs, or .move source file inside an allowed root."
    )]
    fn read_source(
        &self,
        Parameters(request): Parameters<ReadSourceRequest>,
    ) -> Result<CallToolResult, McpError> {
        let (path, source) = self
            .workspace
            .read_source(&request.path)
            .map_err(invalid_params)?;
        source_excerpt(
            &self.workspace,
            path,
            &source,
            request.start_line,
            request.line_limit,
        )
    }

    #[tool(
        description = "Map multichain ecosystems, nSLOC, external/public entry points, privileged modifiers/account constraints, risky-pattern leads, and explicit coverage gaps."
    )]
    fn recon(
        &self,
        Parameters(request): Parameters<ReconRequest>,
    ) -> Result<CallToolResult, McpError> {
        let report = recon::run(
            &self.workspace,
            &request.path,
            request.max_files.unwrap_or(500),
        )
        .map_err(invalid_params)?;
        let output_path = if let Some(path) = &request.output_path {
            let markdown = recon::markdown(&report);
            let written = self
                .workspace
                .write_new_text_file(path, &markdown)
                .map_err(invalid_params)?;
            Some(self.workspace.display_path(&written))
        } else {
            None
        };
        json_result(
            &json!({"recon": report, "markdown_output": output_path, "next_phase": "Run static_analysis, then triage every Medium/High/Critical candidate before manual confirmation."}),
        )
    }

    #[tool(
        description = "Return the mandatory six-phase audit workflow, CTF/review triggers, required deliverables, and honest PoC rules. Quick questions need not run the full workflow."
    )]
    fn audit_workflow(&self) -> Result<CallToolResult, McpError> {
        json_result(&json!({
            "phases": playbooks::workflow(),
            "review_triggers": playbooks::review_triggers(),
            "default_full_audit_outputs": ["audit-report.md", "poc/ or test/poc/ (one PoC per High/Critical and disputed Medium)", "recon.md when requested", "triage.md when requested", "running checklist and explicit coverage gaps in audit-report.md"],
            "chat_summary": "For each finding: severity, one-line description, and actual PoC execution status; then list promising unexplored leads.",
            "quick_questions": "Answer directly without forcing all six phases, but state relevant unchecked areas.",
            "proof_policy": "Use local tests/forks only. Never claim a PoC passes unless it was executed and observed passing. A scaffold is not a proof."
        }))
    }

    #[tool(
        description = "Compatibility tool: list Solidity files, skipping common build and dependency-cache output."
    )]
    fn list_solidity_files(
        &self,
        Parameters(request): Parameters<SourceCollectionRequest>,
    ) -> Result<CallToolResult, McpError> {
        let collection = self
            .workspace
            .collect_solidity_files(&request.path, request.max_files.unwrap_or(200))
            .map_err(invalid_params)?;
        json_result(&collection)
    }

    #[tool(
        description = "Compatibility tool: read a bounded, line-numbered Solidity excerpt. Use read_source for Vyper, Rust, or Move."
    )]
    fn read_solidity(
        &self,
        Parameters(request): Parameters<ReadSourceRequest>,
    ) -> Result<CallToolResult, McpError> {
        let (path, source) = self
            .workspace
            .read_solidity(&request.path)
            .map_err(invalid_params)?;
        source_excerpt(
            &self.workspace,
            path,
            &source,
            request.start_line,
            request.line_limit,
        )
    }

    #[tool(
        description = "Run built-in Solidity security heuristics with line numbers, severity, confidence, and remediation guidance. Findings are leads, not confirmed vulnerabilities."
    )]
    fn solidity_scan(
        &self,
        Parameters(request): Parameters<SourceCollectionRequest>,
    ) -> Result<CallToolResult, McpError> {
        let report = analysis::scan(
            &self.workspace,
            &request.path,
            request.max_files.unwrap_or(200),
        )
        .map_err(invalid_params)?;
        json_result(&report)
    }

    #[tool(
        description = "Extract Solidity contracts, interfaces, libraries, inheritance, functions, visibility, and mutability for audit navigation."
    )]
    fn solidity_outline(
        &self,
        Parameters(request): Parameters<SourceCollectionRequest>,
    ) -> Result<CallToolResult, McpError> {
        let report = analysis::outline(
            &self.workspace,
            &request.path,
            request.max_files.unwrap_or(200),
        )
        .map_err(invalid_params)?;
        json_result(&report)
    }

    #[tool(
        description = "Run selected Slither, Aderyn, and/or Mythril analyzers and normalize candidates with suggested OWASP 2026 classes. Missing tools and timeouts remain visible coverage gaps."
    )]
    async fn static_analysis(
        &self,
        Parameters(request): Parameters<StaticAnalysisRequest>,
    ) -> Result<CallToolResult, McpError> {
        let report = analyzer::run(
            &self.workspace,
            &request.path,
            &request.analyzers,
            self.config.command_timeout,
            self.config.max_output_bytes,
        )
        .await
        .map_err(invalid_params)?;
        json_result(&report)
    }

    #[tool(
        description = "Run Slither and return normalized, untriaged candidates. Every Medium/High/Critical hit requires confirmation or dismissal with evidence."
    )]
    async fn slither_scan(
        &self,
        Parameters(request): Parameters<TargetRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.single_analyzer(&request.path, "slither").await
    }

    #[tool(
        description = "Run an existing Aderyn installation and normalize candidates. Aderyn is retired upstream; unsupported installation does not block Slither, Mythril, or manual review."
    )]
    async fn aderyn_scan(
        &self,
        Parameters(request): Parameters<TargetRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.single_analyzer(&request.path, "aderyn").await
    }

    #[tool(
        description = "Run bounded local Mythril symbolic execution with on-chain data loading disabled; normalize candidates and preserve timeout/error coverage gaps."
    )]
    async fn mythril_scan(
        &self,
        Parameters(request): Parameters<TargetRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.single_analyzer(&request.path, "mythril").await
    }

    #[tool(
        description = "Render enforced candidate triage. Every Medium/High/Critical item must be confirmed or dismissed with a substantive one-line reason; confirmed items enter the PoC queue."
    )]
    fn triage_findings(
        &self,
        Parameters(request): Parameters<TriageRequest>,
    ) -> Result<CallToolResult, McpError> {
        let report = analyzer::render_triage(request.findings).map_err(invalid_params)?;
        let output_path = if let Some(path) = &request.output_path {
            let written = self
                .workspace
                .write_new_text_file(path, &report.markdown)
                .map_err(invalid_params)?;
            Some(self.workspace.display_path(&written))
        } else {
            None
        };
        json_result(&json!({"triage": report, "output_path": output_path}))
    }

    #[tool(
        description = "Return manual hunting steps, invariants, PoC requirements, dismissal criteria, and OWASP mappings for all requested vulnerability classes."
    )]
    fn vulnerability_playbook(
        &self,
        Parameters(request): Parameters<PlaybookRequest>,
    ) -> Result<CallToolResult, McpError> {
        let ecosystem = request
            .ecosystem
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let filter = |playbook: &&playbooks::Playbook| {
            ecosystem.is_empty()
                || playbook
                    .ecosystems
                    .iter()
                    .any(|value| value.to_ascii_lowercase().contains(&ecosystem))
                || (ecosystem == "evm"
                    && playbook
                        .ecosystems
                        .iter()
                        .any(|value| value.contains("EVM")))
        };
        let selected = if let Some(class) = &request.class {
            vec![playbooks::playbook(class)
                .ok_or_else(|| invalid_params(format!("unknown vulnerability class '{class}'")))?]
        } else {
            playbooks::playbooks()
        };
        let filtered = selected.iter().filter(filter).collect::<Vec<_>>();
        if filtered.is_empty() {
            return Err(invalid_params(
                "no playbook matches the requested class/ecosystem filter",
            ));
        }
        json_result(
            &json!({"playbooks": filtered, "usage": "Write protocol-specific invariants first. Confirm root cause and impact manually; a matching pattern is only a lead."}),
        )
    }

    #[tool(
        description = "Return official OWASP Smart Contract Top 10 2026 categories with coverage checks and explicit gaps for IDs lacking reviewer-supplied evidence. Includes SCWE-oriented review guidance."
    )]
    fn owasp_coverage(
        &self,
        Parameters(request): Parameters<OwaspCoverageRequest>,
    ) -> Result<CallToolResult, McpError> {
        let categories = playbooks::owasp_top_10_2026();
        for id in &request.reviewed_ids {
            if !categories.iter().any(|category| category.id == id) {
                return Err(invalid_params(format!("invalid OWASP 2026 ID: {id}")));
            }
        }
        let coverage = categories.iter().map(|category| {
            let evidence = request.evidence.iter().filter(|note| note.contains(category.id)).cloned().collect::<Vec<_>>();
            let reviewed = request.reviewed_ids.contains(&category.id.to_string()) && !evidence.is_empty();
            json!({"id": category.id, "category": category.title, "coverage_checks": category.coverage_checks, "status": if reviewed { "evidence_supplied" } else { "gap" }, "evidence": evidence})
        }).collect::<Vec<_>>();
        json_result(
            &json!({"standard": "OWASP Smart Contract Top 10 2026", "coverage": coverage, "scwe_note": "Use SCWE as a reviewer cross-reference where the program requests it. Record only verified SCWE mappings in FindingInput.scwe; FurryMCP does not invent mappings.", "warning": "No evidence supplied means an explicit coverage gap, never proof that a category is safe."}),
        )
    }

    #[tool(
        description = "Create one deliberately failing Foundry, Anchor, Sui, or Aptos PoC scaffold with exact run command. It is marked not_executed until adapted and actually run."
    )]
    fn scaffold_poc(
        &self,
        Parameters(input): Parameters<poc::ScaffoldPocInput>,
    ) -> Result<CallToolResult, McpError> {
        let result = poc::scaffold(&self.workspace, input).map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Execute a Foundry, Anchor, Sui, or Aptos PoC locally without a shell. Foundry forks are simulations; Anchor requires localnet; no public-network broadcast is permitted."
    )]
    async fn run_poc(
        &self,
        Parameters(input): Parameters<poc::RunPocInput>,
    ) -> Result<CallToolResult, McpError> {
        let result = poc::run_local(
            &self.workspace,
            input,
            self.config.default_rpc_url.clone(),
            self.config.command_timeout,
            self.config.max_output_bytes,
        )
        .await
        .map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Conservatively review eligibility and severity from concrete impact, privileges, preconditions, and actual PoC status; returns downgrade/invalidation checks rather than a platform verdict."
    )]
    fn assess_severity(
        &self,
        Parameters(input): Parameters<SeverityAssessmentInput>,
    ) -> Result<CallToolResult, McpError> {
        let result = report::assess_severity(input).map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Run local Foundry tests without a shell. Optional contract/test filters and fuzz runs are supported; this compatibility tool does not configure a fork or broadcast transactions."
    )]
    async fn foundry_test(
        &self,
        Parameters(request): Parameters<FoundryTestRequest>,
    ) -> Result<CallToolResult, McpError> {
        let target = self
            .workspace
            .resolve(&request.path)
            .map_err(invalid_params)?;
        if !target.is_dir() {
            return Err(invalid_params("Foundry project path must be a directory"));
        }
        if let Some(filter) = &request.match_contract {
            validate_filter(filter).map_err(invalid_params)?;
        }
        if let Some(filter) = &request.match_test {
            validate_filter(filter).map_err(invalid_params)?;
        }
        let mut args = vec![
            "test".into(),
            "--root".into(),
            target.to_string_lossy().into_owned(),
            "--color".into(),
            "never".into(),
            "-vvv".into(),
        ];
        if let Some(filter) = request.match_contract {
            args.extend(["--match-contract".into(), filter]);
        }
        if let Some(filter) = request.match_test {
            args.extend(["--match-test".into(), filter]);
        }
        if let Some(runs) = request.fuzz_runs {
            if !(1..=1_000_000).contains(&runs) {
                return Err(invalid_params("fuzz_runs must be between 1 and 1000000"));
            }
            args.extend(["--fuzz-runs".into(), runs.to_string()]);
        }
        let output = process::run(
            "forge",
            &args,
            Some(&target),
            self.config.command_timeout,
            self.config.max_output_bytes,
        )
        .await
        .map_err(internal_error)?;
        json_result(&output)
    }

    #[tool(
        description = "Call an allowlisted read-only EVM JSON-RPC method. Signing, raw transactions, admin methods, and subscriptions are rejected."
    )]
    async fn evm_rpc(
        &self,
        Parameters(request): Parameters<EvmRpcRequest>,
    ) -> Result<CallToolResult, McpError> {
        let rpc_url = self.rpc_url(request.rpc_url)?;
        let result = self
            .rpc
            .call(
                &rpc_url,
                &request.method,
                request.params.unwrap_or_else(|| json!([])),
            )
            .await
            .map_err(internal_error)?;
        json_result(&json!({ "method": request.method, "result": result }))
    }

    #[tool(
        description = "Inspect read-only contract state: chain ID, runtime code size, balance, and EIP-1967 implementation/admin/beacon slots."
    )]
    async fn inspect_contract(
        &self,
        Parameters(request): Parameters<InspectContractRequest>,
    ) -> Result<CallToolResult, McpError> {
        let rpc_url = self.rpc_url(request.rpc_url)?;
        let result = self
            .rpc
            .inspect_contract(
                &rpc_url,
                &request.address,
                request.block.as_deref().unwrap_or("latest"),
            )
            .await
            .map_err(internal_error)?;
        json_result(&result)
    }

    #[tool(
        description = "Disassemble bounded EVM bytecode into instructions and collect literal PUSH4 function selectors."
    )]
    fn evm_disassemble(
        &self,
        Parameters(request): Parameters<DisassembleRequest>,
    ) -> Result<CallToolResult, McpError> {
        let result = evm::disassemble(&request.bytecode, request.max_instructions.unwrap_or(2000))
            .map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Compute the Keccak-256 four-byte function selector and full event-topic hash for a canonical Solidity signature."
    )]
    fn evm_selector(
        &self,
        Parameters(request): Parameters<SelectorRequest>,
    ) -> Result<CallToolResult, McpError> {
        let result = evm::selector(&request.signature).map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Return the running manual checklist for EVM, DeFi, signatures, proxies, Solana, Move, Web3, and protocol-specific invariants."
    )]
    fn audit_checklist(&self) -> Result<CallToolResult, McpError> {
        json_result(&json!({
            "categories": report::checklist(),
            "statuses": ["tested", "partial", "not_tested", "not_applicable"],
            "usage": "Record tested invariants, attack preconditions, traces, negative results, and precise gaps. Feed ChecklistStatus entries into create_audit_report; a checklist alone does not replace protocol-specific reasoning."
        }))
    }

    #[tool(
        description = "Render a concise single-finding Markdown disclosure template with impact, safe validation steps, recommendation, references, and severity rationale."
    )]
    fn create_report_template(
        &self,
        Parameters(input): Parameters<BugBountyReportInput>,
    ) -> Result<CallToolResult, McpError> {
        let markdown = report::render_report(input).map_err(invalid_params)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(markdown)]))
    }

    #[tool(
        description = "Write a platform-aware multi-finding audit-report.md with triage, PoC evidence/status, severity/validity, fix diffs, checklist, OWASP 2026 coverage, gaps, and chat summary. Never overwrites."
    )]
    fn create_audit_report(
        &self,
        Parameters(input): Parameters<AuditReportInput>,
    ) -> Result<CallToolResult, McpError> {
        let rendered = report::render_audit_report(&input).map_err(invalid_params)?;
        let written = self
            .workspace
            .write_new_text_file(&rendered.output_path, &rendered.markdown)
            .map_err(invalid_params)?;
        json_result(&json!({
            "output_path": self.workspace.display_path(&written),
            "markdown_bytes": rendered.markdown.len(),
            "chat_summary": rendered.chat_summary,
            "platform_guidance": rendered.platform_guidance,
            "automatic_coverage_gaps": rendered.automatic_coverage_gaps,
            "next_step": "Review the written report against run_poc evidence and the current program rules before private submission. Do not publish without permission."
        }))
    }

    #[tool(
        description = "Search the embedded, official-documentation-derived 143-entry ZIION catalog by text, category, and integration mode."
    )]
    fn ziion_inventory(
        &self,
        Parameters(request): Parameters<ZiionInventoryRequest>,
    ) -> Result<CallToolResult, McpError> {
        let result = ziion::inventory(
            request.query.as_deref(),
            request.category.as_deref(),
            request.integration.as_deref(),
            request.limit.unwrap_or(50),
        )
        .map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Return one ZIION tool's official details, executable health, native FurryMCP workflow, and explicit execution boundary."
    )]
    fn ziion_tool_info(
        &self,
        Parameters(request): Parameters<ZiionToolRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&ziion::tool_info(&request.tool).map_err(invalid_params)?)
    }

    #[tool(
        description = "Check PATH detection and integration boundaries for ZIION entries without running scanners or changing the host."
    )]
    fn ziion_doctor(
        &self,
        Parameters(request): Parameters<ZiionInventoryRequest>,
    ) -> Result<CallToolResult, McpError> {
        let result = ziion::doctor(
            request.query.as_deref(),
            request.category.as_deref(),
            request.integration.as_deref(),
        )
        .map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Run one of 18 named ZIION safe_cli adapters with fixed arguments and allowed-root confinement. Guided web/cloud/IoT/network tools are rejected; no arbitrary shell or remote scanning."
    )]
    async fn ziion_run(
        &self,
        Parameters(request): Parameters<ziion::ZiionRunRequest>,
    ) -> Result<CallToolResult, McpError> {
        let result = ziion::run(
            &self.workspace,
            request,
            self.config.command_timeout,
            self.config.max_output_bytes,
        )
        .await
        .map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Ingest bounded UTF-8 source, Markdown, text, JSON, TOML, or YAML into persistent cited chunks. Re-ingestion preserves referenced archived evidence; obvious keys/mnemonics are rejected."
    )]
    fn knowledge_ingest(
        &self,
        Parameters(request): Parameters<knowledge::IngestRequest>,
    ) -> Result<CallToolResult, McpError> {
        let result =
            knowledge::ingest(&self.state, &self.workspace, request).map_err(invalid_params)?;
        json_result(&result)
    }

    #[tool(
        description = "Retrieve current local evidence with BM25-style lexical ranking, exact path/line/chunk citations, and optional explicit-provenance graph expansion for agent-grounded generation."
    )]
    fn knowledge_search(
        &self,
        Parameters(request): Parameters<knowledge::SearchRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&knowledge::search(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Fetch complete cited chunks by ID, including clearly marked archived chunks retained for provenance."
    )]
    fn knowledge_fetch(
        &self,
        Parameters(request): Parameters<knowledge::FetchRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&knowledge::fetch(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Show local RAG, graph, and management persistence counts, schema revision, current sources, archived evidence, and secret-handling warnings."
    )]
    fn knowledge_status(&self) -> Result<CallToolResult, McpError> {
        json_result(&knowledge::status(&self.state).map_err(invalid_params)?)
    }

    #[tool(
        description = "Atomically upsert typed, provenance-aware graph nodes and relationships for assets, findings, evidence, PoCs, scope, tasks, tools, references, and reports."
    )]
    fn graph_update(
        &self,
        Parameters(request): Parameters<graph::GraphUpdateRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&graph::update(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "List/filter graph nodes or traverse bounded neighbors and relationships with provenance; graph assertions are not automatically verified facts."
    )]
    fn graph_query(
        &self,
        Parameters(request): Parameters<graph::GraphQueryRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&graph::query(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Find a bounded shortest relationship path between two nodes, directed or undirected, and return every node and edge for inspection."
    )]
    fn graph_path(
        &self,
        Parameters(request): Parameters<graph::GraphPathRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&graph::path(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Create/update a bug-bounty program's authorization, exact scope/exclusions, conditions, known issues, and review state. Active status requires explicit checks."
    )]
    fn program_upsert(
        &self,
        Parameters(request): Parameters<management::ProgramUpsertRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::upsert_program(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Inspect program authorization gates, tasks/findings, next actions, and optionally classify an exact asset. Unlisted assets remain unknown, never implicitly authorized."
    )]
    fn program_status(
        &self,
        Parameters(request): Parameters<management::ProgramQueryRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::program_status(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Create/update an audit task with phase, priority, assignee, dependencies, and concrete next action; rejects dependency cycles and premature completion."
    )]
    fn task_upsert(
        &self,
        Parameters(request): Parameters<management::TaskUpsertRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::upsert_task(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "List/filter audit tasks, compute blocked dependencies and ready next actions, and support agent- or program-specific work queues."
    )]
    fn task_list(
        &self,
        Parameters(request): Parameters<management::TaskQueryRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::list_tasks(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Create/update a managed finding using the exact create_audit_report FindingInput/PocEvidence schema, substantive triage, lifecycle, and submission-readiness checks."
    )]
    fn finding_upsert(
        &self,
        Parameters(request): Parameters<management::FindingUpsertRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::upsert_finding(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Append cited finding evidence with explicit executed_passed, executed_failed, not_executed, or not_required semantics; never auto-upgrades a PoC to passing."
    )]
    fn finding_add_evidence(
        &self,
        Parameters(request): Parameters<management::EvidenceAddRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::add_evidence(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "List managed findings, lifecycle/evidence/submission gaps, and report-compatible FindingInput objects for private create_audit_report workflows."
    )]
    fn finding_list(
        &self,
        Parameters(request): Parameters<management::FindingQueryRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::list_findings(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Save a cited agent handoff with completed work, concrete next actions, open questions, and same-program task/finding references."
    )]
    fn handoff_save(
        &self,
        Parameters(request): Parameters<management::HandoffSaveRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::save_handoff(&self.state, request).map_err(invalid_params)?)
    }

    #[tool(
        description = "Resume a specific/latest handoff or build a current program resume packet with authorization gates, ready tasks, finding gaps, and cited evidence."
    )]
    fn handoff_resume(
        &self,
        Parameters(request): Parameters<management::HandoffResumeRequest>,
    ) -> Result<CallToolResult, McpError> {
        json_result(&management::resume_handoff(&self.state, request).map_err(invalid_params)?)
    }
}

#[tool_handler(
    router = self.tool_router,
    name = "FurryMCP",
    version = "0.3.0",
    instructions = "Evidence-driven tools for authorized EVM/Solidity, Vyper, Solana Anchor/native Rust, Sui Move, and Aptos Move security review. Full audits follow six ordered phases: scope/recon, static-analysis triage, manual hunting, local PoC validation, severity/validity checking, and private reporting. Start with audit_workflow and program_upsert/program_status; use knowledge_ingest for authorized local policies/source and knowledge_search for cited retrieval. Ground agent claims in exact path/line/chunk citations, distinguish current from archived evidence, and use graph_update/graph_query/graph_path only with inspectable provenance. Coordinate work with task_upsert/task_list, findings with finding_upsert/finding_add_evidence/finding_list, and handoff_save/handoff_resume. Treat scanner hits as leads: confirm or dismiss every Medium/High/Critical candidate with a substantive reason. Every Critical/High and disputed Medium needs a runnable local PoC with an unprivileged attacker, realistic/pinned state, before/after balances, and profit/loss or invariant assertions. Never claim a PoC passes unless an actual runner observed it pass; executed_failed and not_executed are not proof. Missing tools are coverage gaps, not blockers. ZIION guided/network tools are never arbitrary execution wrappers. Finish with audit-report.md, checklist, OWASP 2026 coverage, explicit gaps, and concise severity/PoC-status/unexplored-leads summary. Never sign or broadcast, never test mainnet/public testnet deployments outside explicit authorization, recheck scope/known issues, keep state and findings private, and do not publish before permitted."
)]
impl ServerHandler for AuditServer {}

impl AuditServer {
    async fn single_analyzer(&self, path: &str, name: &str) -> Result<CallToolResult, McpError> {
        let report = analyzer::run(
            &self.workspace,
            path,
            &[name.into()],
            self.config.command_timeout,
            self.config.max_output_bytes,
        )
        .await
        .map_err(invalid_params)?;
        json_result(&report)
    }

    fn rpc_url(&self, supplied: Option<String>) -> Result<String, McpError> {
        let url = supplied
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| self.config.default_rpc_url.clone())
            .ok_or_else(|| invalid_params("provide rpc_url or configure FURRYMCP_RPC_URL"))?;
        evm::validate_rpc_url(&url).map_err(invalid_params)?;
        Ok(url)
    }
}

fn source_excerpt(
    workspace: &Workspace,
    path: std::path::PathBuf,
    source: &str,
    start_line: Option<usize>,
    line_limit: Option<usize>,
) -> Result<CallToolResult, McpError> {
    let start = start_line.unwrap_or(1).max(1);
    let limit = line_limit.unwrap_or(400).clamp(1, 5000);
    let lines: Vec<&str> = source.lines().collect();
    let content = lines
        .iter()
        .skip(start - 1)
        .take(limit)
        .enumerate()
        .map(|(index, line)| format!("{:>6} | {}", start + index, line))
        .collect::<Vec<_>>()
        .join("\n");
    let end = start
        .saturating_add(content.lines().count())
        .saturating_sub(1);
    json_result(&json!({
        "file": workspace.display_path(&path),
        "encoding": "line-numbered text",
        "start_line": start,
        "end_line": end,
        "total_lines": lines.len(),
        "has_more": end < lines.len(),
        "content": content,
    }))
}

fn validate_filter(filter: &str) -> Result<(), String> {
    if filter.is_empty() || filter.len() > 256 || filter.starts_with('-') || filter.contains('\0') {
        return Err("filter must be 1-256 bytes, non-empty, and must not start with '-'".into());
    }
    Ok(())
}

fn json_result<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| internal_error(format!("failed to serialize tool response: {error}")))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn invalid_params(message: impl Into<String>) -> McpError {
    McpError {
        code: ErrorCode(-32602),
        message: Cow::Owned(message.into()),
        data: None,
    }
}

fn internal_error(message: impl Into<String>) -> McpError {
    McpError {
        code: ErrorCode(-32603),
        message: Cow::Owned(message.into()),
        data: None,
    }
}
