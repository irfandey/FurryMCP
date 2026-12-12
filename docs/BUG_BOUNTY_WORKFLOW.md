# Authorized six-phase bug-bounty and audit-contest workflow

This workflow is designed for Immunefi, Sherlock, Cantina, HackenProof, and Code4rena-style legacy formatting. Always use the exact current program/contest rules. For CTFs such as Ethernaut or Damn Vulnerable DeFi, use the same local proof discipline without inventing bounty eligibility claims.

## Phase 1 — Scope and recon

1. Record authorization, program URL, policy version/date, exact source commit, chains, deployments/accounts/objects, in-scope impacts, exclusions, prohibited techniques, and safe-harbor conditions.
2. Read previous audits, known issues, acknowledged design decisions, and duplicate guidance before hunting.
3. Pin compiler/framework/dependencies and relevant deployment/fork block. Use dedicated read-only RPC credentials with no wallet privileges.
4. Run:

   ```text
   workspace_status → recon → list_source_files/read_source → solidity_outline where relevant
   ```

5. Map external/public entry points, privileged roles/signers/capabilities, asset flows, account/object relationships, external calls/CPIs, oracles, signatures, proxies, and trust boundaries.
6. Write protocol-specific invariants before choosing vulnerability classes.
7. Save `recon.md` when a durable artifact is useful and list files/components not reviewed.

**Exit criteria:** scope is explicit, invariants are written, and coverage gaps are visible. A public deployment or a mainnet fork alone does not grant authorization.

## Phase 2 — Static-analysis triage

1. Run `solidity_scan` for quick Solidity leads.
2. Run `static_analysis` with Slither, Aderyn (existing historical installation only), and Mythril as appropriate.
3. Missing tools, compilation errors, timeouts, unsupported Vyper/Solana/Move paths, and zero hits are recorded as coverage information—not safety conclusions.
4. Normalize and deduplicate by root cause. Do not paste raw scanner output into a submission.
5. Use `triage_findings` to confirm or dismiss every Medium/High/Critical candidate with a one-line evidence-based reason.
6. Save `triage.md` and send confirmed candidates to manual validation.

**Exit criteria:** no unreviewed Medium/High/Critical scanner hit remains, and each confirmed candidate has a validation plan.

## Phase 3 — Manual hunting

1. Call `vulnerability_playbook` for each relevant class:

   - Reentrancy and unchecked calls.
   - Access control, initialization, signer/owner checks.
   - Oracle/price manipulation.
   - Flash-loan amplification tied to a root cause.
   - Rounding, precision, overflow/underflow.
   - ERC-4626 inflation.
   - Signature replay/domain/encoding.
   - Proxy/storage/upgrade bugs.
   - Solana PDA/account/program confusion.
   - Sui/Aptos object/resource/capability bugs.

2. Trace complete multi-actor and multi-step sequences instead of reviewing functions in isolation.
3. Test protocol-specific invariants, realistic preconditions, economics, trust assumptions, and negative controls.
4. Use `audit_checklist` and `owasp_coverage` as a running record. Add verified SCWE references only when needed.
5. Record dismissed hypotheses and promising unexplored leads.

**Exit criteria:** each candidate has root cause, reachable path, preconditions, concrete impact hypothesis, and PoC plan.

## Phase 4 — Local PoC validation

1. Call `scaffold_poc` once per High/Critical and disputed Medium.
2. Adapt the deliberately failing file to the actual target. Use realistic local state or pinned-fork state and an unprivileged attacker.
3. Snapshot before/after balances and assert profit/loss, insolvency, unauthorized authority/state, or the broken invariant.
4. Run through `run_poc` or `foundry_test` and preserve actual output.
5. If tooling is missing, keep the file, provide installation/recovery and exact run command, mark `not_executed`, and continue manual work. Never claim it passed.

Allowed validation models:

- Foundry local tests, `forge test --fork-url`, and Anvil local forks.
- Anchor localnet and `solana-test-validator --clone` with local validator.
- Sui/Aptos Move unit tests and localnets for integration work.

Never send exploit transactions to mainnet or a public testnet deployment not explicitly authorized by the program. `run_poc` does not provide a broadcast option and rejects nonlocal Anchor providers.

**Exit criteria:** every `executed` claim corresponds to an observed passing meaningful test; scaffolds/failures are labeled honestly.

## Phase 5 — Severity and validity checking

1. Recheck exact scope, known issues, duplicates, prohibited methods, and third-party exclusions.
2. Call `assess_severity` for a conservative starting point and evidence-confidence review.
3. Explain concrete loss/liveness/authority impact, likelihood, required privileges, capital, timing, victim cooperation, oracle/liquidity assumptions, and existing controls.
4. Separate gross extraction from all costs and net profit.
5. Downgrade admin-only/documented behavior, speculative preconditions, bounded dust, and unproven impact. Remove ineligible items.
6. Apply the current platform/program definitions rather than scanner severity or a generic template.

**Exit criteria:** every finding has defensible severity rationale and an explicit validity statement.

## Phase 6 — Reporting

1. Call `create_audit_report` with findings, triage Markdown, checklist statuses, PoC evidence, coverage gaps, and unexplored leads.
2. Default output is `audit-report.md`; PoCs live under `test/poc/`, `tests/poc/`, Move `tests/`, or `poc/` as appropriate.
3. Review automatic OWASP 2026 coverage gaps. Do not silently mark unreviewed categories as safe.
4. Return a concise chat summary:

   ```text
   [High] F-001: one-line finding — PoC: executed/not_executed.
   [Medium] F-002: one-line finding — PoC: executed/not_executed.
   Promising unexplored leads: ...
   ```

5. Submit privately through the program's authorized channel. Include minimal evidence, redact secrets, and do not publish before permitted.
6. After a fix, rerun the original PoC (now expected to reject/fail the exploit), adjacent invariants, and negative controls.

## Quick questions and CTFs

A question such as “is this `ecrecover` check safe?” can be answered directly without six phases. State the relevant unchecked domain/nonce/signature/account assumptions. Ethernaut, Damn Vulnerable DeFi, exploit-PoC, fork-test, OWASP, and SCWE prompts should trigger the relevant playbooks and local proof tools without inventing bounty authorization.

## Disclosure-only situations

If a user targets a contract they do not own without a program or clear authorization, limit work to source/read-only review and a private coordinated-disclosure report. Do not produce mainnet attack scripts or execute adversarial public-network transactions.
