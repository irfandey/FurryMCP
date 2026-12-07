# Severity, validity, and private reporting

The goal is a small set of defensible findings with executable evidence. Platform templates never override the exact program/contest rules.

## Validity gate before severity

Answer each item and keep a link/screenshot/reference to the rule version reviewed:

- [ ] Target, chain, contract/program/object, commit/deployment, and impact are explicitly in scope.
- [ ] Testing method is authorized; no prohibited public-network transaction, social engineering, or service disruption occurred.
- [ ] Previous audits, known issues, acknowledged behavior, and duplicates were checked.
- [ ] Root cause is in the target, not solely a third-party/integration issue excluded by the program.
- [ ] Required privileges do not already authorize the demonstrated effect.
- [ ] Preconditions are realistic and clearly stated.
- [ ] Impact affects protocol/user assets, solvency, authority, or liveness—not only code quality.
- [ ] PoC is local and reproducible; status matches actual execution.
- [ ] Report will be submitted privately and not published before permission.

Out-of-scope and known issues are not Critical/High submissions. Use an authorized coordinated-disclosure channel instead where appropriate.

## Conservative severity reasoning

Start from concrete impact, then evaluate likelihood and constraints:

| Starting point | Typical evidence, subject to program rules |
|---|---|
| Critical candidate | Unprivileged, reliable, direct irreversible protocol/user loss; takeover, insolvency, or permanent catastrophic freeze with broad impact |
| High candidate | Direct material protocol/user loss, unauthorized asset/authority control, permanent freeze, or serious insolvency with meaningful constraints |
| Medium candidate | Bounded loss, temporary liveness/griefing, difficult but real exploitation, or impact requiring notable external conditions |
| Low | Limited security impact with substantial constraints and no path to material loss/liveness failure |
| Informational | Hardening, best practice, or quality issue without demonstrated security impact |

This is not a universal platform taxonomy. `assess_severity` returns a starting point plus evidence confidence, not a verdict.

### Downgrade or remove when

- Only a trusted admin can perform the action and no additional trust assumption is violated.
- Required liquidity, timing, oracle state, or victim behavior is unrealistic.
- Gross “profit” ignores loan repayment, fees, gas, swap costs, or stranded positions.
- Unauthorized state mutation has no asset, authority, solvency, or liveness consequence.
- The issue is a duplicate, acknowledged design choice, known audit issue, or out of scope.
- The PoC is an unexecuted scaffold or passes without asserting the claimed impact.
- A scanner hit cannot be traced to a reachable root cause.

An unexecuted PoC does not automatically erase a code-supported issue, but evidence confidence is provisional and the report must say so prominently.

## Platform guidance

### Immunefi

Use the specific program/Boost page for assets, impacts, severity, PoC requirements, safe-testing rules, KYC, and private submission. Do not assume every program uses the same reward or severity formula. Map the finding to an accepted impact and include minimal reproducible evidence.

### Sherlock

Use the exact contest README and current judging, scope, known-issue, duplication, escalation, and PoC rules. Include root cause, attack path, impact, affected code, and a self-contained local test where required. Template formatting cannot determine contest validity.

### Cantina

Use the exact competition's scope, severity, judging, duplication, submission, and PoC rules. Keep the report private in the competition workflow and make reproduction self-contained.

### HackenProof

Use the specific program policy, in-scope assets, severity taxonomy, testing restrictions, and private submission requirements. Distinguish contract impact from excluded third-party or infrastructure behavior.

### Code4rena-style legacy format

`code4rena_legacy` is only a formatting compatibility option. It does not assert an active venue, open contest, or current rules. Confirm the actual submission destination before using the format.

### Generic coordinated disclosure

When there is no bug-bounty/contest authorization, do not create mainnet attack scripts or test a deployment adversarially. Provide a private disclosure report to the project with safe local reproduction and contact information.

## Finding structure

Each finding in `create_audit_report` includes:

1. ID, title, severity, affected location.
2. Root cause and concrete impact.
3. Preconditions and assumptions.
4. Affected code and official OWASP 2026 IDs; optional verified SCWE notes.
5. Minimal local reproduction steps.
6. PoC path, exact command, status, observed result, and profit/loss accounting.
7. Severity rationale and program-specific validity statement.
8. Practical recommendation and optional fix diff.
9. References that support the design/root cause without leaking sensitive information.

## Full-audit deliverables

- `audit-report.md` (default; no overwrite).
- `recon.md` and `triage.md` when output paths are requested.
- One PoC per High/Critical and disputed Medium under `test/poc/`, `tests/poc/`, or Move `tests/`; generic artifacts may use `poc/`.
- Running checklist and explicit coverage gaps in the report.
- Concise chat summary: `[severity] ID: one-line finding — PoC: executed/not_executed/not_required`, followed by promising unexplored leads.

Do not bury unexecuted PoCs, analyzer timeouts, unreviewed files, or untested categories in an appendix: surface them in the summary and coverage section.
