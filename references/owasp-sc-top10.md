# OWASP Smart Contract Top 10 2026 coverage

FurryMCP uses the **2026** identifiers below. Do not substitute the older 2025 numbering: in 2026, reentrancy is **SC08**, flash-loan-facilitated attacks are **SC04**, and proxy/upgradeability vulnerabilities are **SC10**.

Official reference: <https://owasp.org/www-project-smart-contract-top-10/>

| ID | Category | Required review evidence | Common FurryMCP playbooks |
|---|---|---|---|
| SC01:2026 | Access Control Vulnerabilities | Authority matrix; initialization/role tests; signer/owner/capability/resource binding | `access-control`, `solana-signer-owner`, `move-object-capability` |
| SC02:2026 | Business Logic Vulnerabilities | Protocol invariants; multi-actor/lifecycle sequences; emergency/settlement review | `erc4626-inflation`, `flash-loan-amplification`, economic review |
| SC03:2026 | Price Oracle Manipulation | Oracle identity/freshness/scaling; realistic manipulation economics; stale/extreme inputs | `oracle-manipulation` |
| SC04:2026 | Flash Loan–Facilitated Attacks | Underlying root cause; atomic amplification/repayment; complete net-profit calculation | `flash-loan-amplification` |
| SC05:2026 | Lack of Input Validation | Addresses/accounts/types/amounts; signature domain/encoding; cross-program/domain inputs | `signature-replay`, `solana-pda-account-confusion` |
| SC06:2026 | Unchecked External Calls | Return/returndata checks; callback behavior; CPI program/account identity | `reentrancy`, `solana-signer-owner` |
| SC07:2026 | Arithmetic Errors | Units/rounding labels; precision/dust sequences; conservation and solvency | `rounding-precision`, `erc4626-inflation` |
| SC08:2026 | Reentrancy Attacks | Control-transfer/state graph; cross-function/read-only review; nested-call proof or negative control | `reentrancy` |
| SC09:2026 | Integer Overflow and Underflow | Boundary/cast analysis; checked arithmetic/abort behavior; economic/liveness impact | `rounding-precision` |
| SC10:2026 | Proxy & Upgradeability Vulnerabilities | Proxy/implementation authority; storage/init comparison; local upgrade regression | `proxy-upgrade` |

## Coverage is evidence, not a checkbox

Use the `owasp_coverage` tool with a `reviewed_ids` list and an `evidence` note for every reviewed category. An ID without evidence is returned as `gap`. In `create_audit_report`, a category needs either:

- A confirmed finding carrying that OWASP ID, or
- A checklist entry whose category or notes contains that ID with concrete review evidence.

Otherwise, FurryMCP automatically emits a coverage gap. This prevents “no finding” from being misrepresented as “reviewed and safe.”

Example tool input:

```json
{
  "reviewed_ids": ["SC08:2026"],
  "evidence": [
    "SC08:2026 = Traced all ETH/token callbacks; local nested-withdrawal PoC passed at test/poc/f_003.t.sol"
  ]
}
```

## Flash-loan classification

SC04 is usually an **amplifier**, not the root cause. Also map the underlying issue, such as SC02 business logic, SC03 oracle manipulation, SC07 arithmetic, or SC01 access control. If the loan merely supplies convenience capital, explain that rather than inflating the finding with a flash-loan label.

## SCWE cross-reference

When a program or reviewer requests Smart Contract Weakness Enumeration references, record verified IDs or notes in `FindingInput.scwe`. FurryMCP deliberately does not invent automatic SCWE mappings from keywords. A scanner's SWC ID is also not automatically an SCWE or OWASP mapping; preserve it separately as source evidence.

## Triggers

“OWASP,” “SCWE,” “Ethernaut,” “Damn Vulnerable DeFi,” “fork test,” “exploit PoC,” and “is this safe?” invoke the relevant review tools. CTF solutions still use local proof and the same honest execution rules, but do not need a bug-bounty eligibility section unless they are being adapted into a real report.
