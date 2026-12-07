use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Playbook {
    pub id: &'static str,
    pub title: &'static str,
    pub ecosystems: &'static [&'static str],
    pub owasp: &'static [&'static str],
    pub root_cause: &'static str,
    pub hunt_steps: &'static [&'static str],
    pub invariants: &'static [&'static str],
    pub poc_requirements: &'static [&'static str],
    pub dismiss_or_downgrade_when: &'static [&'static str],
}

#[derive(Debug, Serialize)]
pub struct OwaspCategory {
    pub id: &'static str,
    pub title: &'static str,
    pub coverage_checks: &'static [&'static str],
}

#[derive(Debug, Serialize)]
pub struct WorkflowPhase {
    pub phase: u8,
    pub name: &'static str,
    pub required_actions: &'static [&'static str],
    pub exit_criteria: &'static str,
}

pub fn playbook(id: &str) -> Option<Playbook> {
    let normalized = id.trim().to_ascii_lowercase().replace(['_', ' '], "-");
    playbooks().into_iter().find(|playbook| {
        playbook.id == normalized || aliases(playbook.id).contains(&normalized.as_str())
    })
}

pub fn playbooks() -> Vec<Playbook> {
    vec![
        Playbook {
            id: "reentrancy",
            title: "Single-function, cross-function, cross-contract, and read-only reentrancy",
            ecosystems: &["EVM / Solidity", "EVM / Vyper"],
            owasp: &["SC08:2026", "SC06:2026"],
            root_cause: "An external call transfers control before all relevant state and accounting invariants are established, or an unchecked call changes control flow unexpectedly.",
            hunt_steps: &[
                "Enumerate ETH transfers, token callbacks, hooks, low-level calls, and untrusted integrations; include ERC-721/1155/777 callbacks.",
                "For each call, record state read before the call and state written after it; trace all functions that share that state.",
                "Check cross-function and cross-contract reentrancy even when the obvious entry point has nonReentrant.",
                "For read-only reentrancy, identify prices or account values observed by another contract during an inconsistent intermediate state.",
                "Check the success return and returndata length separately from reentrancy; a guard does not fix an unchecked call.",
            ],
            invariants: &["A callback cannot increase attacker assets or reduce attacker debt.", "Total assets, shares, debt, and reserves remain consistent before and after nested calls.", "Views used for pricing never expose an exploitable intermediate state."],
            poc_requirements: &["Use an unprivileged attacker contract with a callback or fallback.", "Show both outer and inner call traces and before/after balances.", "Assert the invariant violated and the exact attacker profit or protocol loss."],
            dismiss_or_downgrade_when: &["The target is trusted and cannot execute attacker code under any in-scope configuration.", "No value, privilege, debt, price, or liveness impact follows from the nested call.", "A guard reliably protects every affected path and view under the actual runtime."],
        },
        Playbook {
            id: "access-control",
            title: "Authorization, initialization, roles, and privileged state transitions",
            ecosystems: &["EVM / Solidity", "EVM / Vyper", "Solana / Anchor", "Solana / native Rust", "Sui / Move", "Aptos / Move"],
            owasp: &["SC01:2026"],
            root_cause: "A caller, signer, owner, role, or capability is missing, incorrectly derived, confused across domains, or able to exceed its intended authority.",
            hunt_steps: &[
                "Build an authority matrix for every state-changing entry point: expected actor, checked actor, asset/object affected, and impact.",
                "Test initialization, reinitialization, role admin changes, pausing, upgrades, recovery, sweeps, and emergency paths.",
                "Trace tx.origin, meta-transactions, relayers, account abstraction, program signers, and capability transfers for confused-deputy paths.",
                "Verify that ownership checks bind the authority to the exact vault, object, PDA, or configuration being mutated.",
                "Check whether an unprivileged user can become privileged through default roles, uninitialized state, or public object/capability creation.",
            ],
            invariants: &["Only the intended authority can perform each privileged transition.", "Authority over one resource never grants authority over another.", "Initialization and role changes cannot be front-run or repeated unsafely."],
            poc_requirements: &["Call from a fresh unprivileged account and show the operation unexpectedly succeeds.", "Demonstrate the highest realistic impact rather than stopping at unauthorized state mutation.", "Compare with a negative control using the properly authorized account and an explicitly rejected wrong account."],
            dismiss_or_downgrade_when: &["The caller already has documented permission for the exact effect and assets.", "Only a fully trusted admin can exploit a deliberately admin-governed value with no additional trust violation.", "The changed value is cosmetic and cannot affect security, funds, liveness, or other users."],
        },
        Playbook {
            id: "oracle-manipulation",
            title: "Oracle, spot-price, stale-price, and decimal manipulation",
            ecosystems: &["EVM / Solidity", "EVM / Vyper", "Solana / Anchor", "Solana / native Rust", "Sui / Move", "Aptos / Move"],
            owasp: &["SC03:2026", "SC02:2026"],
            root_cause: "The protocol prices assets or risk using manipulable, stale, incorrectly scaled, or insufficiently validated data.",
            hunt_steps: &[
                "Identify every price source, quote/base pair, decimal conversion, inverse price, heartbeat, sequencer check, and fallback.",
                "Distinguish manipulation capital from profit and evaluate single-block, multi-block, donation, and low-liquidity paths.",
                "Test zero, negative, stale, extreme, and inconsistent answers, including L2 sequencer downtime where applicable.",
                "Check whether the same pool or account is both attacker-controlled and the valuation source for the operation.",
                "Verify oracle account/program identity and confidence intervals on Solana and object/type identity on Move.",
            ],
            invariants: &["Temporary attacker-controlled price movement cannot create risk-free value.", "Stale or invalid prices cannot authorize borrowing, liquidation, minting, or settlement.", "Equivalent amounts retain equivalent value across decimal and inverse conversions."],
            poc_requirements: &["Use realistic liquidity, fees, oracle state, block constraints, and pinned fork/local state.", "Separate manipulation cost, flash-loan fee, swap fee, gas, and net profit.", "Assert solvency and account health before and after the attack."],
            dismiss_or_downgrade_when: &["Required manipulation cost reliably exceeds extractable value under realistic state.", "The manipulated value is not consumed by any security-sensitive path.", "Freshness, bounds, identity, and liquidity assumptions prevent the demonstrated scenario."],
        },
        Playbook {
            id: "flash-loan-amplification",
            title: "Flash-loan-amplified economic attacks",
            ecosystems: &["EVM / Solidity", "EVM / Vyper"],
            owasp: &["SC04:2026"],
            root_cause: "Temporary capital amplifies an underlying business-logic, oracle, accounting, governance, or access-control defect; the loan itself is usually not the root cause.",
            hunt_steps: &[
                "Locate state that changes with instantaneous balances, liquidity, votes, reserves, share supply, or collateral.",
                "Identify a root cause first, then calculate how borrowed capital changes its reach and profitability.",
                "Include repayment, premium, swap fees, slippage, interest, gas, and capital left locked after the attack.",
                "Test whether the same issue works with smaller persistent capital or over multiple blocks; this affects classification and feasibility.",
                "Check governance snapshots, reward checkpoints, settlement windows, and same-block restrictions.",
            ],
            invariants: &["No atomic sequence starting and ending with no attacker capital can extract protocol/user value.", "Voting or reward power cannot be acquired and exercised using uncommitted temporary balances.", "Loan repayment and all fees are included in any claimed net profit."],
            poc_requirements: &["Model a real or minimal local lender and repay within the same transaction.", "Use an unprivileged attacker and a complete callback sequence.", "Report gross extraction, every cost, net profit, and affected-party loss."],
            dismiss_or_downgrade_when: &["A flash loan only provides convenience and does not materially change feasibility or impact; classify the underlying defect instead.", "The loan cannot be repaid after costs or depends on impossible liquidity.", "The claimed profit ignores required capital, fees, or stranded positions."],
        },
        Playbook {
            id: "rounding-precision",
            title: "Rounding, precision, decimal scaling, and signed arithmetic",
            ecosystems: &["EVM / Solidity", "EVM / Vyper", "Solana / Anchor", "Solana / native Rust", "Sui / Move", "Aptos / Move"],
            owasp: &["SC07:2026", "SC09:2026", "SC02:2026"],
            root_cause: "Arithmetic rounds in an attacker-favorable direction, loses precision, mixes units, or crosses a cast/overflow boundary with economic impact.",
            hunt_steps: &[
                "Label every value's unit, decimals, sign, scale factor, and rounding direction across deposits, withdrawals, fees, debt, and rewards.",
                "Check multiplication/division order, repeated rounding, dust, virtual offsets, fixed-point helpers, and downcasts.",
                "Test first/last user, tiny and huge amounts, zero denominators, negative values, and alternating operation sequences.",
                "Verify checked arithmetic in Solana Rust and Move abort behavior is handled as intended rather than used as a liveness assumption.",
                "Determine who pays for favorable rounding and whether repetition creates material profit.",
            ],
            invariants: &["Conservation holds within an explicitly bounded rounding tolerance.", "Users cannot repeatedly round value to themselves at protocol or other-user expense.", "Converting units and converting back cannot mint unbacked assets or block settlement unexpectedly."],
            poc_requirements: &["Show the exact arithmetic inputs and expected versus actual integer result.", "Repeat the operation only as often as needed to demonstrate material impact.", "Include before/after balances and an insolvency, theft, or permanent-lock assertion."],
            dismiss_or_downgrade_when: &["Error is bounded to unavoidable dust, favors the protocol, and cannot be amplified into material loss or liveness failure.", "Affected values have no economic or authorization use.", "The code uses a wider intermediate type and checked conversion that rules out the proposed boundary."],
        },
        Playbook {
            id: "erc4626-inflation",
            title: "ERC-4626 first-depositor and share-inflation attacks",
            ecosystems: &["EVM / Solidity", "EVM / Vyper"],
            owasp: &["SC02:2026", "SC07:2026"],
            root_cause: "An attacker manipulates assets-per-share through direct asset donation or tiny supply so later depositors lose value through rounding.",
            hunt_steps: &[
                "Review totalAssets for balanceOf dependence and previewDeposit/previewMint/convertToShares rounding.",
                "Simulate empty vault, attacker seed deposit, direct donation, victim deposit, and attacker redemption.",
                "Check virtual shares/assets, decimals offset, minimum initial liquidity, dead shares, and donation-resistant accounting.",
                "Test both deposit and mint paths, fee-on-transfer/rebasing tokens, and harvest/donation sequences.",
                "Quantify victim loss after gas and attacker seed capital; do not call every empty vault exploitable.",
            ],
            invariants: &["No depositor can force a later depositor's shares to zero while retaining redeemable value.", "Direct transfers alone cannot change other users' entitled assets unexpectedly.", "Preview and execution results agree within documented rounding bounds."],
            poc_requirements: &["Use separate attacker and victim accounts with an ordinary ERC-20 asset.", "Print seed, donation, victim assets, shares, redemption, fees, and net profit.", "Assert the victim's realized loss and attacker's profit or explain why the test remains a non-profitable lead."],
            dismiss_or_downgrade_when: &["Virtual liquidity/dead shares make the attack uneconomic under realistic deposits.", "Vault accounting is independent of direct token balance and all rounding directions are safe.", "The only victim is the attacker or loss is below program materiality without a repeatable amplification path."],
        },
        Playbook {
            id: "signature-replay",
            title: "Signature replay, malleability, encoding ambiguity, and wrong-signer acceptance",
            ecosystems: &["EVM / Solidity", "EVM / Vyper", "Solana / Anchor", "Solana / native Rust", "Sui / Move", "Aptos / Move"],
            owasp: &["SC05:2026", "SC01:2026"],
            root_cause: "A signed authorization is accepted outside its intended chain, contract, function, account, nonce, deadline, or message domain, or the recovered signer is not validated.",
            hunt_steps: &[
                "Reconstruct the exact signed bytes and verify domain separator, chain ID, verifying contract/program, action, and resource identifiers.",
                "Check nonce consumption before external calls, deadline semantics, cancellation, and cross-function/cross-account replay.",
                "Reject ecrecover zero address and unintended malleability; check EIP-712 dynamic struct encoding and packed hashing collisions.",
                "For Solana and Move, verify that the transaction/object signer is the authority for the exact account or object, not merely any signer.",
                "Test legitimate signature front-running, permit failure behavior, relayers, and contract-wallet signatures separately.",
            ],
            invariants: &["One authorization produces at most one intended effect in one domain.", "Changing chain, contract, function, account, nonce, or resource invalidates the signature.", "No invalid or zero signer can authorize a state transition."],
            poc_requirements: &["Generate a signature from an unprivileged or intended signer and replay it in the unintended domain.", "Assert duplicate or misdirected asset/authority effects and show the signed message fields.", "Include negative controls for altered chain ID, nonce, account, and verifier."],
            dismiss_or_downgrade_when: &["Replay has no additional effect because of independent nonce, state, or balance constraints.", "The message explicitly authorizes the demonstrated cross-domain behavior.", "Only the signer can replay their own authorization with no harm to another party or invariant."],
        },
        Playbook {
            id: "proxy-upgrade",
            title: "Proxy, implementation, storage-layout, and upgrade authorization defects",
            ecosystems: &["EVM / Solidity", "EVM / Vyper"],
            owasp: &["SC10:2026", "SC01:2026"],
            root_cause: "Upgrade authority, initialization, delegate execution, storage compatibility, or selector routing fails and permits unauthorized code/state changes or bricking.",
            hunt_steps: &[
                "Identify proxy standard and read EIP-1967 implementation/admin/beacon slots at the exact in-scope deployment/block.",
                "Check initializer/reinitializer protection on proxy and implementation, including constructor and disabled-initializer behavior.",
                "Compare old/new implementation layouts, inherited contracts, gaps, immutable/constants assumptions, and migration functions.",
                "Review delegatecall targets, function-selector clashes, upgrade authorization, timelocks, rollback, and admin separation.",
                "Test state and critical invariants through the proxy before and after an upgrade in a local fork.",
            ],
            invariants: &["Only the intended governance can change executable code and only after intended delays.", "Upgrades preserve storage meaning, assets, roles, and accounting.", "No unprivileged caller can initialize, reinitialize, destroy, or seize implementation/proxy authority."],
            poc_requirements: &["Use the real proxy plus local implementation contracts at pinned state.", "Demonstrate unauthorized upgrade, takeover, corrupted critical state, or permanent loss/liveness impact.", "Show pre/post code address, storage values, caller, and funds without sending any public-network transaction."],
            dismiss_or_downgrade_when: &["Only already-trusted upgrade governance can choose an implementation and no additional trust assumption is violated.", "A layout concern has no overlapping live slots or reachable security impact.", "The code is not used behind a proxy and cannot be initialized in a security-relevant way."],
        },
        Playbook {
            id: "solana-signer-owner",
            title: "Missing Solana signer, owner, discriminator, and authority checks",
            ecosystems: &["Solana / Anchor", "Solana / native Rust"],
            owasp: &["SC01:2026", "SC05:2026"],
            root_cause: "An instruction trusts an account or signer without binding it to the intended authority, program, data type, and resource.",
            hunt_steps: &[
                "Create a per-account table: expected address/PDA, owner program, signer/writable status, discriminator, data relation, and actual checks.",
                "For native programs, inspect every next_account_info result and never infer safety from account order alone.",
                "For Anchor, review UncheckedAccount/AccountInfo, manual deserialize, has_one, constraint, owner, seeds, and token mint/authority checks.",
                "Check duplicate mutable accounts, account substitution, fake token accounts/mints, sysvar substitution, and program ID validation for CPIs.",
                "Test authority changes, closing/reinitialization, lamport mutation, and signed PDA CPI authority scopes.",
            ],
            invariants: &["Every privileged instruction requires the exact authorized signer or valid PDA authority.", "Every deserialized account is owned by the expected program and bound to the intended resource.", "An attacker cannot substitute a lookalike account, mint, program, or sysvar."],
            poc_requirements: &["Run against solana-test-validator/local Anchor test with an unprivileged keypair.", "Substitute or omit the vulnerable account/signature and show unauthorized success plus balance/state impact.", "Include a negative control proving the corrected account relationship is otherwise accepted."],
            dismiss_or_downgrade_when: &["The runtime plus explicit constraints guarantee the exact required owner, signer, type, and relation.", "The substituted account cannot influence security-sensitive state or assets.", "The affected account is attacker-owned only and no protocol/user invariant depends on it."],
        },
        Playbook {
            id: "solana-pda-account-confusion",
            title: "PDA seeds/bump errors and Solana account-type or identity confusion",
            ecosystems: &["Solana / Anchor", "Solana / native Rust"],
            owasp: &["SC01:2026", "SC05:2026", "SC02:2026"],
            root_cause: "A PDA or account is accepted without canonical seeds, bump, program identity, type, or relationship checks, allowing one resource to impersonate another.",
            hunt_steps: &[
                "Derive expected PDAs independently from documented seeds and program ID; verify canonical bump and seed types/order.",
                "Check whether seeds include all required vault, market, user, mint, or epoch identifiers and avoid ambiguous concatenation.",
                "Verify discriminator and data length before deserialization, especially zero-copy, manual, and remaining accounts.",
                "Trace cross-program invocations for confused program IDs, duplicated accounts, arbitrary CPI targets, and signer seed reuse.",
                "Look for authority PDAs shared across domains where signing for one action can authorize another.",
            ],
            invariants: &["A unique canonical account identifies each logical resource.", "No attacker-chosen account can satisfy the same PDA/type relationship for a different resource.", "A PDA signature authorizes only the intended program, instruction, accounts, and seeds."],
            poc_requirements: &["Create a lookalike or cross-resource account locally and pass it to the vulnerable instruction.", "Demonstrate theft, unauthorized state mutation, or durable denial of service rather than only deserialization success.", "Print expected and supplied addresses, owners, seeds, and resulting balances/state."],
            dismiss_or_downgrade_when: &["Canonical derivation and account relationships are fully constrained and attacker substitution fails.", "Type confusion affects only data never read or used by a privileged path.", "The cross-domain PDA authority cannot sign for a harmful CPI or asset flow."],
        },
        Playbook {
            id: "move-object-capability",
            title: "Move object ownership, capability, dynamic-field, and shared-object defects",
            ecosystems: &["Sui / Move", "Aptos / Move"],
            owasp: &["SC01:2026", "SC02:2026", "SC05:2026"],
            root_cause: "Object identity/ownership or a capability is not bound to the authorized operation, allowing unintended mutation, transfer, withdrawal, or resource access.",
            hunt_steps: &[
                "Inventory owned/shared objects, capabilities, resources, UID/ID checks, creation functions, transfers, and entry-function arguments.",
                "Verify capabilities are non-forgeable, created only in intended initialization, stored safely, and checked against the exact object/domain.",
                "On Sui, review public_transfer versus transfer, shared-object versioning, receiving objects, dynamic fields, and transaction-context assumptions.",
                "On Aptos, review signer address, exists/borrow_global/move_from checks, resource account capabilities, and object refs (Extend/Transfer/Delete/Derive).",
                "Check type confusion, generic coin types, object wrapping/unwrapping, hot-potato enforcement, and capability leakage through return values.",
            ],
            invariants: &["Only the owner or exact authorized capability can mutate, transfer, or extract value from an object/resource.", "A capability for one domain cannot authorize another object or coin type.", "Every hot potato is consumed and every shared/owned object remains recoverable as designed."],
            poc_requirements: &["Use sui move test or aptos move test with distinct attacker and authorized signers/objects.", "Construct the wrong object/capability or missing signer scenario and assert unauthorized value or authority impact.", "Include a negative control and avoid tests that merely demonstrate an expected Move abort unrelated to the root cause."],
            dismiss_or_downgrade_when: &["Move type/ability rules and explicit ID/signer checks make the proposed forgery or substitution impossible.", "Only an explicitly trusted object owner can exercise the documented behavior.", "The unexpected transfer/mutation has no effect on assets, authority, availability, or other users."],
        },
    ]
}

pub fn owasp_top_10_2026() -> Vec<OwaspCategory> {
    vec![
        OwaspCategory {
            id: "SC01:2026",
            title: "Access Control Vulnerabilities",
            coverage_checks: &[
                "Authority matrix completed",
                "Initialization and role administration tested",
                "Signer/owner/capability/resource binding tested",
            ],
        },
        OwaspCategory {
            id: "SC02:2026",
            title: "Business Logic Vulnerabilities",
            coverage_checks: &[
                "Protocol-specific economic invariants stated",
                "Multi-step actor sequences tested",
                "Emergency, settlement, and lifecycle transitions reviewed",
            ],
        },
        OwaspCategory {
            id: "SC03:2026",
            title: "Price Oracle Manipulation",
            coverage_checks: &[
                "Oracle identity/freshness/scaling checked",
                "Manipulation cost and liquidity modeled",
                "Stale and extreme values tested",
            ],
        },
        OwaspCategory {
            id: "SC04:2026",
            title: "Flash Loan–Facilitated Attacks",
            coverage_checks: &[
                "Underlying root cause identified",
                "Atomic amplification and repayment tested",
                "All fees and net profit calculated",
            ],
        },
        OwaspCategory {
            id: "SC05:2026",
            title: "Lack of Input Validation",
            coverage_checks: &[
                "Addresses/accounts/types/amounts validated",
                "Signature domain and encoding reviewed",
                "Cross-program and cross-domain inputs tested",
            ],
        },
        OwaspCategory {
            id: "SC06:2026",
            title: "Unchecked External Calls",
            coverage_checks: &[
                "Call success and returndata checked",
                "CPI/program/account identity checked",
                "Unexpected callback and dependency behavior tested",
            ],
        },
        OwaspCategory {
            id: "SC07:2026",
            title: "Arithmetic Errors",
            coverage_checks: &[
                "Units and rounding directions labeled",
                "Precision and dust sequences tested",
                "Conservation and solvency invariants executed",
            ],
        },
        OwaspCategory {
            id: "SC08:2026",
            title: "Reentrancy Attacks",
            coverage_checks: &[
                "Control-transfer graph built",
                "Cross-function/read-only variants checked",
                "Nested-call PoC or negative control recorded",
            ],
        },
        OwaspCategory {
            id: "SC09:2026",
            title: "Integer Overflow and Underflow",
            coverage_checks: &[
                "Boundary and cast analysis completed",
                "Checked arithmetic and abort semantics tested",
                "Economic or liveness impact evaluated",
            ],
        },
        OwaspCategory {
            id: "SC10:2026",
            title: "Proxy & Upgradeability Vulnerabilities",
            coverage_checks: &[
                "Proxy/implementation authority inspected",
                "Storage layout and initialization compared",
                "Local upgrade regression test performed",
            ],
        },
    ]
}

pub fn workflow() -> Vec<WorkflowPhase> {
    vec![
        WorkflowPhase { phase: 1, name: "Scope and recon", required_actions: &["Record authorization, program/contest URL, exact commit/deployments, assets, chains, scope, exclusions, and known issues.", "Run recon and map entry points, privileged roles, assets, accounts/objects, external calls, trust boundaries, and protocol invariants.", "Read previous audits and acknowledged issues; do not invest in ineligible duplicates."], exit_criteria: "Scope is explicit, invariants are written, and unexplored files/components are listed." },
        WorkflowPhase { phase: 2, name: "Static-analysis triage", required_actions: &["Run installed Slither, Aderyn, and Mythril as appropriate; missing tools never block manual review.", "Normalize candidates and confirm or dismiss every Medium/High hit with a one-line evidence-based reason.", "Promote only root causes with a reachable security impact; group duplicates."], exit_criteria: "Triage table has no unreviewed Medium/High scanner hit and all confirmed findings have owners for manual validation." },
        WorkflowPhase { phase: 3, name: "Manual hunting", required_actions: &["Apply relevant vulnerability playbooks and protocol-specific reasoning instead of relying on lint rules.", "Trace complete attack sequences across contracts, instructions, objects, and integrations.", "Record negative results, assumptions, promising unexplored leads, and OWASP/SCWE-oriented coverage."], exit_criteria: "Each candidate has root cause, preconditions, reachable path, impact hypothesis, and a validation plan." },
        WorkflowPhase { phase: 4, name: "PoC validation", required_actions: &["Create one runnable PoC for every Critical/High finding and disputed Medium; use Foundry, Anchor, Sui, or Aptos local tests.", "Use realistic or pinned-fork state, unprivileged attackers, before/after balances, and profit/loss or invariant assertions.", "Execute where tools are available; otherwise mark not_executed, explain why, and provide the exact command. Never broadcast to mainnet or public testnet."], exit_criteria: "Every claimed executed PoC was actually run and observed passing; scaffolds and failing tests are labeled honestly." },
        WorkflowPhase { phase: 5, name: "Severity and validity checking", required_actions: &["Recheck scope, known issues, reachability, required privileges, external assumptions, likelihood, and concrete loss/liveness impact.", "Downgrade speculative or admin-only issues and remove duplicates/ineligible findings.", "Use the current program's severity definitions and submission rules; platform templates do not override them."], exit_criteria: "Each finding has a defensible severity rationale and a clear validity statement." },
        WorkflowPhase { phase: 6, name: "Reporting", required_actions: &["Write private platform-ready findings with minimal reproduction, affected code, impact, PoC evidence/status, recommendation, and optional fix diff.", "Generate audit-report.md, PoCs under poc/ or test/poc/, running checklist, OWASP coverage, and explicit coverage gaps.", "Return a concise chat summary: severity, one-line finding, actual PoC execution status, and promising unexplored leads. Do not publish before authorization."], exit_criteria: "Report claims match executed evidence, gaps are visible, and deliverables are ready for the program's private submission process." },
    ]
}

pub fn review_triggers() -> &'static [&'static str] {
    &[
        "full audit",
        "bug bounty",
        "Immunefi",
        "Sherlock",
        "Cantina",
        "HackenProof",
        "Code4rena-style report",
        "Ethernaut",
        "Damn Vulnerable DeFi",
        "is this safe?",
        "exploit PoC",
        "fork test",
        "OWASP",
        "SCWE",
        "reentrancy review",
        "Anchor account validation",
        "Move capability review",
    ]
}

fn aliases(id: &str) -> &'static [&'static str] {
    match id {
        "oracle-manipulation" => &["oracle", "price-manipulation", "price-oracle"],
        "flash-loan-amplification" => &["flash-loan", "flash-loans"],
        "rounding-precision" => &["rounding", "precision", "arithmetic"],
        "erc4626-inflation" => &["erc4626", "vault-inflation", "share-inflation"],
        "signature-replay" => &["signatures", "replay"],
        "proxy-upgrade" => &["proxy", "upgradeability", "upgrades"],
        "solana-signer-owner" => &["missing-signer", "owner-check", "signer-check"],
        "solana-pda-account-confusion" => &["pda", "account-confusion"],
        "move-object-capability" => &["move-object", "capability", "move-capability"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owasp_2026_ids_are_not_the_older_mapping() {
        let categories = owasp_top_10_2026();
        assert_eq!(categories.len(), 10);
        assert_eq!(categories[7].id, "SC08:2026");
        assert_eq!(categories[7].title, "Reentrancy Attacks");
        assert_eq!(categories[3].title, "Flash Loan–Facilitated Attacks");
        assert_eq!(
            categories[9].title,
            "Proxy & Upgradeability Vulnerabilities"
        );
    }

    #[test]
    fn all_requested_playbooks_resolve() {
        for id in [
            "reentrancy",
            "access-control",
            "oracle",
            "flash-loan",
            "rounding",
            "erc4626",
            "signature-replay",
            "proxy",
            "missing-signer",
            "pda",
            "move-capability",
        ] {
            assert!(playbook(id).is_some(), "missing {id}");
        }
    }

    #[test]
    fn workflow_has_six_ordered_phases() {
        let phases = workflow();
        assert_eq!(phases.len(), 6);
        assert!(phases
            .iter()
            .enumerate()
            .all(|(index, phase)| phase.phase as usize == index + 1));
    }
}
