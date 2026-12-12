# DeFi attack-vector reference

The objective is a valid, high-impact, provable root cause—not a long lint list. Flash loans and MEV are often amplifiers; identify the underlying business-logic, oracle, arithmetic, or authorization defect.

## Oracle and price manipulation — SC03

Map each price's source, base/quote, decimals, heartbeat, confidence, fallback, and consumer. Test stale/zero/negative/extreme values and L2 sequencer conditions where applicable. For spot-price manipulation, model:

1. Realistic pool liquidity and attacker capital.
2. Swap fees, slippage, loan premium, interest, and gas.
3. The exact state consumed for borrow/mint/liquidate/settle.
4. Repayment and any stranded position.
5. Net attacker profit and protocol/user loss.

A price moving on-chain is not sufficient; prove a security-sensitive consumer acts on it.

## Flash-loan amplification — SC04

Start with a root-cause hypothesis, then ask whether temporary capital changes feasibility or impact. Review instant balances, governance votes, rewards, reserve/share ratios, collateral, and settlement. Repay the loan in the PoC and account for every cost. If the same attack works with ordinary capital, classify the underlying defect rather than overemphasizing the loan.

## ERC-4626 inflation — SC02 / SC07

Trace `totalAssets`, conversions, previews, and rounding. Test both deposit and mint paths with separate attacker and victim accounts:

```text
attacker seeds empty vault
attacker donates assets directly (if totalAssets uses balanceOf)
victim deposits or mints
attacker redeems
compare victim loss, attacker capital, fees, and net profit
```

Check virtual assets/shares, decimal offsets, dead shares, minimum liquidity, rebasing/fee tokens, and donation-resistant accounting. Do not report an uneconomic theoretical inflation attack as High.

## Rounding and precision — SC07 / SC09

Document expected rounding beneficiary for every division. Try tiny repeated operations, alternating deposit/withdraw, borrow/repay, mint/redeem, and reward claims. Show who pays for favorable rounding and whether repetition makes loss material. A one-wei difference with no amplification is normally not a bounty finding.

## Reentrancy — SC08

Construct a call graph and state dependency graph. Include single-function, cross-function, cross-contract, and read-only variants. Show nested call order, intermediate state, and value conservation failure. Check the external-call return independently; reentrancy and unchecked calls can share a site but have different root causes.

## Business logic and lifecycle — SC02

Write protocol invariants before reading individual functions:

- Assets cannot be created without backing.
- Debt cannot be removed without repayment or valid liquidation.
- Rewards cannot exceed the intended emission/claim entitlement.
- Settlement cannot favor an actor who supplies inconsistent inputs.
- Emergency actions preserve user exit and accounting where designed.

Explore multi-actor, multi-block, and multi-transaction sequences: initialize, deposit, donate, borrow, liquidate, settle, pause, upgrade, recover. A single-function test often misses the real exploit.

## Liquidity, MEV, and incentives

Check sandwiching, front-running, back-running, liquidation incentives, keeper/solver rewards, slippage, deadlines, minimum output, and transaction-order dependence. Distinguish:

- Expected market behavior documented by the protocol.
- An attacker extracting value by violating an internal invariant.
- Griefing where cost to attacker and harm to victim determine severity.
- Theoretical MEV with no feasible bundle or consumer.

## Governance and configuration

Test flash-acquired votes, snapshot timing, quorum/threshold edge cases, proposal execution authorization, timelock bypass, dangerous parameter combinations, and emergency powers. Do not label documented governance control a vulnerability unless it exceeds stated trust assumptions or creates an undisclosed risk.

## Bridges and cross-chain messaging

Verify source domain, sender, message ID, replay, finality/reorg assumptions, timeout/refund, ordering, decimals, and address mapping. Test forged, duplicated, delayed, and out-of-order messages on local harnesses. Never replay messages against public deployments.

## PoC economics checklist

Every economic finding should report:

| Item | Required evidence |
|---|---|
| Initial attacker capital | Amount and source; distinguish flash liquidity |
| Gross extraction | Assets received before costs |
| Costs | Loan repayment/premium, swaps, interest, gas, protocol fees |
| Net profit | Final attacker assets minus initial assets and all costs |
| Victim/protocol loss | Whose balance or solvency changed and by how much |
| Preconditions | Liquidity, oracle state, block, roles, victim actions |
| Reproducibility | Commit, pinned block/local snapshot, command, observed output |

If net profit is negative, impact is capped by a trusted role, or the sequence cannot repay, downgrade or dismiss rather than forcing a High/Critical narrative.
