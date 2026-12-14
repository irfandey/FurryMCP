# Cited RAG, knowledge graph, and agent management

FurryMCP 0.3 adds persistent local infrastructure for multi-step and multi-agent bug-bounty work. It is **not** an opaque AI memory and does not send audit material to an embedding or AI service.

## What each layer does

| Layer | Purpose | Main tools |
|---|---|---|
| Cited retrieval | Index authorized local files and return exact evidence for agent-generated answers | `knowledge_ingest`, `knowledge_search`, `knowledge_fetch`, `knowledge_status` |
| Knowledge graph | Connect assets, scope, tasks, findings, evidence, PoCs, tools, references, and reports | `graph_update`, `graph_query`, `graph_path` |
| Program management | Record authorization, scope, exclusions, conditions, and known issues | `program_upsert`, `program_status` |
| Work management | Track six-phase tasks, priorities, dependencies, assignees, and next actions | `task_upsert`, `task_list` |
| Finding management | Track report-compatible findings, triage, evidence, lifecycle, and submission gaps | `finding_upsert`, `finding_add_evidence`, `finding_list` |
| Agent handoffs | Save and restore completed work, open questions, citations, and ready actions | `handoff_save`, `handoff_resume` |

## Persistent state and privacy

State is stored under the **first allowed root**:

```text
.furrymcp/
└── state/
    ├── state.json
    └── state.lock
```

Properties:

- Schema-versioned, human-inspectable JSON.
- Interprocess file locking and same-directory atomic replacement.
- Unix permissions are restricted to the current user (`0700` directory, `0600` state/lock files).
- The default serialized-state limit is 16 MiB. Change it with `--max-knowledge-bytes`; accepted values are 1 KiB–64 MiB.
- Source documents remain subject to `--max-source-bytes`, default 2 MiB each.
- Generated PoCs and reports still use separate non-overwriting `create_new` writes. Mutable state does not weaken that rule.
- Use one logical audit workspace per state file. Upserts replace the current record; they are not a multi-tenant collaboration database or full version history.

> [!WARNING]
> State is not encrypted. It may contain proprietary code excerpts, program policy, undisclosed findings, and report material. Keep it private, exclude it from Git, and include it only in protected backups. Never ingest wallet keys, mnemonics, production RPC credentials, or victim data. Obvious labeled keys, PEM private keys, mnemonics, and URL passwords are rejected, but detection is not complete.

## 1. Ingest evidence for cited RAG

Supported UTF-8 inputs:

- Source: `.sol`, `.vy`, `.rs`, `.move`
- Documents: `.md`, `.markdown`, `.txt`
- Data/configuration: `.json`, `.jsonl`, `.toml`, `.yaml`, `.yml`

Directory walks skip `.git`, `.furrymcp`, dependencies, caches, and build output and do not follow symlinks. PDF/DOCX binaries are not silently treated as text; extract them to reviewed UTF-8 Markdown/text first.

```json
{
  "path": ".",
  "max_files": 100
}
```

Call this through `knowledge_ingest`. The response includes source IDs, content hashes, chunk IDs, skipped files, and truncation. Ingest the current program policy, scope, previous reports, and authorized source before making eligibility claims.

Re-ingesting an unchanged file does nothing. When content changes:

- New chunks become current.
- Old chunks still referenced by a graph node, evidence item, scope item, or handoff become **archived**.
- Unreferenced obsolete chunks are pruned.
- Direct search uses current chunks only. Archived text remains available by exact chunk ID and is always marked `archived: true`.

## 2. Search and generate with citations

Example `knowledge_search` call:

```json
{
  "query": "reentrancy withdrawal scope known issue local fork",
  "limit": 8,
  "path_prefix": "docs/",
  "graph_expansion": true,
  "graph_depth": 1,
  "max_chunk_chars": 2400
}
```

The retrieval method is local **BM25-style lexical ranking**, not vector embeddings. Results contain:

- `path`, `start_line`, and `end_line`.
- Exact `source_id`, `chunk_id`, and content hashes.
- Current/archived status and excerpt truncation.
- Optional graph nodes/edges and provenance-expanded chunks.

Use `knowledge_fetch` with up to 20 chunk IDs to retrieve complete chunks. An agent should follow the returned generation contract:

1. Ground every factual claim in returned evidence.
2. Attach `path:start_line-end_line` and `chunk_id` to the claim.
3. Label inference separately from direct evidence.
4. Identify archived evidence as historical.
5. Say “evidence insufficient” instead of inventing an answer.

FurryMCP supplies retrieval for RAG; the connected agent performs the generation. No external LLM is called by these tools.

## 3. Add provenance-aware relationships

`graph_update` accepts up to 200 nodes and 400 edges atomically. Node types include assets, contracts, functions, findings, evidence, PoCs, scope items, exclusions, known issues, tasks, references, tools, reports, programs, sources, agents, and handoffs.

```json
{
  "nodes": [
    {
      "id": "asset:vault",
      "kind": "asset",
      "label": "Vault.sol",
      "summary": "Contract selected for manual withdrawal review",
      "provenance": [
        {
          "chunk_id": "chunk:PASTE_REAL_ID",
          "note": "Current program scope statement"
        }
      ]
    },
    {
      "id": "reference:withdrawal-check",
      "kind": "reference",
      "label": "Withdrawal invariant",
      "summary": "Assets withdrawn must never exceed entitled assets",
      "provenance": [
        {"reference": "Internal reviewed invariant INV-01"}
      ]
    }
  ],
  "edges": [
    {
      "source": "asset:vault",
      "target": "reference:withdrawal-check",
      "kind": "references",
      "note": "Manual-review relationship",
      "provenance": [
        {"chunk_id": "chunk:PASTE_REAL_ID"}
      ]
    }
  ]
}
```

Use only IDs actually returned by ingestion/search; the example placeholder is not a valid citation. Missing provenance is returned explicitly as a reviewer assertion, not silently promoted to fact.

Explore with:

```json
{"id": "asset:vault", "depth": 2, "limit": 50}
```

through `graph_query`, or find a bounded path with:

```json
{
  "source": "finding:F-001",
  "target": "asset:vault",
  "max_depth": 6,
  "directed": false
}
```

through `graph_path`. No path means no path in the **recorded bounded graph**, not proof that no relationship exists.

## 4. Record program authorization and scope

A program can be `draft`, `active`, `paused`, or `completed`. `active` requires:

- `authorization_confirmed: true`.
- `known_issues_reviewed: true`.
- At least one exact `in_scope` item.

```json
{
  "id": "program:example",
  "name": "Example private program",
  "platform": "immunefi",
  "url": "https://example.com/program",
  "authorization": "Authorized only under the current private program rules recorded on 2026-12-13.",
  "authorization_confirmed": true,
  "status": "active",
  "scope": [
    {
      "id": "vault-source",
      "kind": "repository",
      "locator": "https://github.com/example/vault/commit/REVIEWED_COMMIT",
      "status": "in_scope",
      "provenance": [{"reference": "Current program scope URL"}]
    },
    {
      "id": "production",
      "kind": "contract",
      "locator": "0xREVIEWED_ADDRESS",
      "status": "out_of_scope",
      "conditions": "Source review and local validation only",
      "provenance": [{"reference": "Current program exclusions URL"}]
    }
  ],
  "known_issues": [],
  "known_issues_reviewed": true,
  "notes": "Recheck rules immediately before testing and submission."
}
```

FurryMCP records the reviewer's statement; it cannot independently verify legal authorization. Classify an exact locator using `program_status`:

```json
{"program_id": "program:example", "asset": "0xREVIEWED_ADDRESS"}
```

Results can be `in_scope`, `out_of_scope`, `conditional`, `known_issue`, `conflicting_scope_entries`, or `unknown_not_listed`. **Unknown is not authorization.**

## 5. Build a resumable work queue

Task phases match the audit workflow:

```text
scope_recon → static_triage → manual_hunting → poc_validation
→ severity_validity → private_reporting
```

Example `task_upsert`:

```json
{
  "id": "task:withdrawal-review",
  "program_id": "program:example",
  "title": "Review withdrawal accounting and callbacks",
  "phase": "manual_hunting",
  "status": "backlog",
  "priority": "high",
  "depends_on": ["task:scope-recon"],
  "assigned_agent": "reviewer-a",
  "next_action": "Trace every withdrawal state change and external call; cite each reviewed path.",
  "notes": "Dismiss only with concrete evidence."
}
```

Dependencies must exist in the same program. Cycles are rejected. A task cannot be marked `done` until all dependencies are done. `task_list` computes `blocked_by` and ready next actions:

```json
{"program_id": "program:example", "ready_only": true, "limit": 50}
```

## 6. Preserve finding and PoC honesty

`finding_upsert.finding` uses the same `FindingInput` and `PocEvidence` objects as `create_audit_report`. Lifecycle values are:

```text
lead, confirmed, dismissed, submitted, resolved, duplicate, out_of_scope, known_issue
```

A non-lead needs a substantive triage reason. Evidence is appended separately with `finding_add_evidence`:

```json
{
  "id": "evidence:F-001-poc",
  "finding_id": "finding:F-001",
  "kind": "local_poc",
  "path": "test/poc/f_001.t.sol",
  "execution_status": "executed_passed",
  "command": "forge test --match-path test/poc/f_001.t.sol -vvv",
  "observed_result": "Paste the actual observed passing test and balance/invariant result after running it.",
  "notes": "Local pinned-fork fixture with unprivileged attacker",
  "provenance": [{"reference": "Local runner output reviewed at commit REVIEWED_COMMIT"}]
}
```

Do not paste that example result as a claim. Record only output actually observed. Valid statuses are `executed_passed`, `executed_failed`, `not_executed`, and `not_required`.

Adding evidence **never** automatically updates `FindingInput.poc`. Update the finding separately with the exact report status. This prevents a scaffold, failed run, or secondhand statement from becoming a passing PoC by accident.

`finding_list` returns both managed records and `report_findings` compatible with `create_audit_report`. Submission readiness requires:

- Active authorized program with known issues reviewed.
- Eligible lifecycle and valid report schema.
- For Critical/High/disputed Medium: an `executed` report PoC **and** matching `executed_passed` local-PoC evidence.

Unexecuted work remains visible in `submission_gaps`; it is not silently discarded.

## 7. Hand off to another agent

```json
{
  "id": "handoff:reviewer-a-001",
  "program_id": "program:example",
  "from_agent": "reviewer-a",
  "to_agent": "reviewer-b",
  "summary": "Scope and source map complete; withdrawal review is in progress.",
  "completed": ["Checked current scope and known issues", "Triaged analyzer output"],
  "next_actions": ["Complete task:withdrawal-review", "Run the adapted PoC locally"],
  "open_questions": ["Can a callback observe stale shares during withdrawal?"],
  "task_ids": ["task:withdrawal-review"],
  "finding_ids": ["finding:F-001"],
  "provenance": [{"chunk_id": "chunk:PASTE_REAL_ID"}]
}
```

Resume the exact handoff:

```json
{"handoff_id": "handoff:reviewer-a-001"}
```

Or resume the latest handoff for a program:

```json
{"program_id": "program:example"}
```

The resume packet includes authorization gaps, open/ready tasks, finding PoC/submission gaps, cited chunks, and graph counts. Recheck current program rules after every long pause.

## Troubleshooting

- **State is corrupt or schema is unsupported:** FurryMCP refuses to overwrite it. Preserve the file for investigation and restore a protected backup or migrate deliberately.
- **State exceeds its limit:** increase `--max-knowledge-bytes`, remove unnecessary source material through a fresh workspace, or split independent audits. A failed oversized mutation writes nothing.
- **No retrieval results:** confirm ingestion, path filters, and current content. Lexical search needs relevant terms; it does not infer embeddings-based similarity.
- **Archived citation:** use it for historical provenance only and verify against current source.
- **Finding is not submission-ready:** inspect every item in `submission_gaps`; never bypass them by relabeling a failed or unexecuted PoC.
- **Multiple agents:** use task assignees and handoffs. Avoid blind full-record updates from agents with stale snapshots; reread current state before upserting.
