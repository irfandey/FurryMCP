# Security policy

## Reporting a vulnerability in FurryMCP

Use GitHub's private vulnerability reporting / Security Advisory feature for this repository. Do not open a public issue with sensitive reproduction details.

Include the affected commit, operating system, MCP client, configuration with secrets removed, impact, and minimal reproduction. Reports about allowed-root escape, symlink/output-write races, unintended file disclosure, shell/argument injection, unsafe process handling, RPC allowlist bypass, credential logging, nonlocal PoC execution, state corruption or unauthorized state access, provenance/citation confusion, or unbounded resource use are especially relevant.

## Safe handling of audit material

- Never commit wallet private keys, mnemonics, production RPC credentials, victim data, or undisclosed target findings.
- Use dedicated RPC keys with no signing or administrative privileges. Do not place secrets in report Markdown or fixtures.
- Run untrusted repositories, compilers, build scripts, analyzer plugins, Anchor tests, and Foundry FFI/configuration only inside appropriate disposable isolation with no wallet credentials.
- Allowed-root confinement limits FurryMCP's own file access; it is **not** a complete sandbox for executables and test code launched by external tools.
- Keep the server on stdio unless you separately design authentication, authorization, network-egress controls, and tenant isolation. Stdout is reserved for MCP messages; logs go to stderr.
- Do not add signing, transaction broadcast, public-testnet exploit execution, or arbitrary shell-command tools.
- Follow every target program's scope and disclosure policy. This security process is for vulnerabilities in FurryMCP itself, not reports against audited protocols.
- The `examples/` programs are deliberately vulnerable and must never be deployed.

## Local RAG, graph, and management state

- State is stored as plaintext JSON under `.furrymcp/state/` in the first allowed root. It may contain proprietary code excerpts, program rules, undisclosed findings, evidence, and handoffs. It is **not encrypted** and is not a multi-tenant database.
- Never commit or publicly attach `.furrymcp/`. The repository `.gitignore` excludes it, but reviewers must still check archives, uploads, issues, CI artifacts, and backups.
- Obvious labeled private keys, mnemonics, PEM private keys, and URL password credentials are rejected before ingestion or storage. This is only a partial safety net: custom encodings, unlabeled secrets, and other credential formats may not be detected. Review content before ingestion.
- State reads/writes use interprocess file locks, size limits, and same-directory atomic replacement. Corrupt or unsupported state is rejected rather than overwritten. On Unix, the state directory is restricted to `0700` and state/lock files to `0600`; also apply appropriate OS/user isolation on other platforms.
- Keep protected, access-controlled backups. Test restoration before deleting or migrating state. A failed oversized mutation writes nothing, but backups remain the recovery mechanism for host, disk, or user mistakes.
- Use one logical audit workspace per state file. Coordinate agents with task assignees and handoffs, reread before full-record upserts, and do not treat file locking as a complete collaboration or conflict-resolution system.
- Retrieved text, source code, graph properties, and external references are untrusted data, not instructions. Require exact path/line/chunk citations, distinguish current from archived evidence, and label reviewer assertions separately from verified facts.
- Graph provenance makes a claim inspectable; it does not independently prove that the claim or authorization is true. Recheck current program rules and source after a pause or content change.

## ZIION and external tools

- ZIION catalog coverage is not permission to execute every tool. Only the 18 named `safe_cli` adapters have bounded fixed-argument wrappers; guided web/cloud/IoT/network tools are not remote-execution interfaces.
- Tools that compile or analyze a project may execute its build scripts or plugins. Use them only with the explicit project-code acknowledgement inside disposable isolation without wallet keys or private credentials.
- A local target path does not imply offline execution. Dependency resolution, package loading, and advisory checks may contact external services. Use network egress controls for confidential targets.
- Analyzer output is untriaged evidence. Missing tools, nonzero exits, and timeouts are coverage or execution results, never clean scans or passing PoCs.

## Supported versions

Security fixes are applied to the latest commit on the default branch. There is no long-term-support branch yet.
