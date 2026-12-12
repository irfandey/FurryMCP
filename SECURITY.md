# Security policy

## Reporting a vulnerability in FurryMCP

Use GitHub's private vulnerability reporting / Security Advisory feature for this repository. Do not open a public issue with sensitive reproduction details.

Include the affected commit, operating system, MCP client, configuration with secrets removed, impact, and minimal reproduction. Reports about allowed-root escape, symlink/output-write races, unintended file disclosure, shell/argument injection, unsafe process handling, RPC allowlist bypass, credential logging, nonlocal PoC execution, or unbounded resource use are especially relevant.

## Safe handling of audit material

- Never commit wallet private keys, mnemonics, production RPC credentials, victim data, or undisclosed target findings.
- Use dedicated RPC keys with no signing or administrative privileges. Do not place secrets in report Markdown or fixtures.
- Run untrusted repositories, compilers, build scripts, analyzer plugins, Anchor tests, and Foundry FFI/configuration only inside appropriate disposable isolation with no wallet credentials.
- Allowed-root confinement limits FurryMCP's own file access; it is **not** a complete sandbox for executables and test code launched by external tools.
- Keep the server on stdio unless you separately design authentication, authorization, network-egress controls, and tenant isolation. Stdout is reserved for MCP messages; logs go to stderr.
- Do not add signing, transaction broadcast, public-testnet exploit execution, or arbitrary shell-command tools.
- Keep ZIION adapters allowlisted and path-confined. Do not turn `ziion_run` into a generic flag/URL runner or add unrestricted cloud, web, IoT, proxy, or network scanning through MCP.
- Treat `ziion_doctor` PATH results as hints only. Do not execute every discovered binary or expose credential stores, cloud configuration, browser profiles, or wallet files.
- `execute_project_code=true` is an acknowledgement, not a sandbox. Use it only after reviewing the project and inside disposable isolation.
- A local source path does not make a third-party analyzer offline. Dependency/advisory/package-loading tools may use network services; apply egress controls and review their behavior.
- Follow every target program's scope and disclosure policy. This security process is for vulnerabilities in FurryMCP itself, not reports against audited protocols.
- The `examples/` programs are deliberately vulnerable and must never be deployed.

## Supported versions

Security fixes are applied to the latest commit on the default branch. There is no long-term-support branch yet.
