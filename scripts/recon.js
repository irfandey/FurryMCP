#!/usr/bin/env node
"use strict";

/**
 * FurryMCP standalone multichain recon.
 * Usage: node scripts/recon.js <path-to-repo-or-src> > recon.md
 * No dependencies, subprocesses, network calls, or symlink traversal.
 */

const fs = require("fs");
const path = require("path");

const IGNORED = new Set([
  ".git", ".hg", ".svn", ".furrymcp", "artifacts", "broadcast", "cache",
  "coverage", "lib", "node_modules", "out", "target",
]);
const SOURCE_EXTENSIONS = new Map([
  [".sol", "solidity"],
  [".vy", "vyper"],
  [".rs", "rust"],
  [".move", "move"],
]);
const PROJECT_FILES = new Set([
  "Anchor.toml", "Move.toml", "foundry.toml", "Cargo.toml",
  "hardhat.config.ts", "hardhat.config.js",
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 1000;
const MAX_HITS = 500;

const RISKS = [
  { languages: ["solidity"], needle: "delegatecall", id: "EVM-DELEGATECALL", owasp: "SC10:2026 / SC06:2026", next: "Validate target trust, storage layout, authorization, and return data." },
  { languages: ["solidity"], needle: ".call", id: "EVM-LOWLEVELCALL", owasp: "SC06:2026 / SC08:2026", next: "Check return value, callbacks, value flow, and state updates after the call." },
  { languages: ["solidity", "vyper"], needle: "tx.origin", id: "EVM-ORIGIN", owasp: "SC01:2026", next: "Test origin-based authorization with an attacker contract." },
  { languages: ["solidity", "vyper"], needle: "ecrecover", id: "EVM-SIGNATURE", owasp: "SC05:2026", next: "Verify domain, chain ID, nonce, deadline, signer, and replay protection." },
  { languages: ["solidity", "vyper"], needle: "selfdestruct", id: "EVM-SELFDESTRUCT", owasp: "SC02:2026", next: "Check forced Ether, authorization, and post-upgrade semantics." },
  { languages: ["solidity", "vyper"], needle: "block.timestamp", id: "EVM-TIME", owasp: "SC02:2026", next: "Assess ordering, deadline, rate, and randomness assumptions." },
  { languages: ["solidity"], needle: "abi.encodePacked", id: "EVM-PACKED", owasp: "SC05:2026", next: "Check dynamic-type ambiguity in signed or hashed values." },
  { languages: ["vyper"], needle: "raw_call", id: "VYPER-RAWCALL", owasp: "SC06:2026 / SC08:2026", next: "Inspect delegate/value flags, response checks, and reentrancy." },
  { languages: ["rust"], needle: "UncheckedAccount", id: "SOLANA-UNCHECKED", owasp: "SC01:2026 / SC05:2026", next: "Verify owner, signer, address, PDA seeds, and account data before use." },
  { languages: ["rust"], needle: "AccountInfo", id: "SOLANA-ACCOUNTINFO", owasp: "SC01:2026 / SC05:2026", next: "Manually validate account identity, owner, discriminator, and signer." },
  { languages: ["rust"], needle: "invoke_signed", id: "SOLANA-CPI-SIGNED", owasp: "SC01:2026 / SC02:2026", next: "Validate program ID, accounts, seeds, bump, and authority assumptions." },
  { languages: ["rust"], needle: "lamports.borrow_mut", id: "SOLANA-LAMPORTS", owasp: "SC02:2026 / SC07:2026", next: "Reconcile direct balance mutation with ownership and checked arithmetic." },
  { languages: ["rust"], needle: "remaining_accounts", id: "SOLANA-REMAINING", owasp: "SC05:2026", next: "Validate the identity and order of every variadic account." },
  { languages: ["move"], needle: "Cap", id: "MOVE-CAPABILITY", owasp: "SC01:2026", next: "Trace capability creation, storage, transfer, and exact resource binding." },
  { languages: ["move"], needle: "borrow_global_mut", id: "MOVE-GLOBAL-MUT", owasp: "SC01:2026 / SC02:2026", next: "Verify signer, object/resource address, type, and accounting invariants." },
  { languages: ["move"], needle: "public_transfer", id: "MOVE-TRANSFER", owasp: "SC01:2026 / SC02:2026", next: "Confirm recipient and ownership semantics; transferred objects may be irrecoverable." },
  { languages: ["move"], needle: "dynamic_field", id: "MOVE-DYNAMIC", owasp: "SC05:2026", next: "Validate parent UID, key/value types, existence, and removal authorization." },
];

function fail(message) {
  process.stderr.write(`FurryMCP recon: ${message}\n`);
  process.exit(2);
}

const targetArg = process.argv[2];
if (!targetArg || process.argv.length !== 3) {
  fail("usage: node scripts/recon.js <path-to-repo-or-src> > recon.md");
}
const target = path.resolve(targetArg);
let targetStat;
try {
  targetStat = fs.lstatSync(target);
} catch (error) {
  fail(`cannot access ${target}: ${error.message}`);
}
if (targetStat.isSymbolicLink() || (!targetStat.isDirectory() && !targetStat.isFile())) {
  fail("target must be a real file or directory, not a symlink");
}

const files = [];
const skipped = [];
let truncated = false;

function wanted(filePath) {
  return SOURCE_EXTENSIONS.has(path.extname(filePath)) || PROJECT_FILES.has(path.basename(filePath));
}

function walk(current) {
  if (files.length >= MAX_FILES) {
    truncated = true;
    return;
  }
  let stat;
  try {
    stat = fs.lstatSync(current);
  } catch (error) {
    skipped.push({ file: current, reason: error.message });
    return;
  }
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    if (current !== target && IGNORED.has(path.basename(current))) return;
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      skipped.push({ file: current, reason: error.message });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) walk(path.join(current, entry.name));
    return;
  }
  if (!stat.isFile() || !wanted(current)) return;
  if (stat.size > MAX_FILE_BYTES) {
    skipped.push({ file: current, reason: `exceeds ${MAX_FILE_BYTES} bytes` });
    return;
  }
  files.push({ path: current, size: stat.size, language: SOURCE_EXTENSIONS.get(path.extname(current)) || "project" });
}

walk(target);

function relative(filePath) {
  if (targetStat.isFile()) return path.basename(filePath);
  return path.relative(target, filePath).split(path.sep).join("/") || ".";
}

function read(file) {
  try {
    return fs.readFileSync(file.path, "utf8");
  } catch (error) {
    skipped.push({ file: relative(file.path), reason: error.message });
    return null;
  }
}

function estimateNsloc(source, language) {
  let blockComment = false;
  let count = 0;
  for (const line of source.split(/\r?\n/)) {
    let cleaned = "";
    let i = 0;
    while (i < line.length) {
      const pair = line.slice(i, i + 2);
      if (blockComment) {
        if (pair === "*/") {
          blockComment = false;
          i += 2;
        } else i += 1;
        continue;
      }
      if (language !== "vyper" && pair === "/*") {
        blockComment = true;
        i += 2;
        continue;
      }
      if (language !== "vyper" && pair === "//") break;
      if (language === "vyper" && line[i] === "#") break;
      cleaned += line[i];
      i += 1;
    }
    if (cleaned.trim()) count += 1;
  }
  return count;
}

function excerpt(line) {
  return line.trim().replace(/\s+/g, " ").slice(0, 240);
}

function entriesFor(file, source) {
  const results = [];
  const lines = source.split(/\r?\n/);
  lines.forEach((line, index) => {
    const lineNumber = index + 1;
    let match;
    if (file.language === "solidity") {
      match = line.match(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{]*\)\s*([^;{]*)/);
      if (match && /\b(external|public)\b/.test(match[2])) {
        results.push({ file: relative(file.path), line: lineNumber, name: match[1], kind: match[2].includes("payable") ? "Solidity public/external payable" : "Solidity public/external" });
      }
      if (/receive\s*\(|fallback\s*\(/.test(line)) {
        results.push({ file: relative(file.path), line: lineNumber, name: line.trim(), kind: "Solidity receive/fallback" });
      }
    } else if (file.language === "vyper") {
      match = line.match(/^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (match && index > 0 && /@(external|public)\b/.test(lines[index - 1])) {
        results.push({ file: relative(file.path), line: lineNumber, name: match[1], kind: "Vyper external" });
      }
    } else if (file.language === "rust") {
      match = line.match(/\bpub(?:\s*\([^)]*\))?\s+(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/);
      if (match) {
        results.push({ file: relative(file.path), line: lineNumber, name: match[1], kind: source.includes("anchor_lang") || source.includes("#[program]") ? "Anchor public handler candidate" : "Rust public function candidate" });
      }
      if (line.includes("process_instruction")) {
        results.push({ file: relative(file.path), line: lineNumber, name: "process_instruction", kind: "Native Solana instruction entry point" });
      }
    } else if (file.language === "move") {
      match = line.match(/\b((?:public(?:\([^)]*\))?\s+)?entry\s+fun|public(?:\([^)]*\))?\s+fun)\s+([A-Za-z_][A-Za-z0-9_]*)/);
      if (match) results.push({ file: relative(file.path), line: lineNumber, name: match[2], kind: `Move ${match[1].trim()}` });
    }
  });
  return results;
}

function privilegesFor(file, source) {
  const needles = {
    solidity: ["onlyOwner", "onlyRole", "onlyAdmin", "onlyGovernance", "onlyOperator", "onlyMinter", "onlyGuardian", "auth", "authorized", "whenNotPaused", "nonReentrant"],
    vyper: ["ownable", "only_owner", "assert msg.sender", "access_control"],
    rust: ["has_one", "constraint =", "Signer<'info>", "owner =", "require!", "require_keys_eq!"],
    move: ["TxContext", "OwnerCap", "AdminCap", "borrow_global_mut", "move_from", "public_transfer"],
  }[file.language] || [];
  const results = [];
  source.split(/\r?\n/).forEach((line, index) => {
    for (const needle of needles) {
      if (line.includes(needle)) results.push({ file: relative(file.path), line: index + 1, pattern: needle, excerpt: excerpt(line) });
    }
  });
  return results;
}

function risksFor(file, source) {
  const results = [];
  source.split(/\r?\n/).forEach((line, index) => {
    for (const risk of RISKS) {
      if (risk.languages.includes(file.language) && line.includes(risk.needle)) {
        results.push({ file: relative(file.path), line: index + 1, rule: risk.id, owasp: risk.owasp, next: risk.next, excerpt: excerpt(line) });
      }
    }
  });
  return results;
}

const ecosystems = new Set();
const inventory = [];
let entryPoints = [];
let privileges = [];
let risks = [];
let manifests = "";
let allRust = "";

for (const file of files) {
  const source = read(file);
  if (source === null) continue;
  if (file.language === "project") {
    manifests += `\n${source}`;
    if (path.basename(file.path) === "Anchor.toml") ecosystems.add("Solana / Anchor");
    continue;
  }
  if (file.language === "solidity") ecosystems.add("EVM / Solidity");
  if (file.language === "vyper") ecosystems.add("EVM / Vyper");
  if (file.language === "rust") allRust += `\n${source}`;
  inventory.push({ file: relative(file.path), language: file.language, nsloc: estimateNsloc(source, file.language), bytes: file.size });
  entryPoints.push(...entriesFor(file, source));
  privileges.push(...privilegesFor(file, source));
  risks.push(...risksFor(file, source));
}
if (allRust.includes("anchor_lang") || allRust.includes("#[program]")) ecosystems.add("Solana / Anchor");
if (allRust.includes("solana_program") || allRust.includes("process_instruction")) ecosystems.add("Solana / native Rust");
if (inventory.some((file) => file.language === "move")) {
  const lower = manifests.toLowerCase();
  if (lower.includes("sui")) ecosystems.add("Sui / Move");
  if (lower.includes("aptos")) ecosystems.add("Aptos / Move");
  if (!lower.includes("sui") && !lower.includes("aptos")) ecosystems.add("Move / flavor not detected");
}
if (risks.length > MAX_HITS) {
  risks = risks.slice(0, MAX_HITS);
  truncated = true;
}

function cell(value) {
  return String(value).replace(/\|/g, "\\|").replace(/[\r\n]/g, " ");
}

const out = [];
out.push("# FurryMCP recon", "", `Target: \`${target.replace(/`/g, "'")}\``, "", `Detected ecosystems: ${ecosystems.size ? [...ecosystems].join(", ") : "none detected"}`, "", "> nSLOC and lexical patterns prioritize manual review; they do not prove vulnerabilities. Recon does not expand macros, inheritance, generated code, or cross-program calls.", "", "## Source inventory", "", "| File | Language | nSLOC | Bytes |", "|---|---|---:|---:|");
for (const file of inventory) out.push(`| ${cell(file.file)} | ${file.language} | ${file.nsloc} | ${file.bytes} |`);
out.push("", "## External/public entry points", "", "| File:line | Entry point | Kind |", "|---|---|---|");
for (const entry of entryPoints) out.push(`| ${cell(entry.file)}:${entry.line} | ${cell(entry.name)} | ${cell(entry.kind)} |`);
out.push("", "## Privileged modifiers and account constraints", "", "| File:line | Pattern | Excerpt |", "|---|---|---|");
for (const hit of privileges) out.push(`| ${cell(hit.file)}:${hit.line} | ${cell(hit.pattern)} | ${cell(hit.excerpt)} |`);
out.push("", "## Risky-pattern leads", "", "| File:line | Rule | OWASP 2026 | Next check | Excerpt |", "|---|---|---|---|---|");
for (const hit of risks) out.push(`| ${cell(hit.file)}:${hit.line} | ${hit.rule} | ${hit.owasp} | ${cell(hit.next)} | ${cell(hit.excerpt)} |`);
out.push("", "## Skipped files", "", "| File | Reason |", "|---|---|");
for (const item of skipped) out.push(`| ${cell(item.file)} | ${cell(item.reason)} |`);
out.push("", "## Coverage gaps", "", "- [ ] Confirm authorization, exact scope/commit/deployments, exclusions, previous audits, and known issues.", "- [ ] Expand inheritance, traits, macros, generated code, and cross-program calls manually.", "- [ ] Trace asset, authority, object, account, oracle, and signature flows; zero pattern hits are not assurance.", "- [ ] Confirm or dismiss every Medium/High/Critical analyzer hit with a one-line reason.", "- [ ] Validate High/Critical and disputed Medium findings with local executable PoCs and honest execution status.");
if (truncated) out.push("- [ ] Recon reached a file/hit cap; rerun on smaller scoped directories before drawing conclusions.");
out.push("");
process.stdout.write(out.join("\n"));
