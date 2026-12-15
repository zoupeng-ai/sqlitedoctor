#!/usr/bin/env node
/**
 * SQLiteDoctor CI-Ready CLI
 * Usage:
 *   sqlitedoctor audit <file|-> [--profile web-wal|desktop-local|edge-high-write|financial-strict] [--json|--md] [--fail-on critical|high|medium|low]
 *   sqlitedoctor tune [--profile web-wal|desktop-local|edge-high-write|financial-strict] [--lang sql|node|python|go]
 *   sqlitedoctor demo [--json|--md] [--fail-on critical|high|medium|low]
 */

import fs from "node:fs";
import path from "node:path";
import { analyzeSqlite, SEVERITY_ORDER } from "../src/analyzer.mjs";
import { formatMarkdownReport, generateHardenedSql, generateLanguageSnippet, PROFILES } from "../src/tuner.mjs";

export function buildDemoSql() {
  return [
    "-- Leaky SQLite 3 Production Init + Schema Demo",
    "PRAGMA journal_mode = DELETE;",
    "PRAGMA synchronous = OFF;",
    "PRAGMA busy_timeout = 0;",
    "PRAGMA foreign_keys = OFF;",
    "PRAGMA wal_autocheckpoint = 0;",
    "PRAGMA locking_mode = EXCLUSIVE;",
    "",
    "CREATE TABLE users (",
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,",
    "  email VARCHAR(255) NOT NULL,",
    "  password TEXT NOT NULL,",
    "  balance REAL NOT NULL DEFAULT 0.0",
    ");",
    "",
    "CREATE TABLE orders (",
    "  order_code TEXT,",
    "  user_id INTEGER NOT NULL REFERENCES users(id),",
    "  total_amount FLOAT NOT NULL",
    ");",
  ].join("\n");
}

function shouldFail(report, threshold) {
  if (!threshold) return false;
  const minLevel = SEVERITY_ORDER[threshold.toLowerCase()];
  if (!minLevel) return false;
  return report.findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= minLevel);
}

function formatText(report, label) {
  const lines = [
    `SQLiteDoctor Audit — ${label}`,
    `Score: ${report.score}/100 (Grade ${report.grade}, profile=${report.profile})`,
    `Findings: ${report.summary.totalFindings} (critical=${report.summary.critical}, high=${report.summary.high}, medium=${report.summary.medium}, low=${report.summary.low})`,
    `Dimensions: Concurrency=${report.dimensions.concurrency} | Durability=${report.dimensions.durability} | Schema=${report.dimensions.schema}`,
  ];
  if (report.findings.length === 0) {
    lines.push("Status: PASS — zero concurrency, durability, or schema issues detected.");
  } else {
    lines.push("");
    for (const f of report.findings) {
      lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.target} @ line ${f.line}) — ${f.title}`);
      lines.push(`  Evidence: ${f.evidence}`);
      lines.push(`  Fix:      ${f.remediation}`);
    }
  }
  return lines.join("\n");
}

function printUsage() {
  console.log(
    [
      "SQLiteDoctor — Zero-dependency SQLite 3 WAL, PRAGMA & Schema Auditor",
      "",
      "Usage:",
      "  sqlitedoctor audit <file|-> [--profile web-wal|desktop-local|edge-high-write|financial-strict] [--json|--md] [--fail-on critical|high|medium|low]",
      "  sqlitedoctor tune [--profile web-wal|desktop-local|edge-high-write|financial-strict] [--lang sql|node|python|go]",
      "  sqlitedoctor demo [--json|--md] [--fail-on critical|high|medium|low]",
    ].join("\n")
  );
}

export function runCli(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv.includes("-h") || argv.includes("--help")) {
    printUsage();
    return 0;
  }

  const cmd = argv[0];
  let profile = "web-wal";
  let lang = "sql";
  let outJson = false;
  let outMd = false;
  let failOn = null;
  let targetFile = null;

  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") outJson = true;
    else if (a === "--md" || a === "--markdown") outMd = true;
    else if (a === "--profile" && argv[i + 1]) profile = argv[++i];
    else if (a.startsWith("--profile=")) profile = a.slice("--profile=".length);
    else if (a === "--lang" && argv[i + 1]) lang = argv[++i];
    else if (a.startsWith("--lang=")) lang = a.slice("--lang=".length);
    else if (a === "--fail-on" && argv[i + 1]) failOn = argv[++i];
    else if (a.startsWith("--fail-on=")) failOn = a.slice("--fail-on=".length);
    else if (!targetFile) targetFile = a;
  }

  if (cmd === "tune") {
    if (!PROFILES[profile]) {
      console.error(`Unknown profile '${profile}'. Available: ${Object.keys(PROFILES).join(", ")}`);
      return 1;
    }
    if (lang === "sql") console.log(generateHardenedSql(profile, true));
    else console.log(generateLanguageSnippet(profile, lang));
    return 0;
  }

  let sql = "";
  let label = "demo";
  if (cmd === "demo") {
    sql = buildDemoSql();
    label = "Demo SQLITE_BUSY + Corruption Bomb + Unindexed FK Schema";
  } else if (cmd === "audit") {
    if (!targetFile) {
      console.error("Error: missing file argument. Usage: sqlitedoctor audit <file|->");
      return 1;
    }
    if (targetFile === "-") {
      sql = fs.readFileSync(0, "utf8");
      label = "stdin";
    } else {
      const resolved = path.resolve(targetFile);
      if (!fs.existsSync(resolved)) {
        console.error(`Error: file not found: ${resolved}`);
        return 1;
      }
      sql = fs.readFileSync(resolved, "utf8");
      label = path.basename(resolved);
    }
  } else {
    console.error(`Unknown command: ${cmd}`);
    printUsage();
    return 1;
  }

  const report = analyzeSqlite(sql, { profile });
  if (outJson) console.log(JSON.stringify(report, null, 2));
  else if (outMd) console.log(formatMarkdownReport(report, `SQLiteDoctor Audit (${label})`));
  else console.log(formatText(report, label));

  return shouldFail(report, failOn) ? 2 : 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = runCli();
}
