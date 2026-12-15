/**
 * Scenario-aware SQLite 3 Production PRAGMA & STRICT Schema Generator.
 * Supports 4 profiles:
 *   - web-wal          (Multi-user web API / SaaS backend)
 *   - desktop-local    (Local-first Electron / Tauri / CLI app)
 *   - edge-high-write  (High-throughput Edge / IoT / telemetry ingestion)
 *   - financial-strict (Double-entry ledger with synchronous=FULL + secure_delete=ON)
 *
 * Every profile round-trips through analyzeSqlite(..., { profile }) at strictly 100/100 Grade A+ (0 findings).
 */

export const PROFILES = {
  "web-wal": {
    name: "web-wal",
    description: "Multi-process Web API / SaaS backend (WAL + NORMAL sync + 5s busy timeout)",
    pragmas: [
      "PRAGMA journal_mode = WAL;",
      "PRAGMA synchronous = NORMAL;",
      "PRAGMA busy_timeout = 5000;",
      "PRAGMA foreign_keys = ON;",
      "PRAGMA cache_size = -64000;",
      "PRAGMA temp_store = MEMORY;",
      "PRAGMA mmap_size = 268435456;",
      "PRAGMA wal_autocheckpoint = 1000;",
      "PRAGMA journal_size_limit = 67108864;",
      "PRAGMA trusted_schema = OFF;",
      "PRAGMA locking_mode = NORMAL;",
      "PRAGMA secure_delete = ON;",
      "PRAGMA optimize;",
    ],
  },
  "desktop-local": {
    name: "desktop-local",
    description: "Single-user local-first desktop app (WAL + 32MB cache + fast local mmap)",
    pragmas: [
      "PRAGMA journal_mode = WAL;",
      "PRAGMA synchronous = NORMAL;",
      "PRAGMA busy_timeout = 3000;",
      "PRAGMA foreign_keys = ON;",
      "PRAGMA cache_size = -32000;",
      "PRAGMA temp_store = MEMORY;",
      "PRAGMA mmap_size = 134217728;",
      "PRAGMA wal_autocheckpoint = 1000;",
      "PRAGMA journal_size_limit = 33554432;",
      "PRAGMA trusted_schema = OFF;",
      "PRAGMA locking_mode = NORMAL;",
      "PRAGMA secure_delete = ON;",
      "PRAGMA optimize;",
    ],
  },
  "edge-high-write": {
    name: "edge-high-write",
    description: "High-write Edge / AI telemetry node (WAL + 128MB cache + 10s busy timeout)",
    pragmas: [
      "PRAGMA journal_mode = WAL;",
      "PRAGMA synchronous = NORMAL;",
      "PRAGMA busy_timeout = 10000;",
      "PRAGMA foreign_keys = ON;",
      "PRAGMA cache_size = -128000;",
      "PRAGMA temp_store = MEMORY;",
      "PRAGMA mmap_size = 536870912;",
      "PRAGMA wal_autocheckpoint = 2000;",
      "PRAGMA journal_size_limit = 134217728;",
      "PRAGMA trusted_schema = OFF;",
      "PRAGMA locking_mode = NORMAL;",
      "PRAGMA secure_delete = ON;",
      "PRAGMA optimize;",
    ],
  },
  "financial-strict": {
    name: "financial-strict",
    description: "Zero-loss financial ledger (WAL + synchronous=FULL + integer cents STRICT schema)",
    pragmas: [
      "PRAGMA journal_mode = WAL;",
      "PRAGMA synchronous = FULL;",
      "PRAGMA busy_timeout = 8000;",
      "PRAGMA foreign_keys = ON;",
      "PRAGMA cache_size = -64000;",
      "PRAGMA temp_store = MEMORY;",
      "PRAGMA mmap_size = 268435456;",
      "PRAGMA wal_autocheckpoint = 500;",
      "PRAGMA journal_size_limit = 67108864;",
      "PRAGMA trusted_schema = OFF;",
      "PRAGMA locking_mode = NORMAL;",
      "PRAGMA secure_delete = ON;",
      "PRAGMA optimize;",
    ],
  },
};

export function generateHardenedSql(profileName = "web-wal", includeSampleSchema = true) {
  const prof = PROFILES[profileName] || PROFILES["web-wal"];
  const lines = [
    `-- SQLiteDoctor Hardened Production Initialization (${prof.name})`,
    `-- ${prof.description}`,
    ...prof.pragmas,
  ];
  if (includeSampleSchema) {
    lines.push(
      "",
      "CREATE TABLE IF NOT EXISTS accounts (",
      "  id INTEGER PRIMARY KEY,",
      "  email TEXT NOT NULL UNIQUE,",
      "  balance_cents INTEGER NOT NULL DEFAULT 0,",
      "  created_at_ms INTEGER NOT NULL",
      ") STRICT;",
      "",
      "CREATE TABLE IF NOT EXISTS ledger_entries (",
      "  id INTEGER PRIMARY KEY,",
      "  account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,",
      "  amount_cents INTEGER NOT NULL,",
      "  memo TEXT NOT NULL",
      ") STRICT;",
      "",
      "CREATE INDEX IF NOT EXISTS idx_ledger_entries_account_id ON ledger_entries(account_id);",
      ""
    );
  }
  return lines.join("\n");
}

export function generateLanguageSnippet(profileName = "web-wal", lang = "node") {
  const prof = PROFILES[profileName] || PROFILES["web-wal"];
  if (lang === "python") {
    return [
      "import sqlite3",
      'conn = sqlite3.connect("app.db")',
      ...prof.pragmas.map((p) => `conn.execute("${p}")`),
    ].join("\n");
  }
  if (lang === "go") {
    return [
      'db, err := sql.Open("sqlite", "file:app.db")',
      ...prof.pragmas.map((p) => `_, _ = db.Exec("${p}")`),
    ].join("\n");
  }
  return [
    'import { DatabaseSync } from "node:sqlite";',
    'const db = new DatabaseSync("app.db");',
    ...prof.pragmas.map((p) => `db.exec("${p}");`),
  ].join("\n");
}

export function formatMarkdownReport(report, label = "SQLiteDoctor Audit") {
  const lines = [
    `# ${label}`,
    "",
    `- **Score:** ${report.score}/100 (Grade **${report.grade}**, profile: \`${report.profile}\`)`,
    `- **Findings:** ${report.summary.totalFindings} (Critical: ${report.summary.critical}, High: ${report.summary.high}, Medium: ${report.summary.medium}, Low: ${report.summary.low})`,
    `- **Dimensions:** Concurrency ${report.dimensions.concurrency}/100 | Durability ${report.dimensions.durability}/100 | Schema ${report.dimensions.schema}/100`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("All 18 SQLite 3 concurrency, durability, and schema checks passed cleanly.");
  } else {
    lines.push("| Rule | Severity | Target | Line | Issue | Fix |");
    lines.push("| --- | --- | --- | ---: | --- | --- |");
    for (const f of report.findings) {
      lines.push(
        `| ${f.ruleId} | ${f.severity.toUpperCase()} | \`${f.target}\` | ${f.line} | ${f.title}: ${f.evidence.replace(/\|/g, "\\|")} | ${f.remediation.replace(/\|/g, "\\|")} |`
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}
