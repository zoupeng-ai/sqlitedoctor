/**
 * SQLiteDoctor 18-Rule Production Concurrency, Durability & Schema Analyzer (SQLT001–SQLT018).
 * Zero external dependencies, pure Node.js ESM.
 */

import { parseSqliteInput } from "./parser.mjs";

export const SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const SEVERITY_PENALTY = {
  critical: 22,
  high: 13,
  medium: 6,
  low: 3,
};

export const RULE_CATALOG = {
  SQLT001: { id: "SQLT001", category: "concurrency", severity: "critical", title: "Missing PRAGMA journal_mode = WAL (SQLITE_BUSY Risk)" },
  SQLT002: { id: "SQLT002", category: "concurrency", severity: "high", title: "Missing or Too-Low PRAGMA busy_timeout (< 1000ms)" },
  SQLT003: { id: "SQLT003", category: "schema", severity: "critical", title: "Missing PRAGMA foreign_keys = ON (Silent Referential Integrity Loss)" },
  SQLT004: { id: "SQLT004", category: "durability", severity: "critical", title: "Corruption Redline: PRAGMA synchronous = OFF" },
  SQLT005: { id: "SQLT005", category: "concurrency", severity: "medium", title: "WAL Mode Using synchronous = FULL (2-5x Write Latency Overhead)" },
  SQLT006: { id: "SQLT006", category: "concurrency", severity: "medium", title: "Missing PRAGMA cache_size or PRAGMA temp_store = MEMORY" },
  SQLT007: { id: "SQLT007", category: "concurrency", severity: "low", title: "Missing or Oversized PRAGMA mmap_size" },
  SQLT008: { id: "SQLT008", category: "durability", severity: "high", title: "Missing or Disabled PRAGMA wal_autocheckpoint (Unbounded -wal Bloat)" },
  SQLT009: { id: "SQLT009", category: "schema", severity: "high", title: "Unindexed FOREIGN KEY Column (Full-Table Scan on DELETE/JOIN)" },
  SQLT010: { id: "SQLT010", category: "schema", severity: "medium", title: "Table Missing STRICT Type Enforcement" },
  SQLT011: { id: "SQLT011", category: "schema", severity: "high", title: "Floating-Point REAL/FLOAT Used for Monetary/Financial Column" },
  SQLT012: { id: "SQLT012", category: "schema", severity: "low", title: "Unnecessary INTEGER PRIMARY KEY AUTOINCREMENT Overhead" },
  SQLT013: { id: "SQLT013", category: "durability", severity: "medium", title: "Missing PRAGMA journal_size_limit (Unbounded Journal/WAL Retention)" },
  SQLT014: { id: "SQLT014", category: "schema", severity: "medium", title: "Table Missing Explicit PRIMARY KEY or Using Non-Standard VARCHAR(n)" },
  SQLT015: { id: "SQLT015", category: "durability", severity: "high", title: "Missing PRAGMA trusted_schema = OFF (View/Trigger Privilege Escalation)" },
  SQLT016: { id: "SQLT016", category: "concurrency", severity: "low", title: "Missing Periodic PRAGMA optimize Query Planner Maintenance" },
  SQLT017: { id: "SQLT017", category: "durability", severity: "high", title: "Sensitive PII/Secret Column Without PRAGMA secure_delete = ON" },
  SQLT018: { id: "SQLT018", category: "concurrency", severity: "high", title: "PRAGMA locking_mode = EXCLUSIVE Blocks Multi-Process Concurrency" },
};

const MONEY_COL_RE = /(?:^|_)(?:price|amount|balance|total|cost|fee|salary|revenue|subtotal|tax|cents|usd|eur|cny|money|payment|credit|debit)(?:$|_)/i;
const SENSITIVE_COL_RE = /(?:^|_)(?:password|passwd|secret|api_?key|token|ssn|credit_?card|card_?number|private_?key|auth_?code)(?:$|_)/i;
const FLOAT_TYPE_RE = /^(?:REAL|FLOAT|DOUBLE|DOUBLE\s+PRECISION|NUMERIC|DECIMAL)$/;
const STANDARD_STRICT_TYPES = new Set(["INT", "INTEGER", "REAL", "TEXT", "BLOB", "ANY"]);

function parseBoolPragma(val) {
  const s = String(val ?? "").trim().toLowerCase();
  if (s === "on" || s === "1" || s === "true" || s === "yes") return true;
  if (s === "off" || s === "0" || s === "false" || s === "no") return false;
  return null;
}

function parseIntSafe(val) {
  const n = Number.parseInt(String(val ?? "").trim(), 10);
  return Number.isFinite(n) ? n : null;
}

function gradeFromScore(score) {
  if (score >= 97) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

/**
 * Audit SQLite 3 PRAGMA configuration and/or DDL schema.
 * @param {string} rawSql
 * @param {{ profile?: string }} [options]
 */
export function analyzeSqlite(rawSql, options = {}) {
  const profile = (options.profile || "web-wal").toLowerCase();
  const parsed = parseSqliteInput(rawSql);
  const pm = parsed.pragmaMap;
  const findings = [];

  const add = (ruleId, { line, target, evidence, remediation, severityOverride }) => {
    const meta = RULE_CATALOG[ruleId];
    findings.push({
      ruleId,
      category: meta.category,
      severity: severityOverride || meta.severity,
      title: meta.title,
      line: line || 1,
      target: target || "PRAGMA",
      evidence,
      remediation,
    });
  };

  // Run PRAGMA checks whenever pragmas are present OR input has neither pragmas nor schema (empty/minimal config)
  const checkPragmas = parsed.hasPragmas || !parsed.hasSchema;

  if (checkPragmas) {
    // SQLT001: journal_mode = WAL
    const jm = pm.get("journal_mode");
    const jmVal = (jm?.value || "").toUpperCase();
    if (!jm || jmVal !== "WAL") {
      add("SQLT001", {
        line: jm?.line || 1,
        target: "PRAGMA journal_mode",
        evidence: jm ? `journal_mode = ${jm.value} (non-WAL blocks concurrent readers/writers)` : "PRAGMA journal_mode = WAL is not configured (defaults to DELETE)",
        remediation: "Set `PRAGMA journal_mode = WAL;` on connection startup for concurrent readers + writer.",
      });
    }

    // SQLT002: busy_timeout >= 1000
    const bt = pm.get("busy_timeout");
    const btMs = bt ? parseIntSafe(bt.value) : null;
    if (btMs === null || btMs < 1000) {
      add("SQLT002", {
        line: bt?.line || 1,
        target: "PRAGMA busy_timeout",
        evidence: bt ? `busy_timeout = ${bt.value}ms (< 1000ms causes instant SQLITE_BUSY errors)` : "PRAGMA busy_timeout is missing (defaults to 0ms)",
        remediation: "Set `PRAGMA busy_timeout = 5000;` (or 5000–10000ms for web services).",
      });
    }

    // SQLT003: foreign_keys = ON
    const fk = pm.get("foreign_keys");
    if (!fk || parseBoolPragma(fk.value) !== true) {
      add("SQLT003", {
        line: fk?.line || 1,
        target: "PRAGMA foreign_keys",
        evidence: fk ? `foreign_keys = ${fk.value} (foreign key constraints ignored!)` : "PRAGMA foreign_keys = ON is missing (SQLite defaults to OFF per connection)",
        remediation: "Execute `PRAGMA foreign_keys = ON;` on every database connection.",
      });
    }

    // SQLT004 & SQLT005: synchronous
    const sync = pm.get("synchronous");
    const syncVal = (sync?.value || "").toUpperCase();
    if (sync && (syncVal === "OFF" || syncVal === "0")) {
      add("SQLT004", {
        line: sync.line,
        target: "PRAGMA synchronous",
        evidence: `PRAGMA synchronous = ${sync.value} disables fsync (OS crash or power loss will corrupt the database)`,
        remediation: "Set `PRAGMA synchronous = NORMAL;` in WAL mode (or FULL for financial-strict ledgers).",
      });
    } else if (
      jmVal === "WAL" &&
      (syncVal === "FULL" || syncVal === "2" || syncVal === "EXTRA" || syncVal === "3") &&
      profile !== "financial-strict"
    ) {
      add("SQLT005", {
        line: sync.line,
        target: "PRAGMA synchronous",
        evidence: `WAL mode with synchronous = ${sync.value} adds 2-5x write latency vs NORMAL`,
        remediation: "Use `PRAGMA synchronous = NORMAL;` in WAL mode for crash-safe durability with low write latency (keep FULL only for financial-strict).",
      });
    }

    // SQLT006: cache_size & temp_store = MEMORY
    const cs = pm.get("cache_size");
    const ts = pm.get("temp_store");
    const tsVal = (ts?.value || "").toUpperCase();
    if (!cs || (tsVal !== "MEMORY" && tsVal !== "2")) {
      add("SQLT006", {
        line: cs?.line || ts?.line || 1,
        target: "PRAGMA cache_size / temp_store",
        evidence: !cs
          ? "Missing PRAGMA cache_size (default ~2MB) and/or PRAGMA temp_store = MEMORY"
          : `PRAGMA temp_store = ${ts?.value || "DEFAULT"} (not MEMORY)`,
        remediation: "Configure `PRAGMA cache_size = -64000;` (64MB) and `PRAGMA temp_store = MEMORY;`.",
      });
    }

    // SQLT007: mmap_size (present and <= 4GB container-safe cap)
    const mm = pm.get("mmap_size");
    const mmBytes = mm ? parseIntSafe(mm.value) : null;
    if (mmBytes === null || mmBytes <= 0) {
      add("SQLT007", {
        line: mm?.line || 1,
        target: "PRAGMA mmap_size",
        evidence: "PRAGMA mmap_size is missing or disabled (0)",
        remediation: "Set `PRAGMA mmap_size = 268435456;` (256MB) to speed up hot read workloads.",
      });
    } else if (mmBytes > 4294967296) {
      add("SQLT007", {
        line: mm.line,
        target: "PRAGMA mmap_size",
        evidence: `PRAGMA mmap_size = ${mmBytes} (> 4GB risks container OOM/RSS pressure)`,
        remediation: "Cap `PRAGMA mmap_size` to <= 1073741824 (1GB) or 268435456 (256MB) inside containers.",
      });
    }

    // SQLT008: wal_autocheckpoint
    const wac = pm.get("wal_autocheckpoint");
    const wacPages = wac ? parseIntSafe(wac.value) : null;
    if (wacPages === null || wacPages <= 0) {
      add("SQLT008", {
        line: wac?.line || 1,
        target: "PRAGMA wal_autocheckpoint",
        evidence: wac ? `PRAGMA wal_autocheckpoint = ${wac.value} disables automatic checkpointing (unbounded -wal growth!)` : "PRAGMA wal_autocheckpoint is not explicitly configured",
        remediation: "Set `PRAGMA wal_autocheckpoint = 1000;` (4MB checkpoint interval at 4KB page size).",
      });
    }

    // SQLT013: journal_size_limit
    const jsl = pm.get("journal_size_limit");
    const jslVal = jsl ? parseIntSafe(jsl.value) : null;
    if (jslVal === null || jslVal < 0) {
      add("SQLT013", {
        line: jsl?.line || 1,
        target: "PRAGMA journal_size_limit",
        evidence: "PRAGMA journal_size_limit is missing (or negative), so oversized WAL files never truncate back down",
        remediation: "Set `PRAGMA journal_size_limit = 67108864;` (64MB) to bound WAL/journal disk footprint.",
      });
    }

    // SQLT015: trusted_schema = OFF
    const trs = pm.get("trusted_schema");
    if (!trs || parseBoolPragma(trs.value) !== false) {
      add("SQLT015", {
        line: trs?.line || 1,
        target: "PRAGMA trusted_schema",
        evidence: trs ? `PRAGMA trusted_schema = ${trs.value} allows untrusted views/triggers to execute risky functions` : "PRAGMA trusted_schema = OFF is missing",
        remediation: "Set `PRAGMA trusted_schema = OFF;` to harden against malicious view/trigger privilege escalation.",
      });
    }

    // SQLT016: PRAGMA optimize
    if (!pm.has("optimize")) {
      add("SQLT016", {
        line: 1,
        target: "PRAGMA optimize",
        evidence: "Missing periodic `PRAGMA optimize;` (query planner statistics may go stale)",
        remediation: "Run `PRAGMA optimize;` on connection close or periodic maintenance schedule.",
      });
    }

    // SQLT018: locking_mode = EXCLUSIVE
    const lm = pm.get("locking_mode");
    if (lm && lm.value.toUpperCase() === "EXCLUSIVE" && profile !== "desktop-local") {
      add("SQLT018", {
        line: lm.line,
        target: "PRAGMA locking_mode",
        evidence: "PRAGMA locking_mode = EXCLUSIVE locks out all other processes/workers",
        remediation: "Use `PRAGMA locking_mode = NORMAL;` for multi-process web/API workloads.",
      });
    }
  }

  // -------------------------------------------------------------------------
  // Schema / DDL Rules (SQLT009–SQLT012, SQLT014, SQLT017)
  // -------------------------------------------------------------------------
  if (parsed.hasSchema) {
    const secureDeleteOn = parseBoolPragma(pm.get("secure_delete")?.value) === true;

    for (const tbl of parsed.tables) {
      const tblLow = tbl.name.toLowerCase();
      const tblIndexes = parsed.indexes.filter((ix) => ix.table === tblLow);

      // SQLT009: Unindexed FOREIGN KEY columns
      for (const fk of tbl.foreignKeys) {
        const coveredByPk =
          tbl.primaryKeyCols.length >= fk.columns.length &&
          fk.columns.every((c, idx) => tbl.primaryKeyCols[idx] === c);
        const coveredByIdx = tblIndexes.some(
          (ix) => ix.columns.length >= fk.columns.length && fk.columns.every((c, idx) => ix.columns[idx] === c)
        );
        const coveredByUniqueCol =
          fk.columns.length === 1 &&
          tbl.columns.some((col) => col.name.toLowerCase() === fk.columns[0] && (col.isUnique || col.isPrimaryKey));

        if (!coveredByPk && !coveredByIdx && !coveredByUniqueCol) {
          const colsCsv = fk.columns.join(", ");
          add("SQLT009", {
            line: fk.line,
            target: `${tbl.name}(${colsCsv})`,
            evidence: `FOREIGN KEY (${colsCsv}) -> ${fk.refTable} has no covering leading index`,
            remediation: `Add \`CREATE INDEX idx_${tblLow}_${fk.columns.join("_")} ON ${tbl.name}(${colsCsv});\`.`,
          });
        }
      }

      // SQLT010: Missing STRICT
      if (!tbl.strict) {
        add("SQLT010", {
          line: tbl.line,
          target: tbl.name,
          evidence: `Table '${tbl.name}' omits STRICT (SQLite dynamic typing permits strings in INTEGER columns)`,
          remediation: `Append \`STRICT\` to \`CREATE TABLE ${tbl.name} (...) STRICT;\` (SQLite 3.37+).`,
        });
      }

      // SQLT012: AUTOINCREMENT overhead
      if (tbl.hasAutoincrement) {
        add("SQLT012", {
          line: tbl.line,
          target: tbl.name,
          evidence: `Table '${tbl.name}' uses AUTOINCREMENT (extra sqlite_sequence table lock & write overhead)`,
          remediation: "Use `INTEGER PRIMARY KEY` instead of `INTEGER PRIMARY KEY AUTOINCREMENT` unless monotonic non-reuse is strictly required.",
        });
      }

      // SQLT014: Missing explicit PRIMARY KEY OR VARCHAR(n) non-standard types
      if (!tbl.hasPrimaryKey) {
        add("SQLT014", {
          line: tbl.line,
          target: tbl.name,
          evidence: `Table '${tbl.name}' has no explicit PRIMARY KEY`,
          remediation: `Define an explicit \`id INTEGER PRIMARY KEY\` (or composite PRIMARY KEY) on '${tbl.name}'.`,
        });
      }
      const badVarcharCols = tbl.columns.filter((c) => /^VARCHAR\s*\(/i.test(c.rawType) || (c.type && !STANDARD_STRICT_TYPES.has(c.type) && !FLOAT_TYPE_RE.test(c.type)));
      if (badVarcharCols.length > 0) {
        add("SQLT014", {
          line: tbl.line,
          target: `${tbl.name}.${badVarcharCols[0].name}`,
          evidence: `Non-standard SQLite type(s) used: ${badVarcharCols.map((c) => `${c.name} ${c.rawType}`).join(", ")}`,
          remediation: "Use native SQLite STRICT types (`INTEGER`, `TEXT`, `REAL`, `BLOB`) instead of `VARCHAR(n)` / `DATETIME`.",
        });
      }

      for (const col of tbl.columns) {
        // SQLT011: Floating-point money column
        if (MONEY_COL_RE.test(col.name) && FLOAT_TYPE_RE.test(col.type)) {
          add("SQLT011", {
            line: col.line,
            target: `${tbl.name}.${col.name}`,
            evidence: `Monetary column '${tbl.name}.${col.name}' uses floating-point type '${col.rawType}' (IEEE-754 rounding drift)`,
            remediation: `Store minor currency units (cents) as \`${col.name}_cents INTEGER\` to guarantee exact arithmetic.`,
          });
        }

        // SQLT017: Sensitive PII / secret column without secure_delete = ON
        if (SENSITIVE_COL_RE.test(col.name) && !secureDeleteOn) {
          add("SQLT017", {
            line: col.line,
            target: `${tbl.name}.${col.name}`,
            evidence: `Sensitive column '${tbl.name}.${col.name}' present without PRAGMA secure_delete = ON (deleted pages retain plaintext residue)`,
            remediation: "Hash/encrypt sensitive values at the application layer (Argon2id/AES-GCM) and enable `PRAGMA secure_delete = ON;`.",
          });
        }
      }
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.line - b.line
  );

  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const dimDed = { concurrency: 0, durability: 0, schema: 0 };
  let totalPenalty = 0;
  for (const f of findings) {
    sevCounts[f.severity]++;
    const pen = SEVERITY_PENALTY[f.severity] || 5;
    totalPenalty += pen;
    dimDed[f.category] = (dimDed[f.category] || 0) + pen;
  }

  const score = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade = gradeFromScore(score);

  return {
    score,
    grade,
    profile,
    findings,
    summary: {
      totalFindings: findings.length,
      ...sevCounts,
      pragmaCount: parsed.pragmas.length,
      tableCount: parsed.tables.length,
      indexCount: parsed.indexes.length,
    },
    dimensions: {
      concurrency: Math.max(0, 100 - dimDed.concurrency),
      durability: Math.max(0, 100 - dimDed.durability),
      schema: Math.max(0, 100 - dimDed.schema),
    },
    parsed,
  };
}
