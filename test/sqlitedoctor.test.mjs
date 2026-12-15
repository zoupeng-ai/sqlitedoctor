import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  analyzeSqlite,
  formatMarkdownReport,
  generateHardenedSql,
  generateLanguageSnippet,
  parseSqliteInput,
  PROFILES,
  RULE_CATALOG,
  stripSqlCommentsPreserveLines,
} from "../src/index.mjs";
import { buildDemoSql } from "../bin/sqlitedoctor.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("01. catalog defines exact 18 rules SQLT001-SQLT018", () => {
  const keys = Object.keys(RULE_CATALOG).sort();
  assert.equal(keys.length, 18);
  assert.equal(keys[0], "SQLT001");
  assert.equal(keys[17], "SQLT018");
});

test("02. stripSqlCommentsPreserveLines strips -- and /* */ while keeping line counts exact", () => {
  const src = "-- head\nPRAGMA journal_mode = WAL; /* inline\nmulti */\nPRAGMA foreign_keys = ON;";
  const stripped = stripSqlCommentsPreserveLines(src);
  assert.equal(stripped.split("\n").length, src.split("\n").length);
  assert.ok(!stripped.includes("inline"));
  assert.ok(stripped.includes("PRAGMA foreign_keys = ON;"));
});

test("03. parser handles PRAGMA = and PRAGMA() forms plus DDL tables, FKs, and indexes", () => {
  const sql = [
    "PRAGMA journal_mode = WAL;",
    "PRAGMA busy_timeout(5000);",
    "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE) STRICT;",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), FOREIGN KEY (user_id) REFERENCES users(id)) STRICT;",
    "CREATE INDEX idx_posts_user ON posts(user_id);",
  ].join("\n");
  const p = parseSqliteInput(sql);
  assert.equal(p.pragmaMap.get("journal_mode")?.value, "WAL");
  assert.equal(p.pragmaMap.get("busy_timeout")?.value, "5000");
  assert.equal(p.tables.length, 2);
  assert.equal(p.tables[0].strict, true);
  assert.equal(p.indexes.length, 1);
  assert.deepEqual(p.indexes[0].columns, ["user_id"]);
});

test("04. SQLT001 flags missing or non-WAL journal_mode", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = DELETE;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT001" && f.severity === "critical"));
});

test("05. SQLT002 flags missing or too-low busy_timeout (<1000ms)", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 250;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT002" && f.severity === "high"));
});

test("06. SQLT003 flags missing or disabled foreign_keys", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = OFF;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT003" && f.severity === "critical"));
});

test("07. SQLT004 flags corruption redline synchronous = OFF", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA synchronous = OFF;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT004" && f.severity === "critical"));
});

test("08. SQLT005 flags WAL + synchronous = FULL on web-wal but allows it on financial-strict", () => {
  const sql = generateHardenedSql("financial-strict", true);
  const webRep = analyzeSqlite(sql, { profile: "web-wal" });
  assert.ok(webRep.findings.some((f) => f.ruleId === "SQLT005"));
  const finRep = analyzeSqlite(sql, { profile: "financial-strict" });
  assert.equal(finRep.findings.length, 0);
  assert.equal(finRep.score, 100);
});

test("09. SQLT006 flags missing cache_size or temp_store = MEMORY", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA temp_store = FILE;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT006"));
});

test("10. SQLT007 flags missing or oversized (>4GB) mmap_size", () => {
  const rep1 = analyzeSqlite("PRAGMA journal_mode = WAL;");
  assert.ok(rep1.findings.some((f) => f.ruleId === "SQLT007"));
  const rep2 = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA mmap_size = 8589934592;");
  assert.ok(rep2.findings.some((f) => f.ruleId === "SQLT007" && f.evidence.includes("> 4GB")));
});

test("11. SQLT008 flags disabled wal_autocheckpoint = 0", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT008" && f.severity === "high"));
});

test("12. SQLT009 detects unindexed FOREIGN KEY column and passes once indexed", () => {
  const bad = "CREATE TABLE a (id INTEGER PRIMARY KEY) STRICT;\nCREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER NOT NULL REFERENCES a(id)) STRICT;";
  assert.ok(analyzeSqlite(bad).findings.some((f) => f.ruleId === "SQLT009" && f.severity === "high"));

  const good = bad + "\nCREATE INDEX idx_b_a_id ON b(a_id);";
  assert.equal(analyzeSqlite(good).findings.filter((f) => f.ruleId === "SQLT009").length, 0);
});

test("13. SQLT010 flags table missing STRICT keyword", () => {
  const rep = analyzeSqlite("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT010"));
});

test("14. SQLT011 flags REAL/FLOAT monetary columns and accepts INTEGER cents", () => {
  const bad = analyzeSqlite("CREATE TABLE invoices (id INTEGER PRIMARY KEY, total_amount REAL NOT NULL, price FLOAT) STRICT;");
  assert.equal(bad.findings.filter((f) => f.ruleId === "SQLT011").length, 2);

  const ok = analyzeSqlite("CREATE TABLE invoices (id INTEGER PRIMARY KEY, total_amount_cents INTEGER NOT NULL) STRICT;");
  assert.equal(ok.findings.filter((f) => f.ruleId === "SQLT011").length, 0);
});

test("15. SQLT012 flags unnecessary INTEGER PRIMARY KEY AUTOINCREMENT", () => {
  const rep = analyzeSqlite("CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT) STRICT;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT012"));
});

test("16. SQLT013 flags missing journal_size_limit", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT013"));
});

test("17. SQLT014 flags missing explicit PRIMARY KEY and non-standard VARCHAR(255)", () => {
  const rep = analyzeSqlite("CREATE TABLE raw_events (email VARCHAR(255), payload TEXT);");
  const f14 = rep.findings.filter((f) => f.ruleId === "SQLT014");
  assert.equal(f14.length, 2);
});

test("18. SQLT015 flags missing or enabled trusted_schema", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL; PRAGMA trusted_schema = ON;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT015" && f.severity === "high"));
});

test("19. SQLT016 flags missing PRAGMA optimize", () => {
  const rep = analyzeSqlite("PRAGMA journal_mode = WAL;");
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT016"));
});

test("20. SQLT017 flags sensitive password/token column without secure_delete = ON", () => {
  const bad = "CREATE TABLE auth (id INTEGER PRIMARY KEY, password TEXT NOT NULL, api_token TEXT) STRICT;";
  assert.ok(analyzeSqlite(bad).findings.some((f) => f.ruleId === "SQLT017" && f.severity === "high"));

  const ok = "PRAGMA secure_delete = ON;\n" + bad;
  assert.equal(analyzeSqlite(ok).findings.filter((f) => f.ruleId === "SQLT017").length, 0);
});

test("21. SQLT018 flags locking_mode = EXCLUSIVE on web-wal but allows desktop-local", () => {
  const sql = "PRAGMA journal_mode = WAL; PRAGMA locking_mode = EXCLUSIVE;";
  assert.ok(analyzeSqlite(sql, { profile: "web-wal" }).findings.some((f) => f.ruleId === "SQLT018"));
  assert.equal(analyzeSqlite(sql, { profile: "desktop-local" }).findings.filter((f) => f.ruleId === "SQLT018").length, 0);
});

test("22. ALL 4 tuner profiles round-trip through analyzer at strictly 100/100 Grade A+ (0 findings)", () => {
  for (const prof of Object.keys(PROFILES)) {
    const sql = generateHardenedSql(prof, true);
    const rep = analyzeSqlite(sql, { profile: prof });
    assert.equal(rep.findings.length, 0, `Profile ${prof} had findings: ${JSON.stringify(rep.findings)}`);
    assert.equal(rep.score, 100, `Profile ${prof} score was ${rep.score}`);
    assert.equal(rep.grade, "A+");
    assert.deepEqual(rep.dimensions, { concurrency: 100, durability: 100, schema: 100 });
  }
});

test("23. generateLanguageSnippet produces valid Node, Python, and Go init snippets", () => {
  assert.ok(generateLanguageSnippet("web-wal", "node").includes('from "node:sqlite"'));
  assert.ok(generateLanguageSnippet("web-wal", "python").includes("import sqlite3"));
  assert.ok(generateLanguageSnippet("web-wal", "go").includes('sql.Open("sqlite"'));
});

test("24. formatMarkdownReport renders score, dimensions, and findings table", () => {
  const rep = analyzeSqlite(buildDemoSql());
  const md = formatMarkdownReport(rep, "Demo Audit");
  assert.ok(md.includes("# Demo Audit"));
  assert.ok(md.includes("SQLT001"));
  assert.ok(md.includes("SQLT004"));
  assert.ok(md.includes("SQLT009"));
  assert.ok(md.includes("SQLT011"));
});

test("25. demo SQL triggers high-severity findings across all 3 dimensions", () => {
  const rep = analyzeSqlite(buildDemoSql());
  assert.equal(rep.score, 0);
  assert.equal(rep.grade, "F");
  assert.ok(rep.summary.critical >= 3);
  assert.ok(rep.dimensions.concurrency < 50);
  assert.ok(rep.dimensions.durability < 50);
  assert.ok(rep.dimensions.schema < 50);
});

test("26. CLI demo outputs JSON and exits 2 with --fail-on critical", () => {
  const out = execFileSync(process.execPath, [path.join(ROOT, "bin/sqlitedoctor.mjs"), "demo", "--json"], {
    encoding: "utf8",
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.score, 0);
  assert.ok(parsed.summary.totalFindings >= 12);

  let code = 0;
  try {
    execFileSync(process.execPath, [path.join(ROOT, "bin/sqlitedoctor.mjs"), "demo", "--fail-on", "critical"], {
      encoding: "utf8",
    });
  } catch (err) {
    code = err.status;
  }
  assert.equal(code, 2);
});

test("27. CLI tune generates 100/100 SQL and CLI audit exits 0 on clean vs 2 on leaky", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqlitedoctor-cli-"));
  try {
    const tuned = execFileSync(process.execPath, [path.join(ROOT, "bin/sqlitedoctor.mjs"), "tune", "--profile", "edge-high-write"], {
      encoding: "utf8",
    });
    const cleanFile = path.join(tmpDir, "clean.sql");
    const badFile = path.join(tmpDir, "bad.sql");
    fs.writeFileSync(cleanFile, tuned, "utf8");
    fs.writeFileSync(badFile, "PRAGMA synchronous = OFF;\n", "utf8");

    const okOut = execFileSync(
      process.execPath,
      [path.join(ROOT, "bin/sqlitedoctor.mjs"), "audit", cleanFile, "--profile", "edge-high-write", "--fail-on", "high"],
      { encoding: "utf8" }
    );
    assert.ok(okOut.includes("Score: 100/100"));

    let badCode = 0;
    try {
      execFileSync(
        process.execPath,
        [path.join(ROOT, "bin/sqlitedoctor.mjs"), "audit", badFile, "--fail-on", "critical"],
        { encoding: "utf8" }
      );
    } catch (err) {
      badCode = err.status;
    }
    assert.equal(badCode, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("28. composite PRIMARY KEY covering FK prefix satisfies SQLT009", () => {
  const sql = "CREATE TABLE a (id INTEGER PRIMARY KEY) STRICT;\nCREATE TABLE ab (a_id INTEGER NOT NULL REFERENCES a(id), b_id INTEGER NOT NULL, PRIMARY KEY (a_id, b_id)) STRICT;";
  const rep = analyzeSqlite(sql);
  assert.equal(rep.findings.filter((f) => f.ruleId === "SQLT009").length, 0);
});

test("29. UNIQUE FK column satisfies SQLT009 without extra secondary index", () => {
  const sql = "CREATE TABLE users (id INTEGER PRIMARY KEY) STRICT;\nCREATE TABLE profiles (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL UNIQUE REFERENCES users(id)) STRICT;";
  const rep = analyzeSqlite(sql);
  assert.equal(rep.findings.filter((f) => f.ruleId === "SQLT009").length, 0);
});

test("30. schema-only input skips PRAGMA defaults and audits only DDL rules", () => {
  const sql = "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT NOT NULL) STRICT;";
  const rep = analyzeSqlite(sql);
  assert.equal(rep.findings.length, 0);
  assert.equal(rep.score, 100);
});

test("31. quoted table and column identifiers parse cleanly", () => {
  const sql = 'CREATE TABLE "order_items" ("id" INTEGER PRIMARY KEY, "order_id" INTEGER REFERENCES "orders"("id"), "unit_price" REAL) STRICT;';
  const rep = analyzeSqlite(sql);
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT009"));
  assert.ok(rep.findings.some((f) => f.ruleId === "SQLT011"));
});

test("32. CLI --md flag outputs Markdown table", () => {
  const out = execFileSync(process.execPath, [path.join(ROOT, "bin/sqlitedoctor.mjs"), "demo", "--md"], {
    encoding: "utf8",
  });
  assert.ok(out.includes("| Rule | Severity | Target |"));
});

test("33. docs/index.html has zero external CDNs, zero fetch calls, zero external fonts, and valid inline ESM", () => {
  const html = fs.readFileSync(path.join(ROOT, "docs/index.html"), "utf8");
  assert.doesNotMatch(html, /https?:\/\/(?:cdn|unpkg|jsdelivr|cdnjs|fonts\.googleapis|fonts\.gstatic)/i);
  assert.doesNotMatch(html, /\bfetch\s*\(/);
  assert.ok(html.includes("viewBox="));
  assert.ok(html.includes("I18N"));

  const m = html.match(/<script type="module">([\s\S]*?)<\/script>/);
  assert.ok(m && m[1].length > 500);
  const tmpJs = path.join(os.tmpdir(), `sqlitedoctor-inline-${Date.now()}.mjs`);
  try {
    fs.writeFileSync(tmpJs, m[1], "utf8");
    execFileSync(process.execPath, ["--check", tmpJs], { encoding: "utf8" });
  } finally {
    if (fs.existsSync(tmpJs)) fs.unlinkSync(tmpJs);
  }
});

test("34. repo has zero .github/workflows and zero leaked workstation paths", () => {
  assert.equal(fs.existsSync(path.join(ROOT, ".github")), false);
  const badPath = "/" + "Users/" + "yuyue";
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === ".git" || ent.name === "node_modules") continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else assert.equal(fs.readFileSync(full, "utf8").includes(badPath), false, `Leaked local path in ${full}`);
    }
  };
  walk(ROOT);
});
