# SQLiteDoctor

Zero-dependency **SQLite 3 production concurrency (`WAL`), PRAGMA tuning, and DDL schema/index auditor** with a 4-profile production initializer (`web-wal`, `desktop-local`, `edge-high-write`, `financial-strict`), CI-ready CLI, and 100% offline bilingual (EN/ZH) browser workbench.

## Why SQLiteDoctor?
- **Stops `SQLITE_BUSY` & Silent Data Loss (`SQLT001–SQLT008`, `SQLT013`, `SQLT015–SQLT018`)**: Catches missing `WAL` mode, zero `busy_timeout`, disabled `foreign_keys`, fatal `synchronous = OFF`, WAL latency traps, disabled `wal_autocheckpoint` (unbounded `-wal` disk bloat), missing `journal_size_limit`, `trusted_schema`, `locking_mode = EXCLUSIVE`, and `secure_delete`.
- **Schema & Index Pitfall Detection (`SQLT009–SQLT012`, `SQLT014`)**: Catches unindexed `FOREIGN KEY` columns, missing `STRICT` tables, `REAL`/`FLOAT` monetary columns, unnecessary `AUTOINCREMENT`, missing explicit `PRIMARY KEY`, and non-standard `VARCHAR(n)` types.
- **4-Profile Production Initializer (`src/tuner.mjs`)**: Generates ready-to-run SQL, Node (`node:sqlite`), Python (`sqlite3`), and Go (`modernc.org/sqlite`) initialization snippets — all 4 profiles strictly score **100/100 Grade A+ (0 findings)**.

## Quick Start

```bash
# Run built-in SQLITE_BUSY + corruption bomb + unindexed FK demo
node bin/sqlitedoctor.mjs demo

# Generate production SQLite init SQL or Node/Python/Go snippet
node bin/sqlitedoctor.mjs tune --profile web-wal
node bin/sqlitedoctor.mjs tune --profile financial-strict --lang python

# Audit a migration or startup SQL file in CI (exits 2 on critical/high)
node bin/sqlitedoctor.mjs audit schema.sql --fail-on high --md

# Run full zero-dependency test suite
node --test
```

## License
MIT © 2026 Peng Zou
