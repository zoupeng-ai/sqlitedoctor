# SQLiteDoctor Launch Kit

## Positioning
**SQLiteDoctor** is a zero-dependency SQLite 3 production concurrency (WAL), PRAGMA tuning, and DDL schema/index auditor with a 4-profile production initializer and 100% offline bilingual (EN/ZH) browser workbench.

## One-Liner
> Audit SQLite PRAGMAs and DDL schemas in 10ms — prevent `SQLITE_BUSY`, silent foreign-key loss, `synchronous=OFF` corruption, unbounded WAL bloat, float money, and unindexed FKs before production.

## Quick Commands
```bash
node bin/sqlitedoctor.mjs demo
node bin/sqlitedoctor.mjs tune --profile financial-strict
node --test
```
