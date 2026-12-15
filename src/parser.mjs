/**
 * Zero-dependency SQLite 3 PRAGMA + DDL Schema/Index Parser.
 * Handles:
 *   - PRAGMA key = value; / PRAGMA key(value); / PRAGMA optimize; (with -- and /* *\/ comments)
 *   - CREATE [TEMP] TABLE [IF NOT EXISTS] name (...) [STRICT] [WITHOUT ROWID];
 *   - Column types, PRIMARY KEY, AUTOINCREMENT, inline REFERENCES, table-level FOREIGN KEY (...) REFERENCES ...
 *   - CREATE [UNIQUE] INDEX [IF NOT EXISTS] idx ON table (col1, col2, ...);
 */

/**
 * Strip SQL comments while preserving line count so line numbers remain exact.
 * @param {string} sql
 * @returns {string}
 */
export function stripSqlCommentsPreserveLines(sql) {
  let out = "";
  let i = 0;
  const n = sql.length;
  let inSingle = false;
  let inDouble = false;
  while (i < n) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (inSingle) {
      out += ch;
      if (ch === "'" && next === "'") {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i++;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"') inDouble = false;
      i++;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === "-" && next === "-") {
      while (i < n && sql[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      out += "  ";
      while (i < n && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out += sql[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < n) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function unquoteIdent(id) {
  return String(id ?? "").trim().replace(/^["`\[\]]+|["`\[\]]+$/g, "");
}

function splitTopLevelCommas(body) {
  const parts = [];
  let cur = "";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (inSingle) {
      cur += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      cur += ch;
    } else if (ch === '"') {
      inDouble = true;
      cur += ch;
    } else if (ch === "(") {
      depth++;
      cur += ch;
    } else if (ch === ")") {
      depth = Math.max(0, depth - 1);
      cur += ch;
    } else if (ch === "," && depth === 0) {
      parts.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") line++;
  }
  return line;
}

/**
 * Split comment-stripped SQL into statements with starting line numbers.
 * @param {string} cleanSql
 */
function splitStatements(cleanSql) {
  const stmts = [];
  let start = 0;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < cleanSql.length; i++) {
    const ch = cleanSql[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === ";" && depth === 0) {
      const raw = cleanSql.slice(start, i);
      const trimmed = raw.trim();
      if (trimmed) {
        const leadingWs = raw.length - raw.trimStart().length;
        stmts.push({ text: trimmed, line: lineNumberAt(cleanSql, start + leadingWs) });
      }
      start = i + 1;
    }
  }
  const tail = cleanSql.slice(start);
  if (tail.trim()) {
    const leadingWs = tail.length - tail.trimStart().length;
    stmts.push({ text: tail.trim(), line: lineNumberAt(cleanSql, start + leadingWs) });
  }
  return stmts;
}

/**
 * Parse SQLite PRAGMA statements and DDL schema (tables, columns, FKs, indexes).
 * @param {string} rawSql
 */
export function parseSqliteInput(rawSql) {
  const normalized = String(rawSql ?? "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const cleanSql = stripSqlCommentsPreserveLines(normalized);
  const stmts = splitStatements(cleanSql);

  /** @type {Array<{key: string, value: string, line: number}>} */
  const pragmas = [];
  /** @type {Map<string, {key: string, value: string, line: number}>} */
  const pragmaMap = new Map();
  /** @type {Array<{name: string, line: number, strict: boolean, withoutRowid: boolean, hasPrimaryKey: boolean, hasAutoincrement: boolean, columns: Array<{name: string, type: string, rawType: string, isPrimaryKey: boolean, isAutoincrement: boolean, isUnique: boolean, references: string|null, line: number}>, foreignKeys: Array<{columns: string[], refTable: string, line: number}>, primaryKeyCols: string[]}>} */
  const tables = [];
  /** @type {Array<{name: string, table: string, unique: boolean, columns: string[], line: number}>} */
  const indexes = [];

  for (const stmt of stmts) {
    const txt = stmt.text;

    // 1. PRAGMA parsing: PRAGMA [schema.]key = val | PRAGMA key(val) | PRAGMA optimize
    const pm = txt.match(
      /^PRAGMA\s+(?:[A-Za-z0-9_]+\.)?([A-Za-z0-9_]+)(?:\s*(?:=\s*([^\s;()]+|'[^']*'|"[^"]*")|\(\s*([^)]*?)\s*\)))?$/i
    );
    if (pm) {
      const key = pm[1].toLowerCase();
      const rawVal = pm[2] !== undefined ? pm[2] : pm[3] !== undefined ? pm[3] : "";
      const value = rawVal.trim().replace(/^['"]|['"]$/g, "");
      const entry = { key, value, line: stmt.line };
      pragmas.push(entry);
      pragmaMap.set(key, entry);
      continue;
    }

    // 2. CREATE TABLE parsing
    const tm = txt.match(
      /^CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[A-Za-z0-9_"]+\.)?("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_]+)\s*\(([\s\S]*)\)\s*([\s\S]*)$/i
    );
    if (tm) {
      const tableName = unquoteIdent(tm[1]);
      const body = tm[2];
      const suffix = (tm[3] || "").toUpperCase();
      const strict = /\bSTRICT\b/.test(suffix);
      const withoutRowid = /\bWITHOUT\s+ROWID\b/.test(suffix);

      const cols = [];
      const foreignKeys = [];
      let primaryKeyCols = [];
      let hasPrimaryKey = false;
      let hasAutoincrement = false;

      const items = splitTopLevelCommas(body);
      for (const rawItem of items) {
        const item = rawItem.trim();
        if (!item) continue;

        // Table-level PRIMARY KEY (...)
        const tpk = item.match(/^(?:CONSTRAINT\s+\S+\s+)?PRIMARY\s+KEY\s*\(([^)]+)\)/i);
        if (tpk) {
          hasPrimaryKey = true;
          primaryKeyCols = tpk[1]
            .split(",")
            .map((c) => unquoteIdent(c.trim().split(/\s+/)[0]).toLowerCase())
            .filter(Boolean);
          continue;
        }

        // Table-level FOREIGN KEY (...) REFERENCES target(...)
        const tfk = item.match(
          /^(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_]+)/i
        );
        if (tfk) {
          const fkCols = tfk[1]
            .split(",")
            .map((c) => unquoteIdent(c.trim()).toLowerCase())
            .filter(Boolean);
          foreignKeys.push({ columns: fkCols, refTable: unquoteIdent(tfk[2]), line: stmt.line });
          continue;
        }

        // Skip standalone CHECK / UNIQUE table constraints
        if (/^(?:CONSTRAINT\s+\S+\s+)?(?:UNIQUE|CHECK)\s*\(/i.test(item)) {
          continue;
        }

        // Column definition
        const cm = item.match(/^("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_]+)\s*([\s\S]*)$/);
        if (cm) {
          const colName = unquoteIdent(cm[1]);
          const rest = cm[2].trim();
          const typeMatch = rest.match(/^([A-Za-z]+(?:\s+(?:PRECISION|VARYING))?(?:\s*\(\s*\d+(?:\s*,\s*\d+)?\s*\))?)/i);
          let rawType = "";
          if (typeMatch) {
            const candidate = typeMatch[1].trim();
            if (!/^(?:PRIMARY|NOT|NULL|UNIQUE|CHECK|DEFAULT|REFERENCES|COLLATE|GENERATED|CONSTRAINT)\b/i.test(candidate)) {
              rawType = candidate;
            }
          }
          const baseType = rawType.replace(/\([^)]*\)/g, "").trim().toUpperCase();
          const isPk = /\bPRIMARY\s+KEY\b/i.test(rest);
          const isAuto = /\bAUTOINCREMENT\b/i.test(rest);
          const isUniq = /\bUNIQUE\b/i.test(rest);
          const refM = rest.match(/\bREFERENCES\s+("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_]+)/i);
          const references = refM ? unquoteIdent(refM[1]) : null;
          if (isPk) {
            hasPrimaryKey = true;
            primaryKeyCols.push(colName.toLowerCase());
          }
          if (isAuto) hasAutoincrement = true;
          if (references) {
            foreignKeys.push({ columns: [colName.toLowerCase()], refTable: references, line: stmt.line });
          }
          cols.push({
            name: colName,
            type: baseType,
            rawType,
            isPrimaryKey: isPk,
            isAutoincrement: isAuto,
            isUnique: isUniq,
            references,
            line: stmt.line,
          });
        }
      }

      tables.push({
        name: tableName,
        line: stmt.line,
        strict,
        withoutRowid,
        hasPrimaryKey,
        hasAutoincrement,
        columns: cols,
        foreignKeys,
        primaryKeyCols,
      });
      continue;
    }

    // 3. CREATE INDEX parsing
    const im = txt.match(
      /^CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[A-Za-z0-9_"]+\.)?("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_]+)\s+ON\s+("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_]+)\s*\(([^)]+)\)/i
    );
    if (im) {
      const idxCols = im[4]
        .split(",")
        .map((c) => unquoteIdent(c.trim().split(/\s+/)[0]).toLowerCase())
        .filter(Boolean);
      indexes.push({
        name: unquoteIdent(im[2]),
        table: unquoteIdent(im[3]).toLowerCase(),
        unique: Boolean(im[1]),
        columns: idxCols,
        line: stmt.line,
      });
    }
  }

  return {
    pragmas,
    pragmaMap,
    tables,
    indexes,
    hasPragmas: pragmas.length > 0,
    hasSchema: tables.length > 0 || indexes.length > 0,
  };
}
