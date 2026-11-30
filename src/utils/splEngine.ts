import { RawLogEvent } from '../types/siem';

export interface SplExecutionResult {
  columns: string[];
  rows: Record<string, string | number>[];
  isAggregated: boolean;
  totalMatchedEvents: number;
  executionTimeMs: number;
  error?: string;
}

const FIELD_ALIASES: Record<string, keyof RawLogEvent> = {
  eventcode: 'eventCode',
  event_id: 'eventCode',
  eventid: 'eventCode',
  src_ip: 'srcIp',
  srcip: 'srcIp',
  source_ip: 'srcIp',
  accountname: 'user',
  username: 'user',
  mitre_id: 'mitreId',
  mitreid: 'mitreId',
  mitre_tactic: 'mitreTactic',
  commandline: 'commandLine',
  process: 'processName',
  processname: 'processName',
  _time: 'timestamp',
  raw: 'rawLine',
  rawline: 'rawLine',
  logontype: 'logonType',
};

function resolveField(event: RawLogEvent, fieldName: string): string {
  const lower = fieldName.toLowerCase();
  const key = FIELD_ALIASES[lower] ?? (fieldName as keyof RawLogEvent);
  const val = event[key];
  if (val === undefined || val === null) return '';
  return String(val);
}

function wildcardMatch(value: string, pattern: string): boolean {
  const cleanPattern = pattern.replace(/^["']|["']$/g, '');
  if (cleanPattern === '*') return true;
  if (!cleanPattern.includes('*')) {
    return value.toLowerCase() === cleanPattern.toLowerCase();
  }
  const escaped = cleanPattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

function matchesSearchClause(event: RawLogEvent, clause: string): boolean {
  const trimmed = clause.trim();
  if (!trimmed || trimmed === '*') return true;

  // Handle outer parentheses
  if (trimmed.startsWith('(') && trimmed.endsWith(')')) {
    // Verify balanced parens belong together
    let depth = 0;
    let isWrapped = true;
    for (let i = 0; i < trimmed.length - 1; i++) {
      if (trimmed[i] === '(') depth++;
      if (trimmed[i] === ')') depth--;
      if (depth === 0) {
        isWrapped = false;
        break;
      }
    }
    if (isWrapped) {
      return matchesSearchClause(event, trimmed.slice(1, -1));
    }
  }

  // Split by top-level OR
  const orParts = splitTopLevel(trimmed, /\s+OR\s+/i);
  if (orParts.length > 1) {
    return orParts.some((part) => matchesSearchClause(event, part));
  }

  // Tokenize top-level AND terms (respecting quotes and IN (...))
  const tokens = tokenizeAndTerms(trimmed);
  for (const token of tokens) {
    if (token.toUpperCase() === 'AND') continue;

    // Handle NOT prefix
    if (/^NOT\s+/i.test(token)) {
      if (matchesSearchClause(event, token.replace(/^NOT\s+/i, ''))) {
        return false;
      }
      continue;
    }

    // Handle field IN (val1, val2, ...)
    const inMatch = token.match(/^([a-zA-Z0-9_]+)\s+IN\s*\(([^)]+)\)$/i);
    if (inMatch) {
      const [, field, listStr] = inMatch;
      const val = resolveField(event, field);
      const candidates = listStr
        .split(',')
        .map((s) => s.trim().replace(/^["']|["']$/g, ''));
      if (!candidates.some((c) => wildcardMatch(val, c))) {
        return false;
      }
      continue;
    }

    // Handle field!=value or field=value
    const neqMatch = token.match(/^([a-zA-Z0-9_]+)!=(.+)$/);
    if (neqMatch) {
      const [, field, pattern] = neqMatch;
      const val = resolveField(event, field);
      if (wildcardMatch(val, pattern)) return false;
      continue;
    }

    const eqMatch = token.match(/^([a-zA-Z0-9_]+)=(.+)$/);
    if (eqMatch) {
      const [, field, pattern] = eqMatch;
      const val = resolveField(event, field);
      if (!wildcardMatch(val, pattern)) return false;
      continue;
    }

    // Free-text keyword search across rawLine and key fields
    const kw = token.replace(/^["']|["']$/g, '').toLowerCase();
    const searchable = `${event.rawLine} ${event.action} ${event.user} ${event.host} ${event.srcIp} ${event.eventCode} ${event.commandLine ?? ''} ${event.mitreId ?? ''}`.toLowerCase();
    if (!searchable.includes(kw)) {
      return false;
    }
  }

  return true;
}

function splitTopLevel(input: string, separatorRegex: RegExp): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inQuotes = false;
  let quoteChar = '';
  let lastIdx = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if ((ch === '"' || ch === "'") && input[i - 1] !== '\\') {
      if (!inQuotes) {
        inQuotes = true;
        quoteChar = ch;
      } else if (quoteChar === ch) {
        inQuotes = false;
      }
    } else if (!inQuotes) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      else if (depth === 0) {
        const rest = input.slice(i);
        const m = rest.match(new RegExp('^' + separatorRegex.source, separatorRegex.flags));
        if (m) {
          parts.push(input.slice(lastIdx, i));
          i += m[0].length - 1;
          lastIdx = i + 1;
        }
      }
    }
  }
  parts.push(input.slice(lastIdx));
  return parts.filter((p) => p.trim().length > 0);
}

function tokenizeAndTerms(input: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let depth = 0;
  let inQuotes = false;
  let quoteChar = '';

  const flush = () => {
    if (current.trim()) tokens.push(current.trim());
    current = '';
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if ((ch === '"' || ch === "'") && input[i - 1] !== '\\') {
      if (!inQuotes) {
        inQuotes = true;
        quoteChar = ch;
      } else if (quoteChar === ch) {
        inQuotes = false;
      }
      current += ch;
    } else if (!inQuotes) {
      if (ch === '(') {
        depth++;
        current += ch;
      } else if (ch === ')') {
        depth = Math.max(0, depth - 1);
        current += ch;
      } else if (depth === 0 && /\s/.test(ch)) {
        // Check if "IN (" follows
        const upcoming = input.slice(i).trimStart();
        if (/^IN\s*\(/i.test(upcoming) && !/\s/.test(current)) {
          current += ' ';
        } else {
          flush();
        }
      } else {
        current += ch;
      }
    } else {
      current += ch;
    }
  }
  flush();

  // Merge "NOT" with following token if separated
  const merged: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].toUpperCase() === 'NOT' && i + 1 < tokens.length) {
      merged.push(`NOT ${tokens[i + 1]}`);
      i++;
    } else {
      merged.push(tokens[i]);
    }
  }
  return merged;
}

function splitPipes(query: string): string[] {
  const stages: string[] = [];
  let current = '';
  let inQuotes = false;
  let quoteChar = '';

  for (let i = 0; i < query.length; i++) {
    const ch = query[i];
    if ((ch === '"' || ch === "'") && query[i - 1] !== '\\') {
      if (!inQuotes) {
        inQuotes = true;
        quoteChar = ch;
      } else if (quoteChar === ch) {
        inQuotes = false;
      }
      current += ch;
    } else if (!inQuotes && ch === '|') {
      stages.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) stages.push(current.trim());
  return stages;
}

export function executeSplQuery(
  query: string,
  dataset: RawLogEvent[]
): SplExecutionResult {
  const t0 = performance.now();
  const trimmed = query.trim();
  if (!trimmed) {
    return {
      columns: ['timestamp', 'host', 'eventCode', 'user', 'srcIp', 'action', 'severity'],
      rows: [],
      isAggregated: false,
      totalMatchedEvents: 0,
      executionTimeMs: 0,
      error: 'Enter an SPL query (e.g., index=win_security EventCode=4625 | stats count by src_ip, user).',
    };
  }

  try {
    const stages = splitPipes(trimmed);
    const baseSearch = stages[0].replace(/^search\s+/i, '');
    const matchedEvents = dataset.filter((evt) => matchesSearchClause(evt, baseSearch));
    const totalMatchedEvents = matchedEvents.length;

    let currentRows: Record<string, string | number>[] = matchedEvents.map((e) => ({
      timestamp: e.timestamp,
      _time: e.timestamp,
      host: e.host,
      index: e.index,
      sourcetype: e.sourcetype,
      eventCode: e.eventCode,
      EventCode: e.eventCode,
      action: e.action,
      user: e.user,
      src_ip: e.srcIp,
      srcIp: e.srcIp,
      severity: e.severity,
      status: e.status,
      mitre_id: e.mitreId ?? '—',
      mitreId: e.mitreId ?? '—',
      mitreTactic: e.mitreTactic ?? '—',
      commandLine: e.commandLine ?? '',
      processName: e.processName ?? '',
      rawLine: e.rawLine,
    }));

    let isAggregated = false;
    let explicitColumns: string[] | null = null;

    for (let i = 1; i < stages.length; i++) {
      const stage = stages[i];
      const cmdMatch = stage.match(/^([a-zA-Z]+)\s*(.*)$/);
      if (!cmdMatch) continue;
      const cmd = cmdMatch[1].toLowerCase();
      const args = cmdMatch[2].trim();

      if (cmd === 'search') {
        const kw = args.replace(/^["']|["']$/g, '').toLowerCase();
        currentRows = currentRows.filter((row) =>
          Object.values(row).some((v) => String(v).toLowerCase().includes(kw))
        );
      } else if (cmd === 'stats') {
        isAggregated = true;
        // Support: stats count [by f1, f2] or stats dc(field) as alias [by ...]
        const byMatch = args.match(/^(.*?)\s+by\s+(.+)$/i);
        const aggSpec = byMatch ? byMatch[1].trim() : args;
        const groupFields = byMatch
          ? byMatch[2].split(',').map((f) => f.trim())
          : [];

        const groups = new Map<string, Record<string, string | number>[]>();
        for (const row of currentRows) {
          const key = groupFields.map((gf) => String(row[gf] ?? row[gf.toLowerCase()] ?? 'unknown')).join('||');
          const list = groups.get(key) ?? [];
          list.push(row);
          groups.set(key, list);
        }

        const aggRows: Record<string, string | number>[] = [];
        const cols: string[] = [...groupFields];
        const wantsDc = aggSpec.match(/dc\(([a-zA-Z0-9_]+)\)(?:\s+as\s+([a-zA-Z0-9_]+))?/i);
        const wantsValues = aggSpec.match(/values\(([a-zA-Z0-9_]+)\)(?:\s+as\s+([a-zA-Z0-9_]+))?/i);
        const wantsCount = /\bcount\b/i.test(aggSpec);

        if (wantsCount) cols.push('count');
        if (wantsDc) cols.push(wantsDc[2] ?? `dc(${wantsDc[1]})`);
        if (wantsValues) cols.push(wantsValues[2] ?? `values(${wantsValues[1]})`);

        for (const [, rowsInGroup] of groups.entries()) {
          const out: Record<string, string | number> = {};
          const sample = rowsInGroup[0];
          for (const gf of groupFields) {
            out[gf] = sample[gf] ?? sample[gf.toLowerCase()] ?? 'unknown';
          }
          if (wantsCount) {
            out['count'] = rowsInGroup.length;
          }
          if (wantsDc) {
            const target = wantsDc[1];
            const colName = wantsDc[2] ?? `dc(${target})`;
            const uniq = new Set(rowsInGroup.map((r) => String(r[target] ?? r[target.toLowerCase()] ?? '')));
            out[colName] = uniq.size;
          }
          if (wantsValues) {
            const target = wantsValues[1];
            const colName = wantsValues[2] ?? `values(${target})`;
            const uniq = Array.from(
              new Set(rowsInGroup.map((r) => String(r[target] ?? r[target.toLowerCase()] ?? '')).filter(Boolean))
            );
            out[colName] = uniq.join(', ');
          }
          aggRows.push(out);
        }

        currentRows = aggRows;
        explicitColumns = cols;
      } else if (cmd === 'where') {
        const cmpMatch = args.match(/^([a-zA-Z0-9_]+)\s*(>=|<=|!=|==|=|>|<)\s*(.+)$/);
        if (cmpMatch) {
          const [, field, op, rawRight] = cmpMatch;
          const rightClean = rawRight.trim().replace(/^["']|["']$/g, '');
          const rightNum = Number(rightClean);

          currentRows = currentRows.filter((row) => {
            const leftRaw = row[field] ?? row[field.toLowerCase()] ?? '';
            const leftNum = Number(leftRaw);
            const bothNumeric = !Number.isNaN(leftNum) && !Number.isNaN(rightNum) && rightClean !== '';

            if (bothNumeric) {
              if (op === '>=') return leftNum >= rightNum;
              if (op === '<=') return leftNum <= rightNum;
              if (op === '>') return leftNum > rightNum;
              if (op === '<') return leftNum < rightNum;
              if (op === '==' || op === '=') return leftNum === rightNum;
              if (op === '!=') return leftNum !== rightNum;
            } else {
              const l = String(leftRaw).toLowerCase();
              const r = rightClean.toLowerCase();
              if (op === '==' || op === '=') return l === r;
              if (op === '!=') return l !== r;
            }
            return true;
          });
        }
      } else if (cmd === 'sort') {
        const desc = args.startsWith('-');
        const field = args.replace(/^[+-]\s*/, '').split(',')[0].trim();
        currentRows = [...currentRows].sort((a, b) => {
          const va = a[field] ?? a[field.toLowerCase()] ?? '';
          const vb = b[field] ?? b[field.toLowerCase()] ?? '';
          const na = Number(va);
          const nb = Number(vb);
          let cmp = 0;
          if (!Number.isNaN(na) && !Number.isNaN(nb)) {
            cmp = na - nb;
          } else {
            cmp = String(va).localeCompare(String(vb));
          }
          return desc ? -cmp : cmp;
        });
      } else if (cmd === 'head') {
        const limit = parseInt(args, 10);
        if (!Number.isNaN(limit) && limit > 0) {
          currentRows = currentRows.slice(0, limit);
        }
      } else if (cmd === 'rename') {
        const renameMatch = args.match(/^([a-zA-Z0-9_]+)\s+as\s+([a-zA-Z0-9_]+)$/i);
        if (renameMatch) {
          const [, oldName, newName] = renameMatch;
          currentRows = currentRows.map((row) => {
            const copy = { ...row };
            if (oldName in copy) {
              copy[newName] = copy[oldName];
              delete copy[oldName];
            }
            return copy;
          });
          if (explicitColumns) {
            explicitColumns = explicitColumns.map((c) => (c === oldName ? newName : c));
          }
        }
      } else if (cmd === 'table') {
        const requestedCols = args.split(',').map((c) => c.trim()).filter(Boolean);
        explicitColumns = requestedCols;
        currentRows = currentRows.map((row) => {
          const projected: Record<string, string | number> = {};
          for (const col of requestedCols) {
            projected[col] = row[col] ?? row[col.toLowerCase()] ?? '—';
          }
          return projected;
        });
      }
    }

    const defaultColumns = ['timestamp', 'host', 'eventCode', 'user', 'src_ip', 'action', 'severity', 'mitre_id'];
    const columns =
      explicitColumns ??
      (currentRows.length > 0
        ? defaultColumns.filter((c) => c in currentRows[0])
        : defaultColumns);

    const t1 = performance.now();
    return {
      columns,
      rows: currentRows,
      isAggregated,
      totalMatchedEvents,
      executionTimeMs: Math.max(1, Math.round(t1 - t0)),
    };
  } catch (err) {
    return {
      columns: [],
      rows: [],
      isAggregated: false,
      totalMatchedEvents: 0,
      executionTimeMs: 1,
      error: err instanceof Error ? err.message : 'Unable to parse SPL query.',
    };
  }
}
