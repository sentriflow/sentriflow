#!/usr/bin/env bun
/**
 * The rule table in packages/rules-default/README.md is generated from
 * `sentriflow --list-rules`, never hand-edited (decision 0002 point 6).
 *
 *   bun scripts/rule-table.ts           check; exit 1 on drift
 *   bun scripts/rule-table.ts --write   rewrite the table in place
 */

import { readFileSync, writeFileSync } from 'fs';
import { join } from 'path';

const ROOT = join(import.meta.dir, '..');
const CLI = join(ROOT, 'packages', 'cli', 'index.ts');

export const TABLE_FILE = 'packages/rules-default/README.md';
export const START = '<!-- rule-table:start -->';
export const END = '<!-- rule-table:end -->';

export interface ListedRule {
  id: string;
  level: string;
  vendors: string[];
  category: string;
  description: string;
}

export class RuleTableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RuleTableError';
  }
}

function asStrings(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  return [];
}

export function listRules(): ListedRule[] {
  const proc = Bun.spawnSync(['bun', CLI, '--no-config', '--list-rules', '--list-format', 'json'], {
    cwd: ROOT,
    stdout: 'pipe',
    stderr: 'pipe',
  });
  if (proc.exitCode !== 0) {
    throw new RuleTableError(`sentriflow --list-rules failed: ${proc.stderr.toString().trim()}`);
  }
  const parsed: unknown = JSON.parse(proc.stdout.toString());
  if (!Array.isArray(parsed)) throw new RuleTableError('--list-rules did not return a JSON array');
  return parsed.map((entry: unknown) => {
    const r = (entry ?? {}) as Record<string, unknown>;
    if (typeof r.id !== 'string') throw new RuleTableError('--list-rules entry without an id');
    return {
      id: r.id,
      level: typeof r.level === 'string' ? r.level : '',
      vendors: asStrings(r.vendor),
      category: asStrings(r.category).join(', '),
      description: typeof r.description === 'string' ? r.description : '',
    };
  });
}

const cell = (text: string): string => (text === '' ? '-' : text.replace(/\|/g, '\\|').replace(/\s+/g, ' ').trim());

export function renderTable(rules: ListedRule[]): string {
  const rows = rules.map(
    (r) => `| \`${r.id}\` | ${cell(r.vendors.join(', '))} | ${cell(r.level)} | ${cell(r.category)} | ${cell(r.description)} |`
  );
  return ['| Rule | Vendor | Severity | Category | Description |', '|---|---|---|---|---|', ...rows].join('\n');
}

/** Replace the text between the markers (line endings of the file are kept). */
export function replaceTable(text: string, table: string): string {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const start = text.indexOf(START);
  const end = text.indexOf(END);
  if (start < 0 || end < start) throw new RuleTableError(`${TABLE_FILE} is missing the rule-table markers`);
  const body = table.replace(/\n/g, eol);
  return `${text.slice(0, start + START.length)}${eol}${eol}${body}${eol}${eol}${text.slice(end)}`;
}

export function checkTable(): boolean {
  const text = readFileSync(join(ROOT, TABLE_FILE), 'utf8');
  return replaceTable(text, renderTable(listRules())) === text;
}

if (import.meta.main) {
  const path = join(ROOT, TABLE_FILE);
  const text = readFileSync(path, 'utf8');
  const next = replaceTable(text, renderTable(listRules()));
  if (process.argv.includes('--write')) {
    if (next !== text) writeFileSync(path, next);
    console.log(next !== text ? `updated ${TABLE_FILE}` : 'rule table up to date');
  } else if (next !== text) {
    console.error(`${TABLE_FILE}: rule table drifted from --list-rules. Run: bun scripts/rule-table.ts --write`);
    process.exit(1);
  } else {
    console.log('rule table matches --list-rules');
  }
}
