#!/usr/bin/env bun
/**
 * Rule counts in the README and docs come from `sentriflow --list-rules`,
 * never from hand-edited numbers (decision 0002 point 6).
 *
 * A count sits between markers:
 *   Markdown  <!-- rule-count:KEY -->261<!-- /rule-count -->
 *   MDX       {/* rule-count:KEY *\/}261{/* /rule-count *\/}
 * KEY is `total` (every default rule) or `vendor:<id>[+<id>...]` (rules that run
 * on a file of any of those vendors, e.g. `vendor:aruba-aoscx+aruba-wlc`).
 *
 * Hand-pasted CLI samples (`Total: N rules`, `Built-in rules    N`, `sf-default (N rules)`, `cisco-ios (N rules)`,
 * `juniper-junos (N rules)`) sit between sample markers placed outside the code fence:
 *   Markdown  <!-- rule-sample:start --> ... <!-- rule-sample:end -->
 *   MDX       {/* rule-sample:start *\/} ... {/* rule-sample:end *\/}
 * Only those counts are rewritten; sample rows are checked by tests/docs/doc-samples.test.ts.
 *
 *   bun scripts/rule-counts.ts           check; list drifted counts, exit 1 on drift
 *   bun scripts/rule-counts.ts --write   rewrite drifted counts in place
 */

import { readFileSync, writeFileSync } from 'fs';
import { join, relative } from 'path';

const ROOT = join(import.meta.dir, '..');
const CLI = join(ROOT, 'packages', 'cli', 'index.ts');

/** Files that carry rule counts. */
export const COUNTED_FILES = [
  'README.md',
  'packages/rules-default/README.md',
  'packages/vscode/README.md',
  'packages/docs/content/index.mdx',
  'packages/docs/content/guides/automating-network-compliance.mdx',
];

/** Files that carry CLI sample output with rule counts. */
export const SAMPLE_FILES = [
  'packages/cli/README.md',
  'packages/vscode/README.md',
  'packages/docs/content/cli/commands.mdx',
  'packages/docs/content/cli/configuration.mdx',
  'packages/docs/content/getting-started/vscode.mdx',
];

const SAMPLE_REGION =
  /((?:<!-- rule-sample:start -->|\{\/\* rule-sample:start \*\/\})[\s\S]*?)((?:<!-- rule-sample:end -->|\{\/\* rule-sample:end \*\/\}))/g;
const SAMPLE_TOTAL = /^(Total: )(\d+)( rules)(?=\r?$)/gm;
const SAMPLE_VERSION = /^(Built-in rules +)(\d+)(?=\r?$)/gm;
const SAMPLE_TREE = /\b(sf-default|cisco-ios|juniper-junos) \((\d+) rules\)/g;

function sampleKey(name: string): string {
  return name === 'sf-default' ? 'total' : `vendor:${name}`;
}

/** Rewrites the counts in the sample regions, leaving the rest of the text untouched. */
export function replaceSamples(text: string, count: (key: string) => number): string {
  return text.replace(SAMPLE_REGION, (_all, body: string, end: string) => {
    const next = body
      .replace(SAMPLE_TOTAL, (_m, a: string, _n: string, c: string) => `${a}${count('total')}${c}`)
      .replace(SAMPLE_VERSION, (_m, a: string) => `${a}${count('total')}`)
      .replace(SAMPLE_TREE, (_m, name: string) => `${name} (${count(sampleKey(name))} rules)`);
    return next + end;
  });
}

const MARKER =
  /(<!-- rule-count:([\w:+-]+) -->|\{\/\* rule-count:([\w:+-]+) \*\/\})(\d+)(<!-- \/rule-count -->|\{\/\* \/rule-count \*\/\})/g;

export interface CountMarker {
  key: string;
  value: number;
  /** 1-based line number. */
  line: number;
}

export class RuleCountError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RuleCountError';
  }
}

export function findMarkers(text: string): CountMarker[] {
  const markers: CountMarker[] = [];
  for (const m of text.matchAll(MARKER)) {
    const key = m[2] ?? m[3];
    const value = m[4];
    if (!key || value === undefined) continue;
    const line = text.slice(0, m.index).split('\n').length;
    markers.push({ key, value: Number(value), line });
  }
  return markers;
}

export function replaceMarkers(text: string, count: (key: string) => number): string {
  return text.replace(MARKER, (_all, open: string, k1?: string, k2?: string, _v?: string, close?: string) => {
    const key = k1 ?? k2 ?? '';
    return `${open}${count(key)}${close ?? ''}`;
  });
}

/** Rule ids that `sentriflow --list-rules` reports, optionally for one vendor. */
function listRuleIds(vendor?: string): string[] {
  const args = ['bun', CLI, '--no-config', '--list-rules', '--list-format', 'json'];
  if (vendor) args.push('--vendor', vendor);
  const proc = Bun.spawnSync(args, { cwd: ROOT, stdout: 'pipe', stderr: 'pipe' });
  if (proc.exitCode !== 0) {
    throw new RuleCountError(`sentriflow --list-rules failed: ${proc.stderr.toString().trim()}`);
  }
  const parsed: unknown = JSON.parse(proc.stdout.toString());
  if (!Array.isArray(parsed)) throw new RuleCountError('--list-rules did not return a JSON array');
  return parsed.map((r: unknown) => {
    const id = (r as { id?: unknown }).id;
    if (typeof id !== 'string') throw new RuleCountError('--list-rules entry without an id');
    return id;
  });
}

/** Resolves marker keys to counts, calling the CLI once per vendor. */
export function createCounter(): (key: string) => number {
  const cache = new Map<string, string[]>();
  const ids = (vendor?: string): string[] => {
    const k = vendor ?? '';
    let v = cache.get(k);
    if (!v) {
      v = listRuleIds(vendor);
      cache.set(k, v);
    }
    return v;
  };
  return (key: string): number => {
    if (key === 'total') return ids().length;
    const vendors = key.startsWith('vendor:') ? key.slice('vendor:'.length).split('+') : [];
    if (vendors.length === 0 || vendors.some((v) => v.length === 0)) {
      throw new RuleCountError(`unknown rule-count key "${key}"`);
    }
    return new Set(vendors.flatMap((v) => ids(v))).size;
  };
}

export interface Drift {
  file: string;
  line: number;
  key: string;
  found: number;
  expected: number;
}

export function checkCounts(count = createCounter()): Drift[] {
  const drifts: Drift[] = [];
  for (const file of SAMPLE_FILES) {
    const text = readFileSync(join(ROOT, file), 'utf8');
    const next = replaceSamples(text, count);
    if (next === text) continue;
    const a = text.split('\n');
    const b = next.split('\n');
    b.forEach((line, i) => {
      if (line !== a[i]) {
        const key = /^(Total:|Built-in rules)/.test(line) ? 'total' : sampleKey(/(sf-default|cisco-ios|juniper-junos)/.exec(line)?.[1] ?? '');
        drifts.push({
          file,
          line: i + 1,
          key,
          found: Number(/(\d+)(?: rules|\r?$)/.exec(a[i] ?? '')?.[1]),
          expected: Number(/(\d+)(?: rules|\r?$)/.exec(line)?.[1]),
        });
      }
    });
  }
  for (const file of COUNTED_FILES) {
    const text = readFileSync(join(ROOT, file), 'utf8');
    for (const m of findMarkers(text)) {
      const expected = count(m.key);
      if (m.value !== expected) drifts.push({ file, line: m.line, key: m.key, found: m.value, expected });
    }
  }
  return drifts;
}

if (import.meta.main) {
  const write = process.argv.includes('--write');
  const count = createCounter();
  if (write) {
    for (const file of [...COUNTED_FILES, ...SAMPLE_FILES]) {
      const path = join(ROOT, file);
      const text = readFileSync(path, 'utf8');
      const next = replaceSamples(replaceMarkers(text, count), count);
      if (next !== text) {
        writeFileSync(path, next);
        console.log(`updated ${relative(ROOT, path)}`);
      }
    }
  } else {
    const drifts = checkCounts(count);
    for (const d of drifts) {
      console.error(`${d.file}:${d.line}: rule-count:${d.key} is ${d.found}, --list-rules says ${d.expected}`);
    }
    if (drifts.length > 0) {
      console.error('Run: bun scripts/rule-counts.ts --write');
      process.exit(1);
    }
    console.log('rule counts match --list-rules');
  }
}
