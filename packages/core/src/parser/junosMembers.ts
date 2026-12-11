// Side metadata keeps the public AST and its serialized form unchanged.
import type { ConfigNode } from '../types/ConfigNode';
import { lexLine, type Word } from './lexLine';

export interface MemberSpan {
  readonly line: number;
  readonly start: number;
  readonly end: number;
}

type MemberCapture = readonly MemberSpan[] | { readonly unresolvedLine: number };
const members = new WeakMap<ConfigNode, MemberCapture>();
const emptied = new WeakSet<ConfigNode>();

export function rememberEmptyJunosValue(node: ConfigNode): void {
  emptied.add(node);
}

export const emptyJunosValue = (node: ConfigNode): boolean => emptied.has(node);

// Scan between the brackets so compact forms and quoted names keep the
// physical word boundaries. The range excludes both delimiters.
export function junosListWords(line: string, start: number, end: number): Word[] {
  return lexLine(line.slice(start, end)).words.map((word) => ({
    ...word, start: word.start + start, end: word.end + start,
  }));
}

export function rememberJunosMembers(node: ConfigNode, indices: readonly number[], lines: readonly string[], base: number): void {
  const spans: MemberSpan[] = [];
  let unmatchedLine: number | undefined;
  const expected = node.words.slice(1).filter((w) => w.quoted || (w.text !== '[' && w.text !== ']'));
  for (const index of new Set(indices)) {
    const line = lines[index] ?? '';
    const words = lexLine(line).words;
    const last = words.at(-1);
    if (!last) continue;
    // The trie lists only terminal values. A name may itself be the keyword.
    const open = line[last.end - 1] === ']' ? words.findLast((w) => line[w.start] === '[') : undefined;
    const values = open ? junosListWords(line, open.start + 1, last.end - 1) : [last];
    for (const word of values) {
      // An individual member may have been deleted or deactivated.
      if (word.text !== expected[spans.length]?.text) {
        // The set tokenizer collapses spaces inside a bracketed token. Do
        // not project a differently named group from that normalized text.
        if (open && word.quoted && word.text.replace(/\s+/g, ' ') === expected[spans.length]?.text) {
          members.set(node, { unresolvedLine: base + index });
          return;
        }
        unmatchedLine ??= base + index;
        continue;
      }
      spans.push({ line: base + index, start: word.start, end: word.end });
    }
  }
  // A failed match must never fall back to the last physical set command.
  members.set(node, spans.length === expected.length ? spans : { unresolvedLine: unmatchedLine ?? node.loc.startLine });
}

export const junosMemberSpans = (node: ConfigNode): MemberCapture | undefined => members.get(node);
