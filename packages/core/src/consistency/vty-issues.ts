import type { ConfigDocument } from '../engine/document';
import { symbolsFact } from '../symbols/fact';
import type { ConfigNode } from '../types/ConfigNode';
import type { ConsistencyVtyIssue } from './types';

export const lastSupportedVty = 99;

export type VtyFamily = NonNullable<ConsistencyVtyIssue['family']>;
export type VtySpan = { first: number; last: number };
type VtyBinding = VtySpan & { line: number; family: VtyFamily; acl: string; value: string };
type VtyUncertainty = VtySpan & { family?: VtyFamily };

export type VtyEvidence = {
  headers: Map<ConfigNode, VtySpan>;
  bindings: VtyBinding[];
  uncertain: VtyUncertainty[];
};

const includes = (span: VtySpan, line: number): boolean => span.first <= line && line <= span.last;

type IssueSources = { lines: number[]; acl?: string };
type IssueSpan = VtySpan & { acl?: string; lines: Set<number> };

function issueSpans(at: (line: number) => IssueSources | undefined, family?: VtyFamily): ConsistencyVtyIssue[] {
  const spans: IssueSpan[] = [];
  for (let line = 0; line <= lastSupportedVty; line++) {
    const sources = at(line);
    if (!sources) continue;
    const previous = spans.at(-1);
    // A shared declaration joins overlapping spans while preserving adjacent stanzas.
    if (previous?.last === line - 1 && previous.acl === sources.acl &&
        sources.lines.some((source) => previous.lines.has(source))) {
      previous.last = line;
      for (const source of sources.lines) previous.lines.add(source);
    } else {
      spans.push({ first: line, last: line, acl: sources.acl, lines: new Set(sources.lines) });
    }
  }
  return spans.map(({ first, last, acl, lines }) => {
    const range = first === last ? String(first) : `${first}-${last}`;
    const label = range.replace('-', '–');
    const sourceLines = [...lines].sort((a, b) => a - b);
    if (family && acl) {
      const protocol = family === 'ipv4' ? 'IPv4' : 'IPv6';
      return {
        kind: 'undefined', range, family, acl, lines: sourceLines,
        reason: `VTY ${label} references ${protocol} ACL ${acl}, which is not defined in this capture.`,
      };
    }
    return { kind: 'missing', range, lines: sourceLines, reason: `VTY ${label} has no inbound access-class.` };
  });
}

export function collectVtyIssues(document: ConfigDocument, evidence: VtyEvidence): ConsistencyVtyIssue[] {
  if (!evidence.headers.size) return [];
  const headers = [...evidence.headers].map(([node, span]) => ({ ...span, line: node.loc.startLine + 1 }));
  const missing = issueSpans((line) => {
    if (evidence.uncertain.some((span) => includes(span, line)) ||
        evidence.bindings.some((span) => includes(span, line))) return undefined;
    const covering = headers.filter((span) => includes(span, line));
    return covering.length ? { lines: covering.map((header) => header.line) } : undefined;
  });
  if (!evidence.bindings.length) return missing;

  const symbols = document.memo(symbolsFact);
  const undefinedAcls = (['ipv4', 'ipv6'] as const).flatMap((family) => {
    const bindings = evidence.bindings.filter((binding) => binding.family === family);
    const uncertain = evidence.uncertain.filter((span) => !span.family || span.family === family);
    const kind = family === 'ipv4' ? 'acl' : 'ipv6-acl';
    const names = new Set(bindings.map((binding) => binding.acl));
    const defined = new Set([...names].filter((acl) => symbols.isDefined(kind, acl)));
    return issueSpans((line) => {
      if (uncertain.some((span) => includes(span, line))) return undefined;
      const covering = bindings.filter((span) => includes(span, line));
      const binding = covering[0];
      if (!binding || defined.has(binding.acl) || covering.some((other) => other.value !== binding.value)) return undefined;
      return { acl: binding.acl, lines: covering.map((other) => other.line) };
    }, family);
  });
  return [...missing, ...undefinedAcls].sort((a, b) => parseInt(a.range, 10) - parseInt(b.range, 10));
}
