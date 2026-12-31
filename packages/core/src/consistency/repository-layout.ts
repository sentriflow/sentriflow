import { matchSegment, validGroupLabel, validMemberPath, wildcardMatch, type PeerMember } from './grouping';
import { ConsistencyPolicyError, isRecord, rejectDuplicateKeys } from './policy';

export const MAX_REPOSITORY_LAYOUT_BYTES = 256 * 1024;
export const REPOSITORY_LAYOUT_FILE = '.sentriflow-layout.json';

export interface RepositoryLayout {
  version: 1;
  patterns: string[];
  groupBy: string[];
  exclude: string[];
}

export interface LayoutMatch {
  path: string;
  status: 'excluded' | 'unmatched' | 'ambiguous' | 'mapped' | 'incomplete';
  attributes: Record<string, string>;
  peerGroup?: string;
  reason?: string;
  pattern?: string;
}

const capture = /^\{([A-Za-z][A-Za-z0-9_-]{0,63})\}$/;
const fileCapture = /^(\{[A-Za-z][A-Za-z0-9_-]{0,63}\}|\*)\.(\*|[^*?{}]+)$/;

function parseList(input: Record<string, unknown>, key: string): string[] {
  if (!Object.hasOwn(input, key)) return [];
  const list = input[key];
  if (!Array.isArray(list) || list.length > 128) {
    throw new ConsistencyPolicyError(`Layout ${key} must be an array of up to 128 strings.`);
  }
  const seen = new Set<string>();
  const result = [];
  for (const item of list) {
    if (!validMemberPath(item) || item.split('/').length > 64 || (key === 'groupBy' && item.includes('/'))) {
      throw new ConsistencyPolicyError(`Invalid layout ${key} entry ${result.length + 1}. Use relative paths with / separators and no empty segments or traversal.`);
    }
    const unique = key === 'exclude' ? item.toLowerCase() : item;
    if (seen.has(unique)) throw new ConsistencyPolicyError(`Layout ${key} entries must be unique.`);
    seen.add(unique);
    result.push(item);
  }
  return result;
}

function segmentToken(segment: string, last: boolean) {
  const file = last && fileCapture.exec(segment);
  const token = file ? file[1]! : segment;
  const field = capture.exec(token)?.[1];
  return { field, skip: token === '*', suffix: file ? file[2] : undefined };
}

export function parseRepositoryLayout(input: unknown): RepositoryLayout {
  if (!isRecord(input) || !Object.hasOwn(input, 'version') || input.version !== 1 ||
      Object.keys(input).some(key => !['version', 'patterns', 'groupBy', 'exclude'].includes(key))) {
    throw new ConsistencyPolicyError('Repository layout requires version 1 and supports patterns, groupBy and exclude.');
  }
  const patterns = parseList(input, 'patterns');
  const groupBy = parseList(input, 'groupBy');
  const exclude = parseList(input, 'exclude');
  const fields = new Set<string>();
  for (const [index, pattern] of patterns.entries()) {
    const segments = pattern.split('/');
    const names = new Set<string>();
    for (const [i, part] of segments.entries()) {
      const { field, skip } = segmentToken(part, i === segments.length - 1);
      if (field) {
        if (!validGroupLabel(field) || names.has(field)) {
          throw new ConsistencyPolicyError(`Layout pattern ${index + 1} has a reserved or repeated field {${field}}.`);
        }
        fields.add(field);
        names.add(field);
      } else if (part.includes('}{')) {
        throw new ConsistencyPolicyError(`Layout pattern ${index + 1}, segment ${i + 1} has adjacent fields. Use one field per folder, for example {site}/{role}/{device}.*.`);
      } else if (!skip && /[{}*?]/.test(part)) {
        throw new ConsistencyPolicyError(`Layout pattern ${index + 1}, segment ${i + 1} must be literal text, *, {field} or a filename like {device}.*.`);
      }
    }
  }
  for (const field of groupBy) {
    if (!fields.has(field)) throw new ConsistencyPolicyError(`Layout groupBy field "${field}" is missing from every pattern.`);
  }
  for (const pattern of exclude) {
    if (pattern.split('/').some(part => part.includes('**') && part !== '**')) {
      throw new ConsistencyPolicyError('Use ** as a whole exclusion segment, for example **/history/**.');
    }
  }
  return { version: 1, patterns, groupBy, exclude };
}

/** Check for duplicate keys before an exclusion or mapping can silently replace another. */
export function parseRepositoryLayoutJson(text: string): RepositoryLayout {
  if (text.length > MAX_REPOSITORY_LAYOUT_BYTES || new TextEncoder().encode(text).byteLength > MAX_REPOSITORY_LAYOUT_BYTES) {
    throw new ConsistencyPolicyError('Repository layout exceeds 256 KiB.');
  }
  const source = text.replace(/^\uFEFF/, '');
  let value: unknown;
  try { value = JSON.parse(source); }
  catch { throw new ConsistencyPolicyError('Repository layout is not valid JSON.'); }
  try { rejectDuplicateKeys(source); }
  catch { throw new ConsistencyPolicyError('Repository layout object keys must be unique.'); }
  return parseRepositoryLayout(value);
}

/** A directory match excludes its subtree even when the host already enumerated all files. */
export function matchLayoutExclusion(layout: RepositoryLayout, path: string): string | undefined {
  const parts = path.toLowerCase().split(/[\\/]/);
  return layout.exclude.find(pattern => {
    const tokens = pattern.toLowerCase().split('/');
    if (tokens.at(-1) !== '**') tokens.push('**');
    return wildcardMatch(parts, tokens, '**', matchSegment);
  });
}

export function isLayoutExcluded(layout: RepositoryLayout, path: string): boolean {
  return matchLayoutExclusion(layout, path) !== undefined;
}

function attributesFor(pattern: string, parts: string[]): Record<string, string> | undefined {
  const tokens = pattern.split('/');
  if (tokens.length !== parts.length) return;
  const attributes: Record<string, string> = {};
  for (const [i, part] of parts.entries()) {
    const token = tokens[i]!;
    const { field, skip, suffix } = segmentToken(token, i === parts.length - 1);
    let value = part;
    if (suffix) {
      const dot = suffix === '*' ? part.lastIndexOf('.') : part.length - suffix.length - 1;
      if (dot <= 0 || dot === part.length - 1 || (suffix !== '*' && !part.endsWith('.' + suffix))) return;
      value = part.slice(0, dot);
    }
    if (field) attributes[field] = value;
    else if (!skip && token !== value) return;
  }
  return attributes;
}

/** Evaluate every applicable layout. Pattern order must never determine policy scope. */
export function mapLayoutPath(layout: RepositoryLayout, input: string): LayoutMatch {
  const path = input.replaceAll('\\', '/');
  const exclusion = matchLayoutExclusion(layout, path);
  if (exclusion) return { path, status: 'excluded', attributes: {}, reason: exclusion };
  if (!validMemberPath(path)) return { path, status: 'unmatched', attributes: {}, reason: 'Invalid root-relative capture path.' };
  if (!layout.patterns.length) return { path, status: 'mapped', attributes: {} };
  const parts = path.split('/');
  let match: LayoutMatch | undefined;
  for (const pattern of layout.patterns) {
    const attributes = attributesFor(pattern, parts);
    if (!attributes) continue;
    if (match) return { path, status: 'ambiguous', attributes: {}, reason: `Matches both ${match.pattern} and ${pattern}.` };
    match = { path, pattern, status: 'mapped', attributes };
  }
  if (!match) return { path, status: 'unmatched', attributes: {}, reason: 'No layout pattern matches this path.' };
  if (!layout.groupBy.length) return match;
  const missing = layout.groupBy.filter(field => !Object.hasOwn(match.attributes, field) || !validGroupLabel(match.attributes[field]));
  if (missing.length) return { ...match, status: 'incomplete', reason: `Missing or invalid group fields: ${missing.join(', ')}.` };
  // Backslashes cannot occur inside a path component. Escape a literal separator so two tuples never merge.
  const peerGroup = layout.groupBy.map(field => match.attributes[field]!.replaceAll('·', '\\·')).join(' · ');
  if (!validGroupLabel(peerGroup)) return { ...match, status: 'incomplete', reason: 'Peer label exceeds 512 characters.' };
  return { ...match, peerGroup };
}

/** Keep unresolved paths present and unassigned so inventory grouping cannot infer metadata. */
export function layoutMembers(layout: RepositoryLayout, paths: readonly string[]): PeerMember[] {
  return layoutMembersFromMatches(paths.map(path => mapLayoutPath(layout, path)));
}

export function layoutMembersFromMatches(matches: readonly LayoutMatch[]): PeerMember[] {
  const members = new Map<string, PeerMember>();
  for (const { path, status, peerGroup, attributes } of matches) {
    if (status === 'excluded' || members.has(path) || !validMemberPath(path)) continue;
    const member: PeerMember = { path };
    if (peerGroup) member.peerGroup = peerGroup;
    if (validGroupLabel(attributes.site)) member.site = attributes.site;
    if (validGroupLabel(attributes.role)) member.role = attributes.role;
    members.set(path, member);
  }
  return [...members.values()];
}
