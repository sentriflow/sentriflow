/**
 * A reader for the Cloudflare Pages `_headers` file, enough to serve dist/ with
 * the headers each path would get in production: `*` splats, blocks applied in
 * file order, a repeated name adding a value, and `! Name` removing a header
 * set by an earlier matching block.
 */
export interface HeaderBlock {
  pattern: string;
  /** Name to add (value) or remove (null). */
  rules: { name: string; value: string | null }[];
}

export function parseHeaders(text: string): HeaderBlock[] {
  const blocks: HeaderBlock[] = [];
  let current: HeaderBlock | undefined;
  for (const raw of text.split(/\r?\n/)) {
    if (raw.trim() === '' || raw.trimStart().startsWith('#')) continue;
    if (!/^\s/.test(raw)) {
      current = { pattern: raw.trim(), rules: [] };
      blocks.push(current);
      continue;
    }
    if (!current) throw new Error(`_headers: header line before any path: ${raw}`);
    const line = raw.trim();
    if (line.startsWith('!')) {
      current.rules.push({ name: line.slice(1).trim().toLowerCase(), value: null });
      continue;
    }
    const colon = line.indexOf(':');
    if (colon < 1) throw new Error(`_headers: not a header line: ${raw}`);
    current.rules.push({ name: line.slice(0, colon).trim().toLowerCase(), value: line.slice(colon + 1).trim() });
  }
  return blocks;
}

/** `*` matches any run of characters (including "/", including nothing). */
export function matchesPattern(pattern: string, path: string): boolean {
  const re = new RegExp('^' + pattern.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
  return re.test(path);
}

/** Header names (lower case) to the values joined with ", ", as the browser would see them. */
export function headersFor(blocks: HeaderBlock[], path: string): Record<string, string> {
  const values = new Map<string, string[]>();
  for (const block of blocks) {
    if (!matchesPattern(block.pattern, path)) continue;
    for (const rule of block.rules) {
      if (rule.value === null) values.delete(rule.name);
      else values.set(rule.name, [...(values.get(rule.name) ?? []), rule.value]);
    }
  }
  return Object.fromEntries([...values].map(([name, list]) => [name, list.join(', ')]));
}
