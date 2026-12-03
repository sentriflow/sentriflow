/**
 * The CI snippets of the /ci/ page, read from the docs so the site and the docs
 * cannot drift apart. A docs MDX file marks the fence it shares with a line
 * `{/* site-snippet:<name> *\/}` directly above it; this module returns the text
 * of that fence. The docs files are CRLF: the text comes back with LF.
 */
import { readFileSync } from 'node:fs';
import { repoPath } from './repo';

export type SnippetName = 'github-actions' | 'gitlab-ci' | 'pre-commit' | 'docker';

export interface Snippet {
  /** The file name for the panel header, or the fixed label of a terminal block. */
  file: string;
  /** The fence's language ("yaml", "bash"). */
  lang: string;
  /** The fence body, LF line endings, no trailing newline. */
  text: string;
}

/** Where each snippet lives (relative to the repository root) and its fixed file entry, when the fence has no `filename=`. */
const SOURCES: Record<SnippetName, { path: string; file?: string }> = {
  'github-actions': { path: 'packages/docs/content/integrations/github-actions.mdx' },
  'gitlab-ci': { path: 'packages/docs/content/integrations/gitlab-ci.mdx' },
  'pre-commit': { path: 'packages/docs/content/integrations/docker-pre-commit.mdx' },
  docker: { path: 'packages/docs/content/integrations/docker-pre-commit.mdx', file: 'Terminal' },
};

/** The fenced block after the marker `{/* site-snippet:<name> *\/}`; throws when the marker or the fence is missing. */
export function readSnippet(name: SnippetName): Snippet {
  const source = SOURCES[name];
  const lines = readFileSync(repoPath(source.path), 'utf8').replace(/\r\n/g, '\n').split('\n');
  const marker = `{/* site-snippet:${name} */}`;
  const at = lines.findIndex((l) => l.trim() === marker);
  if (at < 0) throw new Error(`Marker ${marker} not found in ${source.path}`);

  const open = /^```(\S*)\s*(.*)$/.exec(lines[at + 1] ?? '');
  if (!open) throw new Error(`No code fence directly after ${marker} in ${source.path}`);
  const end = lines.findIndex((l, i) => i > at + 1 && l.trim() === '```');
  if (end < 0) throw new Error(`The fence after ${marker} in ${source.path} is not closed`);

  const filename = /\bfilename="([^"]*)"/.exec(open[2] ?? '')?.[1];
  const file = source.file ?? filename;
  if (!file) throw new Error(`The fence after ${marker} in ${source.path} has no filename="…" and no fixed file entry`);
  return { file, lang: open[1] || 'text', text: lines.slice(at + 2, end).join('\n') };
}
