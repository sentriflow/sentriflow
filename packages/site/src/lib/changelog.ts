import { readFileSync } from 'node:fs';
import MarkdownIt from 'markdown-it';
import { FRAMEWORKS_PUBLISHED } from './flags.mjs';
import { ORIGIN } from './origin';
import { repoPath } from './repo';

interface Release {
  version: string;
  date: string;
  html: string;
}

// Keep markup in examples inert and avoid embedding third-party assets in the feed.
const markdown = new MarkdownIt({ html: false }).disable('image');

// HTML and RSS share these tokens. Keep a disabled link's formatted label in both.
export function parseChangelog(source: string, frameworks = FRAMEWORKS_PUBLISHED): Release[] {
  const tokens = markdown.parse(source, {});
  if (!frameworks) {
    for (const token of tokens) {
      let hidden = false;
      for (const child of token.children ?? []) {
        if (child.type === 'link_open') {
          const url = URL.parse(child.attrGet('href') ?? '', ORIGIN + '/changelog/');
          hidden = url?.origin === ORIGIN && /^\/frameworks(?:\/|$)/.test(url.pathname);
          child.hidden = hidden;
        } else if (child.type === 'link_close') {
          child.hidden = hidden;
          hidden = false;
        }
      }
    }
  }
  const headings = tokens.flatMap((token, index) =>
    token.level === 0 && token.type === 'heading_open' && token.tag === 'h2' ? [index] : []
  );
  const versions = new Set<string>();
  const releases: Release[] = [];
  for (const [i, start] of headings.entries()) {
    const title = tokens[start + 1]?.content.trim() ?? '';
    if (title === '[Unreleased]') continue;
    const [, version, date] = /^\[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$/.exec(title) ?? [];
    if (!version || !date || versions.has(version) || new Date(date).toJSON()?.slice(0, 10) !== date) {
      throw new Error(`Invalid or duplicate CHANGELOG.md heading: ${title}`);
    }
    versions.add(version);
    // Skip the heading_open, inline and heading_close tokens for this release.
    const body = tokens.slice(start + 3, headings[i + 1]);
    if (!body.length) throw new Error(`Missing CHANGELOG.md notes for ${version}`);
    releases.push({ version, date, html: markdown.renderer.render(body, markdown.options, {}) });
  }
  if (!releases.length) throw new Error('No dated releases in CHANGELOG.md');
  return releases;
}

export function readChangelog(frameworks = FRAMEWORKS_PUBLISHED): Release[] {
  return parseChangelog(readFileSync(repoPath('CHANGELOG.md'), 'utf8'), frameworks);
}
