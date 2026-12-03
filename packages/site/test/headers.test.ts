import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { headersFor, matchesPattern, parseHeaders } from './e2e/headers';

const SAMPLE = `# comment
/*
  X-A: one
  Content-Security-Policy: site

/play/*
  ! Content-Security-Policy
  Content-Security-Policy: play

/_astro/*
  Cache-Control: immutable
  X-A: two
`;

describe('_headers matcher', () => {
  test('splats match across slashes and the empty string', () => {
    expect(matchesPattern('/play/*', '/play/')).toBe(true);
    expect(matchesPattern('/play/*', '/play/examples/a.js')).toBe(true);
    expect(matchesPattern('/play/*', '/play')).toBe(false);
    expect(matchesPattern('/*', '/')).toBe(true);
    expect(matchesPattern('/a.b', '/aXb')).toBe(false);
  });

  test('"! Name" removes an earlier header; a repeated name adds a value', () => {
    const blocks = parseHeaders(SAMPLE);
    expect(headersFor(blocks, '/')).toEqual({ 'x-a': 'one', 'content-security-policy': 'site' });
    expect(headersFor(blocks, '/play/')).toEqual({ 'x-a': 'one', 'content-security-policy': 'play' });
    expect(headersFor(blocks, '/_astro/x.js')).toEqual({ 'x-a': 'one, two', 'content-security-policy': 'site', 'cache-control': 'immutable' });
  });

  test('the real _headers gives /play/ exactly one, playground policy', () => {
    const blocks = parseHeaders(readFileSync(join(import.meta.dir, '..', 'public', '_headers'), 'utf8'));
    for (const path of ['/play/', '/play/index.html', '/play/engine.js']) {
      const csp = headersFor(blocks, path)['content-security-policy'] ?? '';
      expect(csp).toContain("worker-src 'self'");
      expect(csp).toContain("connect-src 'none'");
      expect(csp).not.toContain(', ');
    }
    expect(headersFor(blocks, '/')['content-security-policy']).not.toContain('worker-src');
  });
});
