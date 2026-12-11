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

  test('the real _headers gives home and /play/ the same single playground policy', () => {
    const blocks = parseHeaders(readFileSync(join(import.meta.dir, '..', 'public', '_headers'), 'utf8'));
    for (const path of ['/', '/index.html', '/play/', '/play/index.html', '/play/engine.js']) {
      const csp = headersFor(blocks, path)['content-security-policy'] ?? '';
      expect(csp).toBe(headersFor(blocks, '/play/')['content-security-policy'] ?? '');
      expect(csp).toContain("worker-src 'self'");
      expect(csp).toContain("connect-src 'none'");
      expect(csp).not.toContain(', ');
    }
    expect(headersFor(blocks, '/about/')['content-security-policy']).not.toContain('worker-src');
  });

  test('the hashed playground bundles are cached for good; the page and the examples are not', () => {
    const blocks = parseHeaders(readFileSync(join(import.meta.dir, '..', 'public', '_headers'), 'utf8'));
    const forever = 'public, max-age=31536000, immutable';
    for (const path of ['/play/engine.0123abcd.js', '/play/play.0123abcd.js', '/play/sanitize.0123abcd.js', '/play/share.0123abcd.js']) {
      const h = headersFor(blocks, path);
      expect(h['cache-control']).toBe(forever);
      // The bundles keep the single playground policy.
      expect(h['content-security-policy']).toContain("worker-src 'self'");
      expect(h['content-security-policy']).not.toContain(', ');
    }
    for (const path of ['/play/', '/play/examples/NET-AAA-003.js']) expect(headersFor(blocks, path)['cache-control']).toBeUndefined();
  });

  test('/play/share.* (the share panel module Task 8) is cached for good under the playground policy', () => {
    const blocks = parseHeaders(readFileSync(join(import.meta.dir, '..', 'public', '_headers'), 'utf8'));
    const h = headersFor(blocks, '/play/share.89abcdef.js');
    expect(h['cache-control']).toBe('public, max-age=31536000, immutable');
    expect(h['content-security-policy']).toContain("connect-src 'none'");
    expect(h['content-security-policy']).not.toContain(', ');
    // Only the hashed bundle: a page under /play/ named like it is not.
    expect(headersFor(blocks, '/play/sharing/')['cache-control']).toBeUndefined();
  });
});
