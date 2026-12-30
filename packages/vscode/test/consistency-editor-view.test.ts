import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { editorHtml } from '../src/consistency/editorView';

test('policy editor uses a nonce-protected script and renders host text through DOM nodes', () => {
  const html = editorHtml('nonce " < > &');
  const tags = Array.from(html.matchAll(/<(script|style)\b([^>]*)>/g));
  expect(tags.map(match => [match[1], match[2]])).toEqual([
    ['style', ' nonce="nonce"'],
    ['script', ' nonce="nonce"'],
  ]);
  expect(html).toContain("default-src 'none'; style-src 'nonce-nonce'; script-src 'nonce-nonce'; base-uri 'none'; form-action 'none'");
  const script = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/)?.[1];
  expect(script).toBeDefined();
  expect(() => new Script(script!)).not.toThrow();
  expect(script).not.toMatch(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/);
  expect(html).not.toMatch(/\son\w+\s*=\s*['"]/i);
});
