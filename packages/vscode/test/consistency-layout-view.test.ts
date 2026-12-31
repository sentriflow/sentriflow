import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { mapLayoutPath, parseRepositoryLayout } from '@sentriflow/core';
import { layoutHtml } from '../src/consistency/layoutView';
import { layoutBuilderModel } from '../src/consistency/layoutBuilder';
import { layoutPreviewModel } from '../src/consistency/layoutPreview';

const controls = new Script(layoutBuilderModel + layoutPreviewModel +
  '\n({ compose, lines, fieldNames, indexPaths, resultsFor, presetPath })').runInNewContext();

test('the repository layout editor uses nonce-bound script and style and text-only sample paths', () => {
  const html = layoutHtml('pilot" < >');
  expect(html.match(/<(?:script|style)\b[^>]*>/g)).toEqual(['<style nonce="pilot">', '<script nonce="pilot">']);
  expect(html).toContain("default-src 'none'; style-src 'nonce-pilot'; script-src 'nonce-pilot'; base-uri 'none'; form-action 'none'");
  const script = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/)?.[1];
  expect(script).toBeDefined();
  expect(() => new Script(script!)).not.toThrow();
  expect(script).not.toMatch(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/);
  expect(html).not.toMatch(/\son\w+\s*=\s*['"]/i);
});

test('the builder handles custom and literal fields, skip segments and wildcard or exact suffixes', () => {
  const parts = [
    { value: 'AU', mode: 'custom', custom: 'market' },
    { value: 'sites', mode: 'fixed' }, { value: 'Perth', mode: 'site' },
    { value: 'Cisco', mode: 'skip' }, { value: 'Switch', mode: 'deviceType' },
  ];
  const file = { value: 'sw.04.cfg', mode: 'stem' };
  const { pattern } = controls.compose([...parts, file]);
  expect(pattern).toBe('{market}/sites/{site}/*/{deviceType}/{device}.*');
  expect([...controls.fieldNames([pattern])]).toEqual(['market', 'site', 'deviceType', 'device']);
  const layout = parseRepositoryLayout({ version: 1, patterns: [pattern], groupBy: ['market', 'site'] });
  expect(mapLayoutPath(layout, 'AU/sites/Perth/Cisco/Switch/sw.04.cfg')).toMatchObject({
    attributes: { market: 'AU', site: 'Perth', deviceType: 'Switch', device: 'sw.04' }, peerGroup: 'AU · Perth',
  });
  expect(controls.compose([{ ...file, mode: 'file' }]).pattern).toBe('{device}.cfg');
  expect(controls.compose([{ value: 'router', mode: 'device' }]).pattern).toBe('{device}');
  expect(controls.compose([{ value: 'New*', mode: 'fixed' }]).error).toBeTruthy();
  expect(controls.compose([{ value: 'AU', mode: 'custom', custom: '{site}' }]).error).toBeTruthy();
  expect(controls.lines('one\r\n\r\n two \n')).toEqual(['one','two']);
});

test('the preview explains missing and ambiguous assignments and filters independently of historical copies', () => {
  const layout = parseRepositoryLayout({
    version: 1, exclude: [controls.presetPath('history')], groupBy: ['site', 'role'],
    patterns: ['{site}/{vendor}/{role}/{device}.*','{site}/Cisco/{deviceType}/{device}.*','{site}/{device}.*'],
  });
  const rows = [
    'Sydney/Fortinet/edge/fw01.cfg', 'Sydney/Fortinet/edge/fw02.cfg', 'Perth/Arista/edge/sw.cfg',
    'Sydney/Fortinet/edge/history/fw01/fw01-20260101.cfg', 'Perth/Cisco/core/sw01.cfg', 'Perth/sw02.cfg', 'sw03.cfg',
  ].map(path => mapLayoutPath(layout,path));
  const index = controls.indexPaths(rows);
  expect(index.counts).toEqual({
    all:7, mapped:3, excluded:1, unmatched:1, ambiguous:1, incomplete:1, groups:2,
  });
  expect(controls.resultsFor(index, 'groups', undefined, 'SYD')).toEqual([['Sydney · edge', 2]]);
  expect(controls.resultsFor(index, 'mapped', 'Sydney · edge', 'fw02')).toEqual([rows[1]]);
  expect(controls.resultsFor(index, 'excluded', undefined, '')).toEqual([rows[3]]);
  expect(controls.resultsFor(index, 'ambiguous', undefined, '')).toEqual([rows[4]]);
  expect(controls.resultsFor(index, 'incomplete', undefined, '')).toEqual([rows[5]]);
  expect(controls.resultsFor(index, 'unmatched', undefined, '')).toEqual([rows[6]]);
});
