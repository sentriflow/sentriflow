/**
 * The "Sanitise to share" panel's pure parts (gecko#60 Task 8): the escaped preview,
 * the summary line, the notices and the panel HTML with and without the contribute link.
 */
import { describe, expect, test } from 'bun:test';
import { PREVIEW_MAX_LINES, TOO_LARGE, failedHtml, panelHtml, previewHtml, replacedSummary } from '../src/play/share-logic';
import type { SanitizeCategory, SanitizeOutcome, SanitizeReport, SanitizedSpan } from '../src/lib/types';

const CATEGORIES: SanitizeCategory[] = ['secret', 'snmp-community', 'account', 'ipv4', 'ipv6', 'mac', 'serial', 'name', 'text', 'token'];

function report(values: Partial<Record<SanitizeCategory, number>>, lines: number, replacedLines: number, notices: SanitizeReport['notices'] = []): SanitizeReport {
  const counts = {} as SanitizeReport['counts'];
  for (const c of CATEGORIES) counts[c] = { values: values[c] ?? 0, replacements: values[c] ?? 0 };
  return { vendor: { id: 'cisco-ios', name: 'Cisco IOS/IOS-XE' }, lines, replacedLines, counts, notices };
}

function outcome(text: string, spans: SanitizedSpan[], r: SanitizeReport = report({}, text.split('\n').length, 0)): SanitizeOutcome {
  return { text, spans, report: r };
}

/** A span over the first occurrence of `word` on 0-based line `line` of `text`. */
function spanOf(text: string, line: number, word: string, category: SanitizeCategory): SanitizedSpan {
  const start = (text.split(/\r\n|\r|\n/)[line] ?? '').indexOf(word);
  if (start < 0) throw new Error(`${word} is not on line ${line}`);
  return { line, start, end: start + word.length, category };
}

const LINKS = { issueForm: 'https://github.com/sentriflow/sentriflow/issues/new?template=share-config.yml', guide: '/community/share-config/' };

describe('previewHtml', () => {
  test('wraps exactly the spans in <mark class="san san-<category>"> and escapes the rest', () => {
    const text = 'hostname sfhost-1\nenable secret sfsecret-1\n';
    const html = previewHtml(outcome(text, [spanOf(text, 0, 'sfhost-1', 'name'), spanOf(text, 1, 'sfsecret-1', 'secret')]));
    expect(html).toBe('hostname <mark class="san san-name">sfhost-1</mark>\nenable secret <mark class="san san-secret">sfsecret-1</mark>');
  });

  test('escapes & < > " inside and outside the marks', () => {
    const text = 'banner motd "a&b" <x> sftext-"<&>"';
    const html = previewHtml(outcome(text, [{ line: 0, start: text.indexOf('sftext'), end: text.length, category: 'text' }]));
    expect(html).toBe('banner motd &#34;a&#38;b&#34; &#60;x&#62; <mark class="san san-text">sftext-&#34;&#60;&#38;&#62;&#34;</mark>');
    expect(html.replace(/<mark class="san san-text">|<\/mark>/g, '')).not.toMatch(/[<>"]/);
  });

  test('review focus 4: markup kept with keepText is text, never an element', () => {
    const text = 'interface Gi0/0\n description <img src=x onerror=alert(1)>\n ip address 192.0.2.1 255.255.255.0';
    const html = previewHtml(outcome(text, []));
    expect(html).toContain('&#60;img src=x onerror=alert(1)&#62;');
    expect(html).not.toContain('<img');
    expect(html.match(/</g) ?? []).toEqual([]);
    // PAN-OS XML stays text as well.
    const xml = '<config><devices><entry name="localhost"><phash>sfsecret-1</phash></entry></devices></config>';
    const xmlHtml = previewHtml(outcome(xml, [spanOf(xml, 0, 'sfsecret-1', 'secret')]));
    expect(xmlHtml.replace(/<\/?mark[^>]*>/g, '')).not.toContain('<');
    expect(xmlHtml).toContain('&#60;phash&#62;<mark class="san san-secret">sfsecret-1</mark>&#60;/phash&#62;');
  });

  test('an unknown category gets no category class (the class is never built from the reply)', () => {
    const text = 'x sfsecret-1';
    const html = previewHtml(outcome(text, [{ line: 0, start: 2, end: 12, category: '"><img' as SanitizeCategory }]));
    expect(html).toBe('x <mark class="san">sfsecret-1</mark>');
  });

  test('CRLF, bare CR and a BOM: the lines are the sanitiser\'s, and the spans land on them', () => {
    const text = '﻿hostname sfhost-1\r\nsnmp-server community sfcommunity-1 RO\rend\r\n';
    const spans = [
      { line: 0, start: 10, end: 18, category: 'name' as const },
      spanOf(text, 1, 'sfcommunity-1', 'snmp-community'),
    ];
    const html = previewHtml(outcome(text, spans));
    expect(html).toBe(
      '﻿hostname <mark class="san san-name">sfhost-1</mark>\nsnmp-server community <mark class="san san-snmp-community">sfcommunity-1</mark> RO\nend',
    );
  });

  test('spans out of order, overlapping or out of range do not break the text', () => {
    const text = 'aaa bbb ccc';
    const html = previewHtml(
      outcome(text, [
        { line: 0, start: 8, end: 11, category: 'name' },
        { line: 0, start: 0, end: 3, category: 'name' },
        { line: 0, start: 2, end: 5, category: 'name' },
        { line: 0, start: 9, end: 99, category: 'name' },
        { line: 7, start: 0, end: 3, category: 'name' },
      ]),
    );
    expect(html.replace(/<\/?mark[^>]*>/g, '')).toBe(text);
    expect(html).toBe('<mark class="san san-name">aaa</mark> bbb <mark class="san san-name">ccc</mark>');
  });

  test(`over ${PREVIEW_MAX_LINES} lines: only the changed lines, each with its 1-based number`, () => {
    expect(PREVIEW_MAX_LINES).toBe(5000);
    const lines = Array.from({ length: PREVIEW_MAX_LINES + 1 }, (_, i) => `interface Gi0/${i}`);
    lines[2] = 'hostname sfhost-1';
    lines[4999] = ' description sftext-1 <b>';
    const text = `${lines.join('\n')}\n`;
    const html = previewHtml(outcome(text, [spanOf(text, 2, 'sfhost-1', 'name'), spanOf(text, 4999, 'sftext-1', 'text')]));
    expect(html.split('\n')).toEqual([
      '<span class="san-ln">3</span>hostname <mark class="san san-name">sfhost-1</mark>',
      '<span class="san-ln">5000</span> description <mark class="san san-text">sftext-1</mark> &#60;b&#62;',
    ]);
    // At the limit every line is shown.
    const atLimit = lines.slice(0, PREVIEW_MAX_LINES).join('\n');
    expect(previewHtml(outcome(atLimit, [])).split('\n').length).toBe(PREVIEW_MAX_LINES);
  });
});

describe('replacedSummary', () => {
  test('no value', () => {
    expect(replacedSummary(report({}, 16, 0))).toBe('Nothing was replaced in 16 lines.');
    expect(replacedSummary(report({}, 1, 0))).toBe('Nothing was replaced in 1 line.');
  });

  test('one value', () => {
    expect(replacedSummary(report({ secret: 1 }, 16, 1))).toBe('Replaced 1 value on 1 of 16 lines: 1 secret.');
  });

  test('several values, in the sanitiser\'s category order, by distinct values', () => {
    expect(replacedSummary(report({ text: 2, name: 3, ipv4: 2, account: 1, 'snmp-community': 1, secret: 1 }, 16, 9))).toBe(
      'Replaced 10 values on 9 of 16 lines: 1 secret, 1 SNMP community, 1 account name, 2 public IPv4 addresses, 3 host or domain names, 2 descriptions or comments.',
    );
    expect(replacedSummary(report({ ipv6: 1, mac: 2, serial: 1, token: 2, 'snmp-community': 2 }, 40, 6))).toBe(
      'Replaced 8 values on 6 of 40 lines: 2 SNMP communities, 1 public IPv6 address, 2 MAC addresses, 1 serial number, 2 key-like tokens.',
    );
  });
});

describe('panelHtml', () => {
  const text = 'hostname sfhost-1\n description <img src=x onerror=alert(1)>';
  const o = outcome(text, [spanOf(text, 0, 'sfhost-1', 'name')], report({ name: 1 }, 2, 1));
  const plain = (html: string): string => html.replace(/<[^>]+>/g, '').replace(/&#60;/g, '<').replace(/&#62;/g, '>').replace(/&#34;/g, '"').replace(/&#38;/g, '&');

  test('heading, summary, checkbox, preview, warning and copy button, in that order', () => {
    const html = panelHtml(o, true, LINKS);
    expect(html).toContain('<h2 id="share-h" tabindex="-1">Sanitised copy</h2>');
    expect(html).toContain('<input type="checkbox" id="share-keep" checked>');
    expect(panelHtml(o, false, LINKS)).toContain('<input type="checkbox" id="share-keep">');
    expect(html).toContain(`<pre class="share-pre" id="share-pre" tabindex="0">${previewHtml(o)}</pre>`);
    const order = [
      'Sanitised copy',
      'Replaced 1 value on 1 of 2 lines: 1 host or domain name.',
      'Keep descriptions and comments',
      'hostname sfhost-1',
      'Read it before you share it. A sanitiser can miss a secret it does not know. AS numbers and the names of interfaces, VLANs and policies are kept.',
      'Copy sanitised config',
    ];
    const at = order.map((s) => plain(html).indexOf(s));
    expect(at.every((i) => i >= 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(html).toContain('<button class="btn btn-primary" id="share-copy" type="button">Copy sanitised config</button>');
    // The config's markup is text in the panel too.
    expect(html).not.toContain('<img');
  });

  test('with an issue-form URL: the contribute link (new tab, no referrer), its sentence and the guide link', () => {
    const html = panelHtml(o, false, LINKS);
    const a = html.match(/<a ([^>]*)>Contribute this config<span class="sr"> \(opens in a new tab\)<\/span><\/a>/);
    expect(a?.[1]).toBe(`class="btn btn-quiet" href="${LINKS.issueForm}" rel="noopener noreferrer" target="_blank"`);
    expect(plain(html)).toContain('Opens a GitHub issue form. Nothing is sent from this page: you paste the copy there yourself.');
    expect(html).toMatch(/<a href="\/community\/share-config\/" target="_blank">What happens to a shared config<span class="sr"> \(opens in a new tab\)<\/span><\/a>/);
  });

  test('the contribute link is the fixed address: nothing from the config, the platform or the findings', () => {
    const html = panelHtml(o, false, LINKS);
    const hrefs = [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]);
    expect(hrefs).toEqual([LINKS.issueForm, LINKS.guide]);
  });

  test('with "Keep descriptions and comments" ticked: no contribute link and no sentence about the form; one sentence says why', () => {
    // a copy that keeps free text is always labelled needs-sanitising by the intake scan
    const html = panelHtml(o, true, LINKS);
    expect(html).toContain('<input type="checkbox" id="share-keep" checked>');
    expect(html).not.toContain('Contribute this config');
    expect(html).not.toContain(LINKS.issueForm);
    expect(html).not.toContain('Opens a GitHub issue form');
    expect(plain(html)).toContain('To contribute this config, untick "Keep descriptions and comments": a shared config has them replaced.');
    expect([...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1])).toEqual([LINKS.guide]);
    // the copy is still there, and unticking brings the link back
    expect(html).toContain('<button class="btn btn-primary" id="share-copy" type="button">Copy sanitised config</button>');
    expect(panelHtml(o, false, LINKS)).toContain('Contribute this config');
    expect(panelHtml(o, false, LINKS)).not.toContain('To contribute this config, untick');
  });

  test('ticked with SHARE_CONFIG off: nothing about contributing at all', () => {
    const html = panelHtml(o, true, { issueForm: '', guide: LINKS.guide });
    expect(html).not.toContain('contribute');
    expect(html).not.toContain('Contribute');
    expect(html).not.toContain('<a ');
  });

  test('with an empty issue-form URL (SHARE_CONFIG off): no contribute link and no sentence; copy still there', () => {
    const html = panelHtml(o, false, { issueForm: '', guide: LINKS.guide });
    expect(html).not.toContain('Contribute this config');
    expect(html).not.toContain('Opens a GitHub issue form');
    expect(html).not.toContain('What happens to a shared config');
    expect(html).not.toContain('<a ');
    expect(html).toContain('Copy sanitised config');
    expect(html).toContain('id="share-pre"');
  });

  test('notices: the CLI sentences, with "Choose the platform above" in place of the -v hint', () => {
    const r = report({ name: 1 }, 2, 1, ['vendor-unknown', 'parse-failed', 'ipv4-slots-exhausted']);
    const html = plain(panelHtml({ ...o, report: r }, false, LINKS));
    expect(html).toContain("The platform was not detected, so every platform's statements were checked. Choose the platform above for a closer result.");
    expect(html).toContain('The config could not be parsed; it was sanitised line by line.');
    expect(html).toContain('More than 515 public networks: some now share a documentation network.');
    expect(html).not.toContain('-v');
    expect(plain(panelHtml(o, false, LINKS))).not.toContain('not detected');
  });

  test('an unknown notice is left out, not rendered as an empty paragraph', () => {
    const r = report({ name: 1 }, 2, 1, ['no-such-notice' as SanitizeReport['notices'][number], 'parse-failed']);
    const html = panelHtml({ ...o, report: r }, false, LINKS);
    expect(html.match(/<p class="share-note">/g)?.length).toBe(1);
    expect(html).not.toContain('<p class="share-note"></p>');
  });

  test(`over ${PREVIEW_MAX_LINES} lines the panel says only the changed lines are shown (#share-big, removed by the clipboard fallback)`, () => {
    const big = Array.from({ length: PREVIEW_MAX_LINES + 1 }, () => 'x').join('\n');
    const html = panelHtml(outcome(big, [], report({}, PREVIEW_MAX_LINES + 1, 0)), false, LINKS);
    expect(plain(html)).toContain('only the changed lines are shown, with their numbers. The copy holds every line.');
    expect(html).toContain('<p class="share-note" id="share-big">');
    expect(plain(panelHtml(o, false, LINKS))).not.toContain('only the changed lines');
  });
});

describe('failedHtml', () => {
  test('time-out or engine error: nothing was copied, use the CLI', () => {
    const html = failedHtml();
    expect(html).toContain('<h2 id="share-h" tabindex="-1">Sanitised copy</h2>');
    expect(html).toContain('role="alert"');
    expect(html.replace(/<[^>]+>/g, '').replace(/&#60;/g, '<').replace(/&#62;/g, '>')).toContain(
      'The config could not be sanitised. Nothing was copied. Use the CLI instead: sentriflow sanitize <file>.',
    );
    expect(html).toContain('<code>sentriflow sanitize &#60;file&#62;</code>');
  });

  test('over 5 MB: "That is more than 5 MB", with the same heading and CLI advice', () => {
    expect(TOO_LARGE).toBe('too large');
    const html = failedHtml(TOO_LARGE);
    expect(html).toContain('<h2 id="share-h" tabindex="-1">Sanitised copy</h2>');
    expect(html.replace(/<[^>]+>/g, '').replace(/&#60;/g, '<').replace(/&#62;/g, '>')).toContain(
      'That is more than 5 MB. Nothing was copied. Use the CLI instead: sentriflow sanitize <file>.',
    );
    expect(failedHtml('some engine error')).toBe(failedHtml());
  });
});
