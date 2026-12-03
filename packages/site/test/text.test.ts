import { describe, expect, test } from 'bun:test';
import { crumbsForRule, platformLabel, renderParagraphs, renderRemediation, ruleHeading } from '../src/lib/text';
import type { SiteRule, SiteVendor } from '../src/lib/types';

const vendor = (id: string, name: string): SiteVendor => ({
  id, name, shortName: name, tier: 'tier1', ruleCount: 1, commentLeader: '!', exportCommands: [], knownGaps: [], guides: [],
});
const vendors = [vendor('cisco-ios', 'Cisco IOS / IOS-XE'), vendor('juniper-junos', 'Juniper Junos'), vendor('arista-eos', 'Arista EOS')];
const rule = (over: Partial<SiteRule>): SiteRule => ({ id: 'X-1', vendors: ['juniper-junos'], remediation: '', ...over }) as SiteRule;

describe('renderRemediation', () => {
  test('escapes angle brackets and turns quoted commands into code', () => {
    expect(renderRemediation('Configure "transport input ssh" under <line>.')).toBe(
      '<p>Configure <code>transport input ssh</code> under &lt;line&gt;.</p>',
    );
  });
  test('splits paragraphs on a blank line', () => {
    expect(renderRemediation('One.\n\nTwo "x".')).toBe('<p>One.</p><p>Two <code>x</code>.</p>');
  });
  test('escapes inside code, including & < > and quotes', () => {
    expect(renderRemediation('Use "neighbor <ip> password <key>" & more')).toBe(
      '<p>Use <code>neighbor &lt;ip&gt; password &lt;key&gt;</code> &amp; more</p>',
    );
  });
  test('leaves a lone quote as escaped text', () => {
    expect(renderRemediation('It is a "lone quote')).toBe('<p>It is a &quot;lone quote</p>');
  });
  test('never emits raw markup from engine text', () => {
    const out = renderRemediation('<script>alert(1)</script> "<img src=x onerror=1>"');
    expect(out).not.toContain('<script');
    expect(out).not.toContain('<img');
  });
});

describe('renderParagraphs', () => {
  test('escapes & < > and double quotes, keeps them as text', () => {
    expect(renderParagraphs('a & b < c > d "e"')).toBe('<p>a &amp; b &lt; c &gt; d &quot;e&quot;</p>');
  });
  test('backticks become code, escaped inside', () => {
    expect(renderParagraphs('Run `show <x> & y`.')).toBe('<p>Run <code>show &lt;x&gt; &amp; y</code>.</p>');
  });
  test('does not turn double quotes into code', () => {
    expect(renderParagraphs('say "hi"')).toBe('<p>say &quot;hi&quot;</p>');
  });
  test('blank lines split, extra blank lines and edges are ignored', () => {
    expect(renderParagraphs('\n\nA\n\n\n\nB\n')).toBe('<p>A</p><p>B</p>');
    expect(renderParagraphs('')).toBe('');
  });
});

describe('ruleHeading', () => {
  test('uses the title when present', () => {
    expect(ruleHeading(rule({ title: 'Telnet is enabled', remediation: 'Do x.' }))).toBe('Telnet is enabled');
  });
  test('falls back to the first remediation sentence', () => {
    expect(ruleHeading(rule({ remediation: 'Disable telnet on the VTY lines. Then reload.' }))).toBe('Disable telnet on the VTY lines');
  });
  test('uses the whole remediation when it has one sentence and no full stop', () => {
    expect(ruleHeading(rule({ remediation: 'Disable telnet' }))).toBe('Disable telnet');
  });
});

describe('crumbsForRule', () => {
  test('a rule for every platform shows All platforms', () => {
    const r = rule({ id: 'NET-DOC-001', vendors: vendors.map((v) => v.id) });
    expect(crumbsForRule(r, vendors)).toEqual([
      { label: 'Rules', href: '/rules/' },
      { label: 'All platforms', href: '/vendors/' },
      { label: 'NET-DOC-001' },
    ]);
  });
  test('otherwise the first platform', () => {
    const r = rule({ id: 'JUN-1', vendors: ['juniper-junos', 'cisco-ios'] });
    expect(crumbsForRule(r, vendors)).toEqual([
      { label: 'Rules', href: '/rules/' },
      { label: 'Juniper Junos', href: '/vendors/juniper-junos/' },
      { label: 'JUN-1' },
    ]);
  });
  test('the last crumb has no href', () => {
    const last = crumbsForRule(rule({}), vendors).at(-1);
    expect(last?.href).toBeUndefined();
  });
});

describe('platformLabel', () => {
  test('all platforms, one, or first plus count', () => {
    expect(platformLabel(rule({ vendors: vendors.map((v) => v.id) }), vendors)).toBe('All platforms');
    expect(platformLabel(rule({ vendors: ['arista-eos'] }), vendors)).toBe('Arista EOS');
    expect(platformLabel(rule({ vendors: ['cisco-ios', 'arista-eos'] }), vendors)).toBe('Cisco IOS / IOS-XE +1');
  });
});
