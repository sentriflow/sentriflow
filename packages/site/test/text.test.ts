import { describe, expect, test } from 'bun:test';
import {
  asSentence, crumbsForPrerelease, crumbsForRemoved, crumbsForRule, linkRuleIds, platformLabel, platformsPhrase, renderMessage, renderParagraphs, renderRemediation,
  buildLabel, catalogueDescription, engineLabel, experimentalReason, linkCommits, mostCommonFindings, prevalenceRows, TIER1_BAR, TIER1_MEANS, prereleaseDescription, prereleaseHeading, prereleaseNotice, prereleaseSourceUrl, removedDescription, renderInline, ruleDescription, ruleHeading, rulesByCategory, vendorDescription, vendorTitle,
} from '../src/lib/text';
import { rulesJson } from '../src/lib/rules-json';
import type { PrereleaseRule, RemovedRule, SiteRule, SiteVendor } from '../src/lib/types';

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
  test('keeps quoted prose and values as text; only a lower-case command or a placeholder becomes code (review Minor 8)', () => {
    expect(renderRemediation('Add comments: set [ find default-name=ether1 ] comment="WAN - ISP Uplink"')).toBe(
      '<p>Add comments: set [ find default-name=ether1 ] comment=&quot;WAN - ISP Uplink&quot;</p>',
    );
    expect(renderRemediation('Replace "ALL" service with "set service HTTPS".')).toBe('<p>Replace &quot;ALL&quot; service with <code>set service HTTPS</code>.</p>');
    expect(renderRemediation('Set "<description>" and the "0" type.')).toBe('<p>Set <code>&lt;description&gt;</code> and the <code>0</code> type.</p>');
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

describe('renderMessage', () => {
  test('escapes engine text', () => {
    expect(renderMessage('Use "username x secret <password>" & go')).toBe('Use &quot;username x secret &lt;password&gt;&quot; &amp; go');
  });
  test('shows a JSON-rule template placeholder as a marked placeholder, not as config braces', () => {
    expect(renderMessage('Trunk port {nodeId} should have explicit allowed VLAN list')).toBe(
      'Trunk port <em class="ph">&lt;matching line&gt;</em> should have explicit allowed VLAN list',
    );
    expect(renderMessage('{other}')).toBe('<em class="ph">&lt;other&gt;</em>');
  });
});

describe('platformsPhrase', () => {
  test('all, one, two, or the first and a count', () => {
    expect(platformsPhrase(rule({ vendors: vendors.map((v) => v.id) }), vendors, 'name')).toBe('all platforms');
    expect(platformsPhrase(rule({ vendors: ['arista-eos'] }), vendors, 'name')).toBe('Arista EOS');
    expect(platformsPhrase(rule({ vendors: ['cisco-ios', 'arista-eos'] }), vendors, 'name')).toBe('Cisco IOS / IOS-XE and Arista EOS');
    const four = [...vendors, vendor('vyos', 'VyOS')];
    expect(platformsPhrase(rule({ vendors: ['cisco-ios', 'juniper-junos', 'arista-eos'] }), four, 'name')).toBe('Cisco IOS / IOS-XE and 2 other platforms');
  });
});

describe('ruleDescription', () => {
  const v = [{ ...vendor('cisco-ios', 'Cisco IOS / IOS-XE'), shortName: 'Cisco IOS' }, vendor('juniper-junos', 'Juniper Junos')];
  test('a rule with examples promises the examples', () => {
    const d = ruleDescription(rule({ id: 'CISCO-SEC-001', vendors: ['cisco-ios'], examples: { vendor: 'cisco-ios', fail: { text: '', findings: [] }, pass: { text: '' } } }), v);
    expect(d).toBe('What CISCO-SEC-001 checks on Cisco IOS / IOS-XE, a config that fails with the exact finding, a config that passes, and how to fix or suppress it.');
  });
  test('a rule without examples does not promise them, and stays within 155 characters', () => {
    const d = ruleDescription(rule({ id: 'NET-ACCESS-002', vendors: ['cisco-ios'] }), v);
    expect(d).not.toContain('a config that passes');
    expect(d.length).toBeLessThanOrEqual(155);
    expect(d.length).toBeGreaterThanOrEqual(110);
  });
});

describe('asSentence and linkRuleIds', () => {
  test('asSentence adds a full stop only when missing', () => {
    expect(asSentence('VTY lines must accept SSH only')).toBe('VTY lines must accept SSH only.');
    expect(asSentence('Done!')).toBe('Done!');
  });
  test('links known rule ids in text, not inside code or tags, and not the page itself', () => {
    const ids = new Set(['CISCO-MGMT-004', 'JSON-CISCO-005', 'SELF-001']);
    expect(linkRuleIds('<p>See JSON-CISCO-005, SELF-001 and <code>CISCO-MGMT-004</code>; NOPE-001.</p>', ids, 'SELF-001')).toBe(
      '<p>See <a class="mono" href="/rules/JSON-CISCO-005/">JSON-CISCO-005</a>, SELF-001 and <code>CISCO-MGMT-004</code>; NOPE-001.</p>',
    );
  });
});

describe('crumbsForRemoved', () => {
  const removed = (over: Partial<RemovedRule>): RemovedRule =>
    ({ id: 'ARI-MLAG-002', title: 't', vendor: 'arista-eos', removedIn: '0.7.0', reason: 'r', ...over }) as RemovedRule;
  test('a removed rule with vendor common reads All platforms, without consulting the vendor list', () => {
    expect(crumbsForRemoved(removed({ id: 'JSON-COMMON-001', vendor: 'common' }), vendors)).toEqual([
      { label: 'Rules', href: '/rules/' },
      { label: 'All platforms', href: '/vendors/' },
      { label: 'JSON-COMMON-001' },
    ]);
    expect(() => crumbsForRemoved(removed({ vendor: 'common' }), [])).not.toThrow();
  });
  test('otherwise the platform short name', () => {
    expect(crumbsForRemoved(removed({}), vendors)).toEqual([
      { label: 'Rules', href: '/rules/' },
      { label: 'Arista EOS', href: '/vendors/arista-eos/' },
      { label: 'ARI-MLAG-002' },
    ]);
  });
  test('an unknown vendor id is shown as is', () => {
    expect(crumbsForRemoved(removed({ vendor: 'zzz' }), vendors)[1]?.label).toBe('zzz');
  });
});

describe('removedDescription', () => {
  test('stays within 110 to 155 characters with and without a replacement', () => {
    for (const replacedBy of [undefined, 'NET-DOC-001']) {
      const r = { id: 'JSON-CISCO-003', title: 't', vendor: 'cisco-ios', removedIn: '0.10.0', reason: 'r', ...(replacedBy ? { replacedBy } : {}) } as RemovedRule;
      const d = removedDescription(r);
      expect(d.length).toBeGreaterThanOrEqual(110);
      expect(d.length).toBeLessThanOrEqual(155);
    }
  });
});

describe('prerelease placeholder text', () => {
  const upcoming: PrereleaseRule = {
    id: 'PAN-MGMT-004',
    status: 'upcoming',
    prerelease: '0.12.0-rc.1',
    tag: 'cli-v0.12.0-rc.1',
    arrivesIn: '0.12.0',
    source: { path: 'packages/rules-default/src/paloalto/panos-rules.ts', line: 1270 },
  };
  const withdrawn: PrereleaseRule = { id: upcoming.id, status: 'withdrawn', prerelease: upcoming.prerelease, tag: upcoming.tag, source: upcoming.source };

  test('prereleaseDescription, upcoming and withdrawn', () => {
    expect(prereleaseDescription(upcoming)).toBe(
      'PAN-MGMT-004 is in SentriFlow 0.12.0-rc.1, a prerelease. Its page, with examples and the fix, is published with release 0.12.0.',
    );
    expect(prereleaseDescription(withdrawn)).toBe(
      'PAN-MGMT-004 was in SentriFlow 0.12.0-rc.1, a prerelease, and is in no release. If your tool prints it, update to the latest release.',
    );
  });

  test('prereleaseNotice, upcoming and withdrawn', () => {
    expect(prereleaseNotice(upcoming)).toBe(
      'This rule is in SentriFlow 0.12.0-rc.1, a prerelease, and is planned for 0.12.0. Its page is published with that release.',
    );
    expect(prereleaseNotice(withdrawn)).toBe('This rule was in SentriFlow 0.12.0-rc.1, a prerelease, and is not in any release.');
  });

  test('prereleaseSourceUrl points at the file and line at the prerelease tag', () => {
    const url = 'https://github.com/sentriflow/sentriflow/blob/cli-v0.12.0-rc.1/packages/rules-default/src/paloalto/panos-rules.ts#L1270';
    expect(prereleaseSourceUrl(upcoming)).toBe(url);
    expect(prereleaseSourceUrl(withdrawn)).toBe(url);
  });

  test('prereleaseHeading names the planned release, or says prerelease only', () => {
    expect(prereleaseHeading(upcoming)).toBe('Planned for SentriFlow 0.12.0');
    expect(prereleaseHeading(withdrawn)).toBe('Prerelease only');
  });

  test('crumbsForPrerelease is Rules then the id (the vendor is unknown without the prerelease engine)', () => {
    const crumbs = [{ label: 'Rules', href: '/rules/' }, { label: 'PAN-MGMT-004' }];
    expect(crumbsForPrerelease(upcoming)).toEqual(crumbs);
    expect(crumbsForPrerelease(withdrawn)).toEqual(crumbs);
  });

  test('prereleaseDescription stays within 110 to 155 characters for short and long ids in both statuses (ruling C2)', () => {
    const lengths: number[] = [];
    for (const id of ['ABC', 'ARUWLC-WLAN-004']) {
      for (const r of [upcoming, withdrawn]) {
        const d = prereleaseDescription({ ...r, id });
        expect(d.startsWith(`${id} `)).toBe(true);
        lengths.push(d.length);
      }
    }
    expect(lengths).toEqual([118, 124, 130, 136]);
    for (const n of lengths) {
      expect(n).toBeGreaterThanOrEqual(110);
      expect(n).toBeLessThanOrEqual(155);
    }
  });

  test('an upcoming rule without arrivesIn is a data error, not "undefined" in the text', () => {
    const broken: PrereleaseRule = { ...withdrawn, status: 'upcoming' };
    expect(() => prereleaseDescription(broken)).toThrow(/arrivesIn/);
    expect(() => prereleaseNotice(broken)).toThrow(/arrivesIn/);
    expect(() => prereleaseHeading(broken)).toThrow(/arrivesIn/);
  });
});

describe('vendor page helpers', () => {
  test('renderInline escapes and marks code', () => {
    expect(renderInline('pass `--vendor <id>` & go')).toBe('pass <code>--vendor &lt;id&gt;</code> &amp; go');
  });
  test('vendorTitle and vendorDescription', () => {
    const v = { ...vendor('cisco-ios', 'Cisco IOS / IOS-XE'), ruleCount: 52, corpus: { deviceFiles: 1, sources: 1, detectedPct: 100, parseCleanPct: 100 } };
    expect(vendorTitle(v)).toBe('Cisco IOS / IOS-XE config linter: 52 rules, Tier 1 | SentriFlow');
    expect(vendorDescription(v)).toContain('on 1 public device config,');
    expect(vendorDescription({ ...v, tier: 'experimental', corpus: undefined })).toContain('No public device configs have been tested yet.');
  });
  test('rulesByCategory groups by category and keeps only the vendor', () => {
    const rs = [
      rule({ id: 'B', category: 'Routing', vendors: ['cisco-ios'] }),
      rule({ id: 'A', category: 'Routing', vendors: ['cisco-ios', 'arista-eos'] }),
      rule({ id: 'C', category: 'Logging', vendors: ['arista-eos'] }),
    ];
    expect(rulesByCategory(rs, 'cisco-ios').map((g) => [g.category, g.rules.map((r) => r.id)])).toEqual([['Routing', ['A', 'B']]]);
  });
  test('mostCommonFindings ranks by filesFired, breaks ties by id, drops zeros, caps at 5', () => {
    const p = (n: number) => ({ 'cisco-ios': { applicableFiles: 20, filesFired: n, findings: n } });
    const rs = ['G', 'F', 'E', 'D', 'C', 'B', 'A'].map((id, i) => rule({ id, vendors: ['cisco-ios'], prevalence: p(i === 0 ? 0 : 3) }));
    rs.push(rule({ id: 'Z', vendors: ['cisco-ios'], prevalence: p(9) }));
    expect(mostCommonFindings(rs, 'cisco-ios', 10).map((r) => r.id)).toEqual(['Z', 'A', 'B', 'C', 'D']);
    rs.push(rule({ id: 'Y', vendors: ['cisco-ios'], prevalence: { 'cisco-ios': { applicableFiles: 3, filesFired: 3, findings: 3 } } }));
    expect(mostCommonFindings(rs, 'cisco-ios', 10).map((r) => r.id)).not.toContain('Y');
  });
});

describe('engine label and rules.json in tag and development builds (review I1)', () => {
  const tagged = { version: '0.11.0', date: '2026-12-10', commit: 'aaaaaaaaaaaa', releaseDate: '2026-12-10', tag: 'cli-v0.11.0' };
  const dev = { version: '0.11.0-rc.1', date: '2026-12-03', commit: '3ae645564746', releaseDate: '2026-12-02' };
  test('a tag build names the release', () => {
    expect(engineLabel(tagged)).toBe('SentriFlow 0.11.0');
  });
  test('a development build names the release it follows and the commit', () => {
    expect(engineLabel(dev)).toBe('a development build after SentriFlow 0.11.0-rc.1 (commit 3ae645564746)');
  });
  test('the short build label: the version with a tag, else the development build and its commit', () => {
    expect(buildLabel(tagged)).toBe('v0.11.0');
    expect(buildLabel(dev)).toBe('a development build after v0.11.0-rc.1 (3ae645564746)');
  });
  test('the catalogue description names the build and stays 110 to 155 characters (C2)', () => {
    expect(catalogueDescription(tagged, 564, 16)).toBe(
      'The 564 rules SentriFlow 0.11.0 checks, for 16 network platforms. Filter by platform, severity or category; every rule has its own page.',
    );
    expect(catalogueDescription(dev, 564, 16)).toContain('a development build after v0.11.0-rc.1 (3ae645564746)');
    const long = { ...dev, version: '10.12.13-rc.12', commit: 'abcdefabcdef' };
    for (const b of [tagged, dev, long, { ...tagged, version: '10.12.13' }]) {
      for (const [n, p] of [[9, 1], [564, 16], [12345, 16]] as const) {
        const d = catalogueDescription(b, n, p);
        expect({ d, ok: d.length >= 110 && d.length <= 155 }).toEqual({ d, ok: true });
      }
    }
  });
  test('rules.json keeps version, and marks a development build with its commit', () => {
    const rules = [rule({ id: 'X-1', title: 'T', vendors: ['cisco-ios'], level: 'error', levels: ['error'], category: 'C', cwe: [], indexable: true })];
    const t = rulesJson(tagged, rules, 'https://www.example.com');
    expect(t.version).toBe('0.11.0');
    expect(t).not.toHaveProperty('build');
    expect(t).not.toHaveProperty('commit');
    expect(t.rules[0]?.url).toBe('https://www.example.com/rules/X-1/');
    const d = rulesJson(dev, rules, 'https://www.example.com');
    expect(d.version).toBe('0.11.0-rc.1');
    expect(d.build).toBe('development');
    expect(d.commit).toBe('3ae645564746');
  });
});

describe('why an Experimental platform is Experimental (review I8)', () => {
  const exp = (corpus?: SiteVendor['corpus']): SiteVendor => ({ ...vendor('nokia-sros', 'Nokia SR OS'), shortName: 'SR OS', tier: 'experimental', corpus });
  test('the bar in the tier paragraph is TIER1_BAR', () => {
    expect(TIER1_MEANS).toContain(`at least ${TIER1_BAR.minFiles} configs from at least ${TIER1_BAR.minSources} sources, ${TIER1_BAR.parseCleanPct}% parse clean, ${TIER1_BAR.detectedPct}% detected`);
  });
  test('names each part of the bar the platform misses, from the data', () => {
    expect(experimentalReason(exp({ deviceFiles: 41, sources: 3, detectedPct: 100, parseCleanPct: 90.2 }), 10)).toBe(
      'Why SR OS is Experimental: 90.2% of its public device configs parsed without a parser warning (the bar is 99%).',
    );
    expect(experimentalReason(exp({ deviceFiles: 13, sources: 3, detectedPct: 92.3, parseCleanPct: 100 }), 10)).toBe(
      'Why SR OS is Experimental: 13 public device configs (the bar is 20); 92.3% detected as the right platform (the bar is 95%).',
    );
    expect(experimentalReason(exp({ deviceFiles: 1, sources: 1, detectedPct: 100, parseCleanPct: 100 }), 10)).toBe(
      'Why SR OS is Experimental: 1 public device config (the bar is 20); 1 source (the bar is 2).',
    );
  });
  test('gives no rate below the minimum file count', () => {
    expect(experimentalReason(exp({ deviceFiles: 7, sources: 4, detectedPct: 50, parseCleanPct: 50 }), 10)).toBe(
      'Why SR OS is Experimental: 7 public device configs (the bar is 20).',
    );
  });
  test('a platform with no corpus files', () => {
    expect(experimentalReason(exp(undefined), 10)).toBe('Why SR OS is Experimental: no public device configs have been tested yet.');
  });
});

describe('prevalenceRows (review Minor 1)', () => {
  const all = [vendor('cisco-ios', 'Cisco IOS'), vendor('juniper-junos', 'Junos'), vendor('arista-eos', 'EOS')];
  const p = (fired: number, files: number) => ({ applicableFiles: files, filesFired: fired, findings: fired });
  test('a rule for every platform shows only the platforms where it fired', () => {
    const r = rule({ vendors: ['cisco-ios', 'juniper-junos', 'arista-eos'], prevalence: { 'cisco-ios': p(3, 50), 'juniper-junos': p(0, 300), 'arista-eos': p(2, 5) } });
    const rows = prevalenceRows(r, all, 10);
    expect(rows.rates.map((x) => x.vendor.id)).toEqual(['cisco-ios']);
    expect(rows.few.map((x) => x.id)).toEqual(['arista-eos']);
    expect(rows.notRun).toEqual([]);
    expect(rows.neverFired).toBe(false);
  });
  test('a rule for every platform that never fired says so, and names no platform', () => {
    const r = rule({ vendors: ['cisco-ios', 'juniper-junos', 'arista-eos'], prevalence: { 'cisco-ios': p(0, 50), 'juniper-junos': p(0, 300) } });
    const rows = prevalenceRows(r, all, 10);
    expect([rows.rates, rows.few, rows.notRun]).toEqual([[], [], []]);
    expect(rows.neverFired).toBe(true);
  });
  test('a rule for every platform that the corpus run predates is not "never fired"', () => {
    const many = all.map((v) => ({ ...v, corpus: { deviceFiles: 50, sources: 2, detectedPct: 100, parseCleanPct: 100 } }));
    const rows = prevalenceRows(rule({ vendors: ['cisco-ios', 'juniper-junos', 'arista-eos'], prevalence: {} }), many, 10);
    expect(rows.neverFired).toBe(false);
    expect(rows.notRun.map((v) => v.id)).toEqual(['cisco-ios', 'juniper-junos', 'arista-eos']);
  });
  test('a rule for some platforms shows each of them, fired or not', () => {
    const r = rule({ vendors: ['cisco-ios', 'juniper-junos'], prevalence: { 'cisco-ios': p(0, 50), 'juniper-junos': p(1, 300) } });
    expect(prevalenceRows(r, all, 10).rates.map((x) => x.vendor.id)).toEqual(['cisco-ios', 'juniper-junos']);
  });
});

describe('linkCommits (review Minor 8)', () => {
  test('links a bare commit hash to the commit, not words, numbers, tags or code', () => {
    expect(linkCommits('<p>Removed in commit e65e3a7, with de14f24.</p>')).toBe(
      '<p>Removed in commit <a class="ext mono" href="https://github.com/sentriflow/sentriflow/commit/e65e3a7">e65e3a7</a>, with <a class="ext mono" href="https://github.com/sentriflow/sentriflow/commit/de14f24">de14f24</a>.</p>',
    );
    expect(linkCommits('<p>A defaced 1234567 value</p>')).toBe('<p>A defaced 1234567 value</p>');
    expect(linkCommits('<p><code>e65e3a7</code> <a href="/x/e65e3a7/">x</a></p>')).toBe('<p><code>e65e3a7</code> <a href="/x/e65e3a7/">x</a></p>');
  });
});
