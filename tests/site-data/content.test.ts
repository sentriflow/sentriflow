/**
 * Website content files: the per-rule YAML, vendors.yaml and
 * removed-rules.yaml are read by `scripts/site-data/content.ts`, which rejects
 * malformed files and names each one in its error.
 */
import { describe, it, expect } from 'bun:test';
import { existsSync, mkdtempSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import { getAvailableVendors } from '@sentriflow/core';
import { ContentError, loadContent } from '../../scripts/site-data/content';

const CONTENT_DIR = 'packages/rules-default/content';

const TIER1 = ['cisco-ios', 'cisco-nxos', 'juniper-junos', 'arista-eos', 'paloalto-panos', 'vyos', 'cumulus-linux'];

const VALID_SOURCE = `sources:\n  - title: Vendor manual\n    url: https://example.com/manual\n`;

/** Write a content dir holding one rule file and empty vendors/removed files. */
function withRule(yaml: string, run: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), 'content-'));
    try {
        mkdirSync(join(dir, 'rules'));
        writeFileSync(join(dir, 'rules', 'TEST-001.yaml'), yaml);
        writeFileSync(join(dir, 'vendors.yaml'), '[]\n');
        writeFileSync(join(dir, 'removed-rules.yaml'), '[]\n');
        run(dir);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

function problemsFor(yaml: string): string[] {
    let problems: string[] = [];
    withRule(yaml, (dir) => {
        try {
            loadContent(dir);
        } catch (e) {
            expect(e).toBeInstanceOf(ContentError);
            problems = (e as ContentError).problems;
        }
    });
    return problems;
}

describe('content files in the repository', () => {
    const content = loadContent(CONTENT_DIR);

    it('loads without throwing', () => {
        expect(content.rules.size).toBeGreaterThan(0);
    });

    it('has a file for every rule id and no file for anything else', () => {
        const ids = new Set(allRules.map((r) => r.id));
        const files = readdirSync(join(CONTENT_DIR, 'rules'))
            .filter((f) => f.endsWith('.yaml'))
            .map((f) => f.replace(/\.yaml$/, ''));
        expect(files.filter((f) => !ids.has(f))).toEqual([]);
        expect([...ids].filter((id) => !existsSync(join(CONTENT_DIR, 'rules', `${id}.yaml`)))).toEqual([]);
        expect(content.rules.size).toBe(ids.size);
    });

    it('seeds at least one title, each at most 90 characters', () => {
        const titles = [...content.rules.values()].map((r) => r.title).filter((t): t is string => t !== undefined);
        expect(titles.length).toBeGreaterThanOrEqual(1);
        for (const t of titles) {
            expect(t.length).toBeLessThanOrEqual(90);
            expect(t.endsWith('.')).toBe(false);
        }
    });

    it('keeps each title to one clause (no run-on default note)', () => {
        // A second clause: a lower-case word, then a capitalised word that starts a new
        // sentence, or a note about the default. Seeded titles came from JSDoc lines that
        // ran a summary and a "defaults to" note together. The "<Word> is/are/should/must"
        // branch needs an all-lower-case word before it, so a multi-word name such as
        // "IP Source Guard should" (VOSS-DATA-003) is accepted.
        const secondClause =
            /[a-z0-9]\s+(?:The|This|It|Default|Disabled|Enabled|Passive)\b|(?:^|\s)[a-z0-9][a-z0-9-]*\s+[A-Z][a-z]+\s+(?:is|are|should|must)\b/;
        const defaultNote = /\bby default\b|\bdefaults? (?:to|is)\b/i;
        const runOn = [...content.rules.entries()]
            .filter(([, r]) => r.title !== undefined && (secondClause.test(r.title) || defaultNote.test(r.title)))
            .map(([id, r]) => `${id}: ${r.title}`);
        expect(runOn).toEqual([]);
    });

    it('describes the merged CDP, LLDP and console-line behaviour', () => {
        const checks = (id: string): string => content.rules.get(id)?.checks ?? '';
        // Global switches now clear every interface.
        expect(checks('NET-SVC-005')).toContain('`no cdp run`');
        expect(checks('NET-SVC-005')).not.toContain('does not clear a finding');
        expect(checks('NET-SVC-006')).toContain('`no lldp run`');
        expect(checks('NET-SVC-006')).toContain('`feature lldp`');
        expect(checks('NET-SVC-006')).toContain('`info`');
        expect(checks('NET-SVC-006')).not.toContain('is not taken into account');
        // Console, tty and absolute lines get the line-password message.
        expect(checks('NET-SEC-001')).toContain('`line con 0`');
        expect(checks('NET-SEC-001')).not.toMatch(/elsewhere, including under `line con 0`/);
    });

    it('marks the rules that carry a known issue', () => {
        const transcripts = ['CUM-CMD-001', 'CUM-CMD-002'];
        for (const id of transcripts) {
            expect(content.rules.get(id)?.knownIssue).toContain('CLI 0.22.1 always passes');
            expect(content.rules.get(id)?.checks).toContain('CLI 0.23.1 checks command transcripts');
        }
        // JUN-MGMT-008 reports the console form a device prints on one line.
        expect(content.rules.get('JUN-MGMT-008')?.knownIssue).toContain('ports { console log-out-on-disconnect; }');
        // Juniper's noncontiguous-area example reaches the backbone through a virtual link.
        expect(content.rules.get('JUN-OSPF-001')?.knownIssue).toContain('virtual-link');
        // HUAWEI-VTY-002 reports a VTY block without `protocol inbound`, though SSH is the default.
        expect(content.rules.get('HUAWEI-VTY-002')?.knownIssue).toContain('support SSH by default');
        // HUAWEI-SYS-001 reports only an empty `sysname` line; HUAWEI-CTRL-001 reports a default that is on.
        expect(content.rules.get('HUAWEI-SYS-001')?.knownIssue).toContain('only a sysname line with a trailing space and no name fails');
        expect(content.rules.get('HUAWEI-CTRL-001')?.knownIssue).toContain('enabled by default in V200R009 and later');
        // HUAWEI-IF-006 reads a command the S5700/S6700 guide does not have; HUAWEI-IF-007 reports a default that is off.
        expect(content.rules.get('HUAWEI-IF-006')?.knownIssue).toContain('that guide turns forwarding on with ip forward-broadcast');
        expect(content.rules.get('HUAWEI-IF-007')?.knownIssue).toContain('gives routed proxy ARP as off on an interface');
        // HUAWEI-OSPF-003 reports an OSPFv3 area that is authenticated in a way the rule does not read.
        expect(content.rules.get('HUAWEI-OSPF-003')?.knownIssue).toContain('is reported as having no authentication');
        expect(content.rules.get('EXOS-CTRL-003')?.knownIssue).toContain('tagged vlan <IDs>');
        expect(content.rules.get('EXOS-MGMT-009')?.knownIssue).toContain('help-off');
        expect(content.rules.get('EXOS-OSPF-001')?.knownIssue).toContain('VLANs added after');
        expect(content.rules.get('EXOS-VLAN-001')?.knownIssue).toContain('test-lab');
        expect(content.rules.get('EXOS-VLAN-002')?.knownIssue).toContain('VLAN ID list');
        expect(content.rules.get('NOKIA-IF-002')?.knownIssue).toContain('unnumbered interface');
        expect(content.rules.get('VOSS-MGMT-003')?.knownIssue).toContain('default cli timeout');
        expect(content.rules.get('VOSS-MGMT-004')?.knownIssue).toContain('default web-server secure-only');
        expect(content.rules.get('VOSS-MGMT-010')?.knownIssue).toContain('default password default-lockout-retries');
        const mikrotikNotices = {
            'MIK-BGP-001': 'omits the TCP MD5 key',
            'MIK-BGP-002': 'inherited from a RouterOS BGP template',
            'MIK-BGP-003': 'input.filter-nlri',
            'MIK-FW-001': 'limited to TCP port 25',
            'MIK-FW-004': 'related traffic alone',
            'MIK-FW-007': 'one destination port',
            'MIK-HA-001': 'omits the VRRP password',
            'MIK-LOG-001': 'no logging rule uses',
            'MIK-SEC-004': 'omits user accounts',
            'MIK-SEC-006': 'read-access and write-access',
            'MIK-SYS-003': 'DNS-over-HTTPS',
        };
        for (const [id, detail] of Object.entries(mikrotikNotices)) {
            expect(content.rules.get(id)?.knownIssue).toContain(detail);
        }
        const marked = [...content.rules.entries()].filter(([, r]) => r.knownIssue !== undefined).map(([id]) => id);
        expect(marked.sort()).toEqual([...transcripts, ...Object.keys(mikrotikNotices), 'AOSCX-L2-003', 'AOSSW-L2-002', 'ARU-AAA-001', 'ARU-AAA-003', 'ARU-HA-001', 'ARU-MGMT-004', 'ARU-RAD-001', 'ARUWLC-RF-002', 'ARUWLC-VAP-001', 'ARUWLC-VAP-002', 'ARUWLC-VAP-003', 'ARUWLC-WLAN-001', 'CISCO-SEC-002', 'EXOS-CTRL-003', 'EXOS-MGMT-009', 'EXOS-OSPF-001', 'EXOS-VLAN-001', 'EXOS-VLAN-002', 'HUAWEI-CTRL-001', 'HUAWEI-IF-006', 'HUAWEI-IF-007', 'HUAWEI-OSPF-003', 'HUAWEI-SYS-001', 'HUAWEI-VTY-002', 'JUN-MGMT-008', 'JUN-OSPF-001', 'NOKIA-IF-002', 'NXOS-AAA-007', 'VOSS-MGMT-003', 'VOSS-MGMT-004', 'VOSS-MGMT-010'].sort());
    });

    it('lists every vendor, Tier 1 first', () => {
        const ids = content.vendors.map((v) => v.id);
        expect([...ids].sort()).toEqual([...getAvailableVendors()].sort());
        const tiers = content.vendors.map((v) => v.tier);
        const firstExperimental = tiers.indexOf('experimental');
        expect(tiers.slice(firstExperimental).every((t) => t === 'experimental')).toBe(true);
        expect(content.vendors.filter((v) => v.tier === 'tier1').map((v) => v.id).sort()).toEqual([...TIER1].sort());
        for (const v of content.vendors) expect(v.exportCommands.length).toBeGreaterThan(0);
    });

    it('records the Cisco ASA and IOS-XR gap on cisco-ios', () => {
        const ios = content.vendors.find((v) => v.id === 'cisco-ios');
        expect(ios?.knownGaps).toContain('Cisco ASA and IOS-XR are not supported; the tool reports them as unrecognised.');
        expect(ios?.guides.length).toBeGreaterThan(0);
    });

    it('loads the removed rules with unique ids', () => {
        expect(content.removed.length).toBeGreaterThan(0);
        expect(new Set(content.removed.map((r) => r.id)).size).toBe(content.removed.length);
    });
});

describe('content validation', () => {
    it('accepts a comment-only rule file as empty content', () => {
        withRule('# Needs a title.\n', (dir) => {
            expect(loadContent(dir).rules.get('TEST-001')).toEqual({ sources: [] });
        });
    });

    it('accepts a complete rule file', () => {
        const yaml = `title: Telnet is disabled\nchecks: |\n  Looks for telnet.\n\n  Second paragraph.\nwhy: Cleartext.\n${VALID_SOURCE}checked:\n  against: https://example.com/manual\n  date: 2026-12-01\ntopic: remote-access\n`;
        withRule(yaml, (dir) => {
            const rule = loadContent(dir).rules.get('TEST-001');
            expect(rule?.title).toBe('Telnet is disabled');
            expect(rule?.checked?.date).toBe('2026-12-01');
            expect(rule?.topic).toBe('remote-access');
        });
    });

    it('rejects why without sources, naming the file', () => {
        const p = problemsFor('why: Cleartext.\n');
        expect(p.length).toBeGreaterThan(0);
        expect(p.every((m) => m.includes('TEST-001.yaml'))).toBe(true);
    });

    it('rejects checked.against that is not one of the sources', () => {
        const p = problemsFor(`${VALID_SOURCE}checked:\n  against: https://example.com/other\n  date: 2026-12-01\n`);
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('against'))).toBe(true);
    });

    it('rejects an http:// source url', () => {
        const p = problemsFor('sources:\n  - title: Manual\n    url: http://example.com/manual\n');
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('https://'))).toBe(true);
    });

    it('rejects a title that ends with a full stop', () => {
        const p = problemsFor('title: Telnet is disabled.\n');
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('title'))).toBe(true);
    });

    it('rejects a title over 90 characters', () => {
        const p = problemsFor(`title: ${'a'.repeat(91)}\n`);
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('title'))).toBe(true);
    });

    it('accepts a plain-text knownIssue and rejects an empty one', () => {
        withRule('knownIssue: Never reports a finding.\n', (dir) => {
            expect(loadContent(dir).rules.get('TEST-001')?.knownIssue).toBe('Never reports a finding.');
        });
        const p = problemsFor('knownIssue: ""\n');
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('knownIssue'))).toBe(true);
    });

    it('rejects an unknown key', () => {
        const p = problemsFor('summary: nope\n');
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('summary'))).toBe(true);
    });

    it('rejects a topic that is not kebab-case', () => {
        const p = problemsFor('topic: Remote_Access\n');
        expect(p.some((m) => m.includes('TEST-001.yaml') && m.includes('topic'))).toBe(true);
    });
});
