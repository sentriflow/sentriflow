// Nokia SR OS rules judge a statement written with two spaces or a tab between
// its words as they judge it written with one: they read the statement's words
// (`id`), not the line as written (`rawText`).

import { describe, expect, test } from 'bun:test';
import { NokiaSROSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES } from '../examples';
import { allNokiaRules } from '../src/nokia/sros-rules';
import { respace, type RespaceMode } from '../../../scripts/corpus/respace';

type Row = [ruleId: string, passed: boolean, level: string, startLine: number | null, nodeId: string, message: string];

const rows = (results: RuleResult[]): Row[] =>
    results.map((r) => [r.ruleId, r.passed, r.level, r.loc?.startLine ?? null, r.nodeId, r.message]);

/** Rows of every Nokia rule on `text`, or of the rules named in `only`. */
const runAll = (text: string, only?: readonly string[]): Row[] =>
    rows(new RuleEngine().run(parse(text), allNokiaRules)).filter(([id]) => !only || only.includes(id));

const lines = (...text: string[]): string => [...text, ''].join('\n');

const parse = (text: string) => new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(text);

const MODES: readonly RespaceMode[] = ['double', 'tab'];

const examples = Object.entries(RULE_EXAMPLES).filter(([, example]) => example.vendor === 'nokia');

/** `classic` (indentation and `exit`) or `md-cli` (braces), as the parser reads the text. */
const formOf = (text: string): string => {
    const parser = new SchemaAwareParser({ vendor: NokiaSROSSchema });
    parser.parse(text);
    return parser.getInputFormat() === 'brace' ? 'md-cli' : 'classic';
};

describe('Nokia rule examples, respaced', () => {
    test('the examples cover both the classic and the MD-CLI form', () => {
        const forms = new Set(examples.flatMap(([, e]) => [formOf(e.fail), formOf(e.pass)]));
        expect([...forms].sort()).toEqual(['classic', 'md-cli']);
        expect(examples.length).toBeGreaterThanOrEqual(29);
    });

    for (const [ruleId, example] of examples) {
        const rule = allNokiaRules.find((r) => r.id === ruleId);
        for (const kind of ['fail', 'pass'] as const) {
            const text = example[kind];
            for (const mode of MODES) {
                test(`${ruleId} ${kind} (${formOf(text)}), respaced ${mode}`, () => {
                    expect(rule).toBeDefined();
                    if (!rule) return;
                    const respaced = respace(text, mode);
                    expect(respaced).not.toBe(text);
                    const run = (config: string) => rows(new RuleEngine().run(parse(config), [rule]));
                    const asWritten = run(text);
                    expect(asWritten.length).toBeGreaterThan(0);
                    expect(run(respaced)).toEqual(asWritten);
                });
            }
        }
    }
});

// Statements whose words and raw line differ by more than spacing: a quoted
// value holding `{` before the block's own `{`, and the body lines of a quoted
// message (each its own node). Every Nokia rule gives what 0.16.0 gave.
describe('Nokia statements whose raw line differs from their words', () => {
    const QUOTED_BRACE = [
        'configure {',
        '    port 1/1/1 {',
        '        description "a  {"  {',
        '        }',
        '        ethernet {',
        '            mode network',
        '        }',
        '    }',
        '    router "Base" {',
        '        interface "core  {"  {',
        '            port 1/1/1',
        '        }',
        '        ospf 0 {',
        '            area 0.0.0.0 {',
        '                interface "core  {"  {',
        '                }',
        '            }',
        '        }',
        '    }',
        '}',
        '',
    ].join('\n');

    const MESSAGE_BODY = [
        'configure {',
        '    system {',
        '        security {',
        '            pre-login-message "Authorized use only',
        '            tacplus  server 1 is the message, not a server',
        '            all sessions are tacacs logged',
        '            "',
        '        }',
        '    }',
        '}',
        '',
    ].join('\n');

    // Results of every Nokia rule at 0.16.0 (c8e333c).
    const REL: Record<string, Row[]> = {
        QUOTED_BRACE: [
            ['NOKIA-SYS-003', true, 'info', 0, 'configure', 'Not judged: this is not a whole configuration (a fragment or an editor selection), so a setting it does not contain is not reported as missing.'],
            ['NOKIA-SEC-003', true, 'info', 0, 'configure', 'Every secret is saved hashed.'],
            ['NOKIA-PORT-001', true, 'info', 1, 'port 1/1/1', 'Port is disabled (no admin-state: ports are disabled until enabled), description optional.'],
            ['NOKIA-PORT-002', false, 'info', 1, 'port 1/1/1', 'Port 1/1/1 does not have explicit admin-state configuration.'],
            ['NOKIA-IF-001', false, 'warning', 9, 'interface "core  {"', 'Interface "core  {" has no description.'],
            ['NOKIA-IF-002', false, 'warning', 9, 'interface "core  {"', 'Interface "core  {" has no IP address configured.'],
            ['NOKIA-CPM-002', false, 'info', 9, 'interface "core  {"', 'Interface "core" has no CPU protection policy. Consider applying cpu-protection.'],
            ['NOKIA-DATA-001', false, 'info', 9, 'interface "core  {"', 'Interface "core" does not have an ingress IP filter. Consider adding ACLs for traffic filtering.'],
            ['NOKIA-URPF-001', false, 'info', 9, 'interface "core  {"', 'Interface "core" does not have uRPF configured. Consider enabling for anti-spoofing.'],
            ['NOKIA-PORT-001', true, 'info', 10, 'port 1/1/1', 'Port reference, not a port configuration block.'],
            ['NOKIA-PORT-002', true, 'info', 10, 'port 1/1/1', 'Port reference, not a port configuration block.'],
            ['NOKIA-OSPF-001', false, 'info', 12, 'ospf 0', 'OSPF admin-state is not enabled.'],
            ['NOKIA-CTRL-001', true, 'info', 12, 'ospf 0', 'OSPF is not enabled.'],
            ['NOKIA-OSPF-002', true, 'info', 13, 'area 0.0.0.0', 'OSPF area 0.0.0.0 has interfaces configured.'],
            ['NOKIA-IF-001', true, 'info', 14, 'interface "core  {"', 'Protocol interface reference, not a router or service interface.'],
            ['NOKIA-IF-002', true, 'info', 14, 'interface "core  {"', 'Protocol interface reference, not a router or service interface.'],
        ],
        MESSAGE_BODY: [
            ['NOKIA-SYS-003', true, 'info', 0, 'configure', 'Not judged: this is not a whole configuration (a fragment or an editor selection), so a setting it does not contain is not reported as missing.'],
            ['NOKIA-SEC-003', true, 'info', 0, 'configure', 'Every secret is saved hashed.'],
            ['NOKIA-SYS-001', false, 'warning', 1, 'system', 'System name is not configured.'],
            ['NOKIA-SEC-001', true, 'info', 2, 'security', 'SSH is enabled (default server-admin-state enable).'],
            ['NOKIA-SEC-002', true, 'info', 2, 'security', 'Telnet is not enabled.'],
            ['NOKIA-MGMT-001', true, 'info', 2, 'security', 'TACACS+ authentication is configured.'],
            ['NOKIA-MGMT-002', false, 'warning', 2, 'security', 'No SSH server cipher list is configured ("system security" has no "ssh" block); the SR OS default list includes 3des-cbc and CBC ciphers. Configure server-cipher-list with aes*-ctr ciphers only.'],
            ['NOKIA-MGMT-005', false, 'warning', 2, 'security', 'Management access filter is not configured (or has no entries). Restrict management access to authorized sources.'],
            ['NOKIA-CPM-001', false, 'warning', 2, 'security', 'CPM filter is not configured. Protect the control plane from unauthorized access.'],
        ],
    };

    // A block written on one line. Its own statement is its `id` (`ospf 0`), so
    // an empty `ospf 0 { }` is read as an OSPF instance; 0.16.0 read the line
    // `ospf 0 { }` and judged no OSPF instance here. A statement written before
    // a nested block on the same line is not split from it by the parser
    // (`admin-state enable lacp`), so `getAdminState` reads the block's line,
    // its spacing collapsed: written with two spaces or a tab it gives the same.
    test('a block written on one line', () => {
        const empty = lines('configure {', '    router "Base" {', '        ospf 0 { }', '    }', '}');
        expect(runAll(empty, ['NOKIA-CTRL-001'])).toEqual([['NOKIA-CTRL-001', true, 'info', 2, 'ospf 0', 'OSPF is not enabled.']]);

        const text = lines(
            'configure {',
            '    lag "lag-2" { admin-state enable lacp { mode active } }',
            '    router "Base" {',
            '        ospf 0 { admin-state enable area 0.0.0.0 { interface "a" { } } }',
            '    }',
            '    port 1/1/1 { admin-state enable ethernet { mode network } }',
            '}'
        );
        const only = ['NOKIA-LAG-002', 'NOKIA-OSPF-001', 'NOKIA-PORT-001', 'NOKIA-PORT-002'];
        const expected: Row[] = [
            ['NOKIA-LAG-002', true, 'info', 1, 'lag "lag-2"', 'LAG "lag-2" is enabled.'],
            ['NOKIA-OSPF-001', true, 'info', 3, 'ospf 0', 'OSPF is enabled.'],
            ['NOKIA-PORT-001', false, 'warning', 5, 'port 1/1/1', 'Port 1/1/1 is enabled but has no description.'],
            ['NOKIA-PORT-002', true, 'info', 5, 'port 1/1/1', 'Port 1/1/1 has admin-state configured.'],
        ];
        expect(runAll(text, only)).toEqual(expected);
        for (const mode of ['double', 'tab', 'mixed'] as const) {
            expect({ mode, rows: runAll(respace(text, mode), only) }).toEqual({ mode, rows: expected });
        }
    });

    // In indentation input `id` keeps a trailing `{`; the rules read the
    // statement without it, as 0.16.0 did.
    test('a trailing { in indentation input', () => {
        const text = [
            'configure',
            '    router',
            '        ospf 0 {',
            '            area 0.0.0.0',
            '                interface "to-pe2" {',
            '                exit',
            '            exit',
            '            no shutdown',
            '        exit',
            '    exit',
            'exit',
            '',
        ].join('\n');
        expect(formOf(text)).toBe('classic');
        expect(runAll(text).map((row) => row.slice(0, 4))).toEqual([
            ['NOKIA-SYS-003', true, 'info', 0],
            ['NOKIA-SEC-003', true, 'info', 0],
            ['NOKIA-OSPF-001', true, 'info', 2],
            ['NOKIA-CTRL-001', false, 'warning', 4],
            ['NOKIA-OSPF-002', true, 'info', 3],
            ['NOKIA-IF-001', true, 'info', 4],
            ['NOKIA-IF-002', true, 'info', 4],
        ]);
    });

    for (const [name, text] of [['QUOTED_BRACE', QUOTED_BRACE], ['MESSAGE_BODY', MESSAGE_BODY]] as const) {
        test(`${name}: as written, the results of 0.16.0`, () => {
            expect(runAll(text)).toEqual(REL[name] ?? []);
        });

        for (const mode of MODES) {
            test(`${name}: respaced ${mode}, the same results`, () => {
                expect(runAll(respace(text, mode))).toEqual(REL[name] ?? []);
            });
        }
    }
});

// Classic CLI: `no shutdown` and `shutdown` under ntp, lag, ospf, isis, rsvp and
// bgp, written with one space, two spaces or a tab, give the same rows.
describe('Nokia classic CLI administrative state, respaced', () => {
    test('no shutdown', () => {
        const text = lines(
            'configure',
            '    system',
            '        name "pe1"',
            '        time',
            '            ntp',
            '                server 192.0.2.1 key 1',
            '                no shutdown',
            '            exit',
            '        exit',
            '    exit',
            '    lag 1',
            '        description "core"',
            '        port 1/1/1',
            '        lacp active administrative-key 32768',
            '        no shutdown',
            '    exit',
            '    router Base',
            '        ospf 0',
            '            area 0.0.0.0',
            '                interface "to-pe2"',
            '                exit',
            '            exit',
            '            no shutdown',
            '        exit',
            '        isis 0',
            '            interface "to-pe2"',
            '            exit',
            '            no shutdown',
            '        exit',
            '        rsvp',
            '            interface "to-pe2"',
            '            exit',
            '            no shutdown',
            '        exit',
            '        bgp',
            '            group "EBGP"',
            '                type external',
            '                neighbor 192.0.2.2',
            '                    peer-as 64500',
            '                exit',
            '            exit',
            '            no shutdown',
            '        exit',
            '    exit',
            'exit all'
        );
        const expected: Row[] = [
            ['NOKIA-SYS-003', true, 'info', 4, 'ntp', 'NTP is enabled and a server is configured.'],
            ['NOKIA-MGMT-004', true, 'info', 4, 'ntp', 'NTP authentication is configured.'],
            ['NOKIA-LAG-002', true, 'info', 10, 'lag 1', 'LAG 1 is enabled.'],
            ['NOKIA-LAG-003', true, 'info', 10, 'lag 1', 'LAG 1 has LACP configured.'],
            ['NOKIA-OSPF-001', true, 'info', 17, 'ospf 0', 'OSPF is enabled.'],
            ['NOKIA-CTRL-001', false, 'warning', 19, 'interface "to-pe2"', 'OSPF interface "to-pe2" has no authentication. Configure an authentication keychain or message-digest key.'],
            ['NOKIA-CTRL-002', false, 'warning', 24, 'isis 0', 'IS-IS is enabled without authentication. Configure an authentication key or keychain.'],
            ['NOKIA-CTRL-004', false, 'warning', 30, 'interface "to-pe2"', 'RSVP interface "to-pe2" has no authentication. Configure an authentication key or keychain.'],
            ['NOKIA-BGP-002', true, 'info', 34, 'bgp', 'BGP is enabled.'],
            ['NOKIA-BGP-006', false, 'warning', 37, 'neighbor 192.0.2.2', 'External BGP neighbor 192.0.2.2 has no authentication at neighbor, group or BGP level.'],
            ['NOKIA-BGP-009', false, 'warning', 37, 'neighbor 192.0.2.2', 'External BGP neighbor 192.0.2.2 does not have prefix-limit configured. Protect against route table exhaustion.'],
        ];
        expect(runAll(text, ['NOKIA-SYS-003', 'NOKIA-MGMT-004', 'NOKIA-LAG-002', 'NOKIA-LAG-003', 'NOKIA-OSPF-001', 'NOKIA-CTRL-001', 'NOKIA-CTRL-002', 'NOKIA-CTRL-004', 'NOKIA-BGP-002', 'NOKIA-BGP-006', 'NOKIA-BGP-009'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-SYS-003', 'NOKIA-MGMT-004', 'NOKIA-LAG-002', 'NOKIA-LAG-003', 'NOKIA-OSPF-001', 'NOKIA-CTRL-001', 'NOKIA-CTRL-002', 'NOKIA-CTRL-004', 'NOKIA-BGP-002', 'NOKIA-BGP-006', 'NOKIA-BGP-009']) }).toEqual({ mode, rows: expected });
    });

    test('shutdown', () => {
        const text = lines(
            'configure',
            '    system',
            '        name "pe1"',
            '        time',
            '            ntp',
            '                server 192.0.2.1 key 1',
            '                shutdown',
            '            exit',
            '        exit',
            '    exit',
            '    lag 1',
            '        description "core"',
            '        port 1/1/1',
            '        lacp active administrative-key 32768',
            '        shutdown',
            '    exit',
            '    router Base',
            '        ospf 0',
            '            area 0.0.0.0',
            '                interface "to-pe2"',
            '                exit',
            '            exit',
            '            shutdown',
            '        exit',
            '        isis 0',
            '            interface "to-pe2"',
            '            exit',
            '            shutdown',
            '        exit',
            '        rsvp',
            '            interface "to-pe2"',
            '            exit',
            '            shutdown',
            '        exit',
            '        bgp',
            '            group "EBGP"',
            '                type external',
            '                neighbor 192.0.2.2',
            '                    peer-as 64500',
            '                exit',
            '            exit',
            '            shutdown',
            '        exit',
            '    exit',
            'exit all'
        );
        const expected: Row[] = [
            ['NOKIA-SYS-003', false, 'warning', 4, 'ntp', 'NTP is configured but not enabled: "admin-state enable" (classic CLI: "no shutdown") is not set under "time ntp", so the node does not synchronise its clock.'],
            ['NOKIA-MGMT-004', true, 'info', 4, 'ntp', 'NTP is not enabled.'],
            ['NOKIA-LAG-002', false, 'info', 10, 'lag 1', 'LAG 1 is not enabled.'],
            ['NOKIA-LAG-003', true, 'info', 10, 'lag 1', 'LAG is disabled.'],
            ['NOKIA-OSPF-001', false, 'info', 17, 'ospf 0', 'OSPF admin-state is not enabled.'],
            ['NOKIA-CTRL-001', true, 'info', 17, 'ospf 0', 'OSPF is not enabled.'],
            ['NOKIA-CTRL-002', true, 'info', 24, 'isis 0', 'IS-IS is not enabled.'],
            ['NOKIA-CTRL-004', true, 'info', 29, 'rsvp', 'RSVP is not enabled.'],
            ['NOKIA-BGP-002', false, 'info', 34, 'bgp', 'BGP admin-state is not enabled.'],
            ['NOKIA-BGP-006', true, 'info', 34, 'bgp', 'BGP is not enabled.'],
            ['NOKIA-BGP-009', true, 'info', 34, 'bgp', 'BGP is not enabled.'],
        ];
        expect(runAll(text, ['NOKIA-SYS-003', 'NOKIA-MGMT-004', 'NOKIA-LAG-002', 'NOKIA-LAG-003', 'NOKIA-OSPF-001', 'NOKIA-CTRL-001', 'NOKIA-CTRL-002', 'NOKIA-CTRL-004', 'NOKIA-BGP-002', 'NOKIA-BGP-006', 'NOKIA-BGP-009'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-SYS-003', 'NOKIA-MGMT-004', 'NOKIA-LAG-002', 'NOKIA-LAG-003', 'NOKIA-OSPF-001', 'NOKIA-CTRL-001', 'NOKIA-CTRL-002', 'NOKIA-CTRL-004', 'NOKIA-BGP-002', 'NOKIA-BGP-006', 'NOKIA-BGP-009']) }).toEqual({ mode, rows: expected });
    });
});

// A statement written after the `{` of a block on the block's line belongs to
// that block, not to the block around it.
describe('Nokia statements inside a block written on one line', () => {
    // A block opened on its parent's line and continued on later lines keeps
    // those lines: the group's `admin-state disable` is the group's, not the
    // instance's. The rows are those of `group "EBGP" {` on its own line.
    test('a block opened on its parent\'s line keeps its later statements', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        bgp { group "EBGP" {',
            '                type external',
            '                admin-state disable',
            '            }',
            '            neighbor "192.0.2.1" {',
            '                group "EBGP"',
            '            }',
            '        }',
            '    }',
            '}'
        );
        const only = ['NOKIA-BGP-005', 'NOKIA-BGP-006', 'NOKIA-BGP-007', 'NOKIA-BGP-008', 'NOKIA-BGP-009', 'NOKIA-HA-002'];
        const expected: Row[] = [
            ['NOKIA-BGP-005', false, 'info', 2, 'bgp', 'BGP graceful restart is not configured. Consider enabling for high availability.'],
            ['NOKIA-BGP-006', true, 'info', 2, 'bgp', 'BGP neighbors have authentication configured.'],
            ['NOKIA-BGP-007', true, 'info', 2, 'bgp', 'External BGP neighbors have TTL security configured.'],
            ['NOKIA-BGP-008', true, 'info', 2, 'bgp', 'External BGP neighbors have import policies.'],
            ['NOKIA-BGP-009', true, 'info', 2, 'bgp', 'External BGP neighbors have prefix limits.'],
            ['NOKIA-HA-002', false, 'info', 2, 'bgp', 'BFD is not configured for BGP. Consider enabling for fast failure detection.'],
        ];
        expect(runAll(text, only)).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), only) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0 gave the same rows.
    test('a disabled group leaves the BGP instance enabled', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        bgp {',
            '            group "OLD" { admin-state disable }',
            '            group "EBGP" {',
            '                type external',
            '                peer-as 64500',
            '                neighbor "192.0.2.1" {',
            '                }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-SYS-003', true, 'info', 0, 'configure', 'Not judged: this is not a whole configuration (a fragment or an editor selection), so a setting it does not contain is not reported as missing.'],
            ['NOKIA-SEC-003', true, 'info', 0, 'configure', 'Every secret is saved hashed.'],
            ['NOKIA-BGP-001', false, 'warning', 2, 'bgp', 'BGP router-id is not configured. Configure a stable router-id.'],
            ['NOKIA-BGP-002', true, 'info', 2, 'bgp', 'BGP is enabled (default admin-state enable).'],
            ['NOKIA-BGP-005', false, 'info', 2, 'bgp', 'BGP graceful restart is not configured. Consider enabling for high availability.'],
            ['NOKIA-BGP-006', false, 'warning', 7, 'neighbor "192.0.2.1"', 'External BGP neighbor 192.0.2.1 has no authentication at neighbor, group or BGP level.'],
            ['NOKIA-BGP-007', false, 'warning', 7, 'neighbor "192.0.2.1"', 'External BGP neighbor 192.0.2.1 does not have TTL security (GTSM) configured.'],
            ['NOKIA-BGP-008', false, 'info', 7, 'neighbor "192.0.2.1"', 'External BGP neighbor 192.0.2.1 has no import policy. SR OS 19.5.R1 and later reject its routes by default; earlier releases accept all. Configure an import policy that filters prefixes.'],
            ['NOKIA-BGP-009', false, 'warning', 7, 'neighbor "192.0.2.1"', 'External BGP neighbor 192.0.2.1 does not have prefix-limit configured. Protect against route table exhaustion.'],
            ['NOKIA-HA-002', false, 'info', 2, 'bgp', 'BFD is not configured for BGP. Consider enabling for fast failure detection.'],
            ['NOKIA-BGP-003', false, 'info', 3, 'group "OLD"', 'BGP group "OLD" has no description.'],
            ['NOKIA-BGP-003', false, 'info', 4, 'group "EBGP"', 'BGP group "EBGP" has no description.'],
        ];
        expect(runAll(text, undefined)).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), undefined) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0 gave the same rows but NOKIA-CTRL-004: it read the line `interface "x" { admin-state disable }`
    // twice as an enabled interface without authentication (two warnings at line 7).
    test('a disabled interface leaves IS-IS, RSVP and LDP enabled', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        isis 0 {',
            '            interface "x" { admin-state disable }',
            '            admin-state enable',
            '        }',
            '        rsvp {',
            '            interface "x" { admin-state disable }',
            '            admin-state enable',
            '        }',
            '        ldp {',
            '            interface-parameters { interface "x" { admin-state disable } }',
            '            admin-state enable',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-SYS-003', true, 'info', 0, 'configure', 'Not judged: this is not a whole configuration (a fragment or an editor selection), so a setting it does not contain is not reported as missing.'],
            ['NOKIA-SEC-003', true, 'info', 0, 'configure', 'Every secret is saved hashed.'],
            ['NOKIA-CTRL-002', false, 'warning', 2, 'isis 0', 'IS-IS is enabled without authentication. Configure an authentication key or keychain.'],
            ['NOKIA-IF-001', true, 'info', 3, 'interface "x"', 'Protocol interface reference, not a router or service interface.'],
            ['NOKIA-IF-002', true, 'info', 3, 'interface "x"', 'Protocol interface reference, not a router or service interface.'],
            ['NOKIA-CTRL-004', true, 'info', 6, 'rsvp', 'RSVP interfaces have authentication configured.'],
            ['NOKIA-IF-001', true, 'info', 7, 'interface "x"', 'Protocol interface reference, not a router or service interface.'],
            ['NOKIA-IF-002', true, 'info', 7, 'interface "x"', 'Protocol interface reference, not a router or service interface.'],
            ['NOKIA-CTRL-003', false, 'warning', 10, 'ldp', 'LDP is enabled without authentication. Configure an authentication key or keychain.'],
            ['NOKIA-IF-001', true, 'info', 11, 'interface "x"', 'Protocol interface reference, not a router or service interface.'],
            ['NOKIA-IF-002', true, 'info', 11, 'interface "x"', 'Protocol interface reference, not a router or service interface.'],
        ];
        expect(runAll(text, undefined)).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), undefined) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0 read no NTP block here.
    test('ntp { admin-state enable } is an enabled NTP', () => {
        const text = lines(
            'configure {',
            '    system {',
            '        time {',
            '            ntp { admin-state enable }',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-SYS-003', false, 'warning', 3, 'ntp', 'NTP is enabled but no "server" is configured under "time ntp", so it has no time source.'],
        ];
        expect(runAll(text, ['NOKIA-SYS-003'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-SYS-003']) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0 gave no NOKIA-CPM-003 result here.
    test('cpm-filter { default-action drop } has its default action', () => {
        const text = lines(
            'configure {',
            '    system {',
            '        security {',
            '            cpm-filter { default-action drop }',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-CPM-003', true, 'info', 3, 'cpm-filter', 'CPM filter has default-action drop configured.'],
        ];
        expect(runAll(text, ['NOKIA-CPM-003'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-CPM-003']) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0 gave the same row.
    test('an NTP server with its key on one line uses the key', () => {
        const text = lines(
            'configure {',
            '    system {',
            '        time {',
            '            ntp {',
            '                admin-state enable',
            '                server 192.0.2.1 router-instance "Base" { key-id 1 }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-MGMT-004', true, 'info', 3, 'ntp', 'NTP authentication is configured.'],
        ];
        expect(runAll(text, ['NOKIA-MGMT-004'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-MGMT-004']) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0 read SSH as enabled here and asked for a cipher list.
    test('ssh { server-admin-state disable } is a disabled SSH server', () => {
        const text = lines(
            'configure {',
            '    system {',
            '        security {',
            '            ssh { server-admin-state disable }',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-SEC-001', false, 'warning', 2, 'security', 'SSH does not appear to be enabled. Enable SSH for secure management.'],
            ['NOKIA-MGMT-002', true, 'info', 2, 'security', 'The SSH server is disabled ("server-admin-state disable" or "server-shutdown"), so no cipher list is in use.'],
        ];
        expect(runAll(text, ['NOKIA-SEC-001', 'NOKIA-MGMT-002'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-SEC-001', 'NOKIA-MGMT-002']) }).toEqual({ mode, rows: expected });
    });
});

// Text as written whose `id` differs from the trimmed line by more than spacing:
// the rules read `id`, so these differ from 0.16.0, which read the line.
describe('Nokia statements read as their id, not as the line', () => {
    // 0.16.0: `admin-state enable;` was not read as a state, "IS-IS is not enabled."
    test('a trailing ; is not part of the statement', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        isis 0 {',
            '            admin-state enable;',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-CTRL-002', false, 'warning', 2, 'isis 0', 'IS-IS is enabled without authentication. Configure an authentication key or keychain.'],
        ];
        expect(runAll(text, ['NOKIA-CTRL-002'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-CTRL-002']) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0: `ospf 0 { # main` was not an OSPF instance, no NOKIA-CTRL-001 result.
    test('a comment after a block\'s { is not part of the statement', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        ospf 0 { # main',
            '            admin-state enable',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-CTRL-001', true, 'info', 2, 'ospf 0', 'OSPF interfaces have authentication configured.'],
        ];
        expect(runAll(text, ['NOKIA-CTRL-001'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-CTRL-001']) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0: `admin-state<U+00A0>enable` was not read as a state, "IS-IS is not enabled."
    test('a no-break space between words is a space', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        isis 0 {',
            '            admin-state\u00a0enable',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-CTRL-002', false, 'warning', 2, 'isis 0', 'IS-IS is enabled without authentication. Configure an authentication key or keychain.'],
        ];
        expect(runAll(text, ['NOKIA-CTRL-002'])).toEqual(expected);
    });

    // 0.16.0: the line `}<U+0001>` was a statement of `log`, which then had content:
    // NOKIA-LOG-002, -003 and -004 judged it.
    test('a closer holding a control character is a closer', () => {
        const text = lines(
            'configure',
            '    log',
            '        }\u0001',
            '    exit',
            'exit'
        );
        const expected: Row[] = [
            ['NOKIA-LOG-001', false, 'warning', 1, 'log', 'No logging destinations configured. Configure logging for security and troubleshooting.'],
        ];
        expect(runAll(text, ['NOKIA-LOG-001', 'NOKIA-LOG-002', 'NOKIA-LOG-003', 'NOKIA-LOG-004'])).toEqual(expected);
    });

    // 0.16.0: "OSPF area 0.0.0.0 has no interfaces configured."
    test('NOKIA-OSPF-002 reads the interfaces of an area written on one line', () => {
        const text = lines(
            'configure {',
            '    router "Base" {',
            '        ospf 0 {',
            '            area 0.0.0.0 { interface "a" { } }',
            '        }',
            '    }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-OSPF-002', true, 'info', 3, 'area 0.0.0.0', 'OSPF area 0.0.0.0 has interfaces configured.'],
        ];
        expect(runAll(text, ['NOKIA-OSPF-002'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-OSPF-002']) }).toEqual({ mode, rows: expected });
    });

    // 0.16.0: "No logging destinations configured."
    test('NOKIA-LOG-001 reads the destinations of a log written on one line', () => {
        const text = lines(
            'configure {',
            '    log { syslog 1 { } }',
            '}'
        );
        const expected: Row[] = [
            ['NOKIA-LOG-001', true, 'info', 1, 'log', 'Logging destinations are configured.'],
        ];
        expect(runAll(text, ['NOKIA-LOG-001'])).toEqual(expected);
        for (const mode of MODES) expect({ mode, rows: runAll(respace(text, mode), ['NOKIA-LOG-001']) }).toEqual({ mode, rows: expected });
    });
});
