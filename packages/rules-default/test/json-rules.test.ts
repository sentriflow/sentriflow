// packages/rules-default/test/json-rules.test.ts

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, JuniperJunOSSchema, RuleEngine, validateJsonRuleFile } from '@sentriflow/core';
import {
    allJsonRules,
    ciscoJsonRules,
    commonJsonRules,
    juniperJsonRules,
    getJsonRulesByVendor,
} from '../src/index';

// Import raw JSON files for validation testing
import ciscoJsonFile from '../src/json/cisco-json-rules.json';
import commonJsonFile from '../src/json/common-json-rules.json';
import juniperJsonFile from '../src/json/juniper-json-rules.json';

describe('JSON Rules - Validation', () => {
    test('cisco-json-rules.json is valid', () => {
        const result = validateJsonRuleFile(ciscoJsonFile);
        expect(result.valid).toBe(true);
        expect(result.errors).toHaveLength(0);
    });

    test('common-json-rules.json is valid', () => {
        const result = validateJsonRuleFile(commonJsonFile);
        expect(result.valid).toBe(true);
        expect(result.errors).toHaveLength(0);
    });

    test('juniper-json-rules.json is valid', () => {
        const result = validateJsonRuleFile(juniperJsonFile);
        expect(result.valid).toBe(true);
        expect(result.errors).toHaveLength(0);
    });
});

describe('JSON Rules - Compilation', () => {
    test('ciscoJsonRules is compiled', () => {
        expect(ciscoJsonRules.length).toBeGreaterThan(0);
        expect(ciscoJsonRules[0]?.id).toMatch(/^JSON-CISCO-/);
    });

    test('commonJsonRules ships no rules (concerns are owned by TS rules)', () => {
        expect(commonJsonRules).toHaveLength(0);
    });

    test('JSON rules do not duplicate TS rule concerns', () => {
        const ids = allJsonRules.map(r => r.id);
        expect(ids).not.toContain('JSON-CISCO-003');
        expect(ids).not.toContain('JSON-COMMON-001');
    });

    test('juniperJsonRules is compiled', () => {
        expect(juniperJsonRules.length).toBeGreaterThan(0);
        expect(juniperJsonRules[0]?.id).toMatch(/^JSON-JUNOS-/);
    });

    test('allJsonRules contains all rules', () => {
        expect(allJsonRules.length).toBe(
            ciscoJsonRules.length + commonJsonRules.length + juniperJsonRules.length
        );
    });
});

describe('JSON Rules - getJsonRulesByVendor', () => {
    test('returns cisco rules for cisco-ios', () => {
        const rules = getJsonRulesByVendor('cisco-ios');
        expect(rules.length).toBeGreaterThan(0);
        expect(rules.some(r => r.id.startsWith('JSON-CISCO-'))).toBe(true);
    });

    test('returns juniper rules for juniper-junos', () => {
        const rules = getJsonRulesByVendor('juniper-junos');
        expect(rules.length).toBeGreaterThan(0);
        expect(rules.some(r => r.id.startsWith('JSON-JUNOS-'))).toBe(true);
    });

    test('returns no vendor-specific rules for unknown vendor', () => {
        const rules = getJsonRulesByVendor('some-unknown');
        expect(rules.some(r => r.id.startsWith('JSON-CISCO-'))).toBe(false);
        expect(rules.some(r => r.id.startsWith('JSON-JUNOS-'))).toBe(false);
    });
});

describe('JSON Rules - Execution', () => {
    const parser = new SchemaAwareParser();
    const engine = new RuleEngine();

    describe('Cisco JSON Rules', () => {
        test('JSON-CISCO-005: VTY access-class required', () => {
            const config = `
line vty 0 4
 transport input ssh
 login local
line vty 5 15
 access-class 10 in
 transport input ssh
            `;
            const nodes = parser.parse(config);

            const vtyRule = ciscoJsonRules.find(r => r.id === 'JSON-CISCO-005');
            expect(vtyRule).toBeDefined();

            const results = engine.run(nodes, [vtyRule!]);

            // vty 0 4 has no access-class - should fail
            // vty 5 15 has access-class - should pass
            const vty04Result = results.find(r => r.nodeId.includes('0 4'));
            const vty515Result = results.find(r => r.nodeId.includes('5 15'));

            expect(vty04Result?.passed).toBe(false); // Violation: no access-class
            expect(vty515Result?.passed).toBe(true); // No violation: has access-class
        });

        test('JSON-CISCO-005 message does not double the word "line"', () => {
            const nodes = parser.parse('line vty 0 4\n transport input ssh\n');
            const vtyRule = ciscoJsonRules.find(r => r.id === 'JSON-CISCO-005');
            const results = engine.run(nodes, [vtyRule!]);
            const failure = results.find(r => !r.passed);
            expect(failure?.message).toBe('"line vty 0 4" is missing access-class for SSH access control');
        });
    });
});

describe('JSON Rules - allRules Integration', () => {
    test('allJsonRules are included in allRules from main export', async () => {
        const { allRules } = await import('../src/index');

        // Check that JSON rules are included
        const jsonRuleIds = allJsonRules.map(r => r.id);
        for (const jsonId of jsonRuleIds) {
            expect(allRules.some(r => r.id === jsonId)).toBe(true);
        }
    });
});

describe('JSON Rules - Rule Properties', () => {
    test('all JSON rules have required properties', () => {
        for (const rule of allJsonRules) {
            expect(rule.id).toMatch(/^[A-Z][A-Z0-9_-]+$/);
            expect(rule.metadata).toBeDefined();
            expect(rule.metadata.level).toMatch(/^(error|warning|info)$/);
            expect(rule.metadata.obu).toBeDefined();
            expect(rule.metadata.owner).toBeDefined();
            expect(typeof rule.check).toBe('function');
        }
    });

    test('JSON rules have vendor targeting', () => {
        // Cisco rules should target cisco-ios
        for (const rule of ciscoJsonRules) {
            expect(rule.vendor).toBe('cisco-ios');
        }

        // Juniper rules should target juniper-junos
        for (const rule of juniperJsonRules) {
            expect(rule.vendor).toBe('juniper-junos');
        }

        // Common rules should target 'common'
        for (const rule of commonJsonRules) {
            expect(rule.vendor).toBe('common');
        }
    });
});

describe('JSON Rules - JunOS nested matching', () => {
    const run = (ruleId: string, config: string) => {
        const rule = juniperJsonRules.find((r) => r.id === ruleId);
        if (!rule) throw new Error(`missing rule ${ruleId}`);
        const ast = new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(config);
        return new RuleEngine().run(ast, [rule]);
    };

    test('SSH/telnet rules do not fire on a system block without services', () => {
        const config = 'system {\n    host-name r1;\n}';
        expect(run('JSON-JUNOS-001', config).filter((r) => !r.passed)).toHaveLength(0);
        expect(run('JSON-JUNOS-002', config).filter((r) => !r.passed)).toHaveLength(0);
    });

    test('OSPF auth rule ignores ospf3 and fires once for an unauthenticated ospf block', () => {
        const ospf3 = 'protocols {\n    ospf3 {\n        area 0.0.0.0 {\n            interface ge-0/0/0.0;\n        }\n    }\n}';
        expect(run('JSON-JUNOS-004', ospf3)).toHaveLength(0);
        const ospf = 'protocols {\n    ospf {\n        area 0.0.0.0 {\n            interface ge-0/0/0.0 {\n                passive;\n            }\n        }\n    }\n}';
        expect(run('JSON-JUNOS-004', ospf).filter((r) => !r.passed)).toHaveLength(1);
    });

    test('syslog rule fires when system has no syslog at all', () => {
        const failures = run('JSON-JUNOS-005', 'system {\n    host-name r1;\n}').filter((r) => !r.passed);
        expect(failures).toHaveLength(1);
    });
});

describe('JSON Rules - JunOS findings point at the offending child', () => {
    const failures = (ruleId: string, config: string) => {
        const rule = juniperJsonRules.find((r) => r.id === ruleId);
        if (!rule) throw new Error(`missing rule ${ruleId}`);
        const ast = new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(config);
        return new RuleEngine().run(ast, [rule]).filter((r) => !r.passed);
    };
    const lineOf = (config: string, needle: string): number =>
        config.split('\n').findIndex((l) => l.includes(needle));
    const at = (line: number) => ({ startLine: line, endLine: line });

    test('JSON-JUNOS-001 reports the protocol-version line that enables SSHv1 (brace)', () => {
        const config = `system {
    host-name r1;
    services {
        ssh {
            root-login deny;
            protocol-version [ v1 v2 ];
        }
    }
}`;
        for (const input of [config, config.replace('[ v1 v2 ]', '[\n                v2\n                v1\n            ]')]) {
            const results = failures('JSON-JUNOS-001', input);
            expect(results).toHaveLength(1);
            expect(results[0]?.loc).toEqual(at(lineOf(input, 'protocol-version')));
        }
    });

    test('JSON-JUNOS-001 reports the protocol-version line that enables SSHv1 (set)', () => {
        const config = 'set system host-name r1\nset system services ssh root-login deny\nset system services ssh protocol-version v1';
        const results = failures('JSON-JUNOS-001', config);
        expect(results).toHaveLength(1);
        expect(results[0]?.loc).toEqual(at(2));
    });

    test('JSON-JUNOS-001 passes SSH without protocol-version: v2 only is the default', () => {
        expect(failures('JSON-JUNOS-001', 'system {\n    services {\n        ssh {\n            root-login deny;\n        }\n    }\n}')).toHaveLength(0);
        expect(failures('JSON-JUNOS-001', 'set system services ssh root-login deny')).toHaveLength(0);
        expect(failures('JSON-JUNOS-001', 'set system services ssh protocol-version v2')).toHaveLength(0);
    });

    test('JSON-JUNOS-002 reports the telnet line (brace and set)', () => {
        const brace = 'system {\n    host-name r1;\n    services {\n        ssh;\n        telnet;\n    }\n}';
        expect(failures('JSON-JUNOS-002', brace).map((r) => r.loc)).toEqual([at(lineOf(brace, 'telnet'))]);
        const set = 'set system host-name r1\nset system services ssh\nset system services telnet';
        expect(failures('JSON-JUNOS-002', set).map((r) => r.loc)).toEqual([at(2)]);
    });

    test('JSON-JUNOS-004 reports the first area without authentication (brace)', () => {
        const config = `protocols {
    ospf {
        area 0.0.0.0 {
            area-range 10.0.0.0/8;
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$9$abc";
                }
            }
        }
        area 0.0.0.1 {
            interface ge-0/0/1.0 {
                passive;
            }
        }
    }
}`;
        const results = failures('JSON-JUNOS-004', config);
        expect(results).toHaveLength(1);
        expect(results[0]?.loc).toEqual(at(lineOf(config, 'area 0.0.0.1')));
    });

    test('JSON-JUNOS-004 reports the first area without authentication (set)', () => {
        const config = [
            'set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "$9$abc"',
            'set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 passive',
        ].join('\n');
        const results = failures('JSON-JUNOS-004', config);
        expect(results).toHaveLength(1);
        expect(results[0]?.loc).toEqual(at(1));
    });
});
