// Security metadata contract for the open rules (decision 0003).
//
// - Every rule in a security category carries at least one CWE id, so SARIF
//   consumers (GitHub Code Scanning) can classify and rank its findings.
// - CWE ids and CVSS data are well-formed.
// - Framework control mappings (NIST CSF, PCI DSS, CIS) live only in the checked
//   mapping files under content/frameworks/ (decision 0022), never on a rule:
//   no compliance-type tags, no framework-prefixed tag labels or categories.

import { describe, expect, test } from 'bun:test';
import { join } from 'node:path';
import type { IRule } from '@sentriflow/core';
import { loadFrameworks } from '../../../scripts/site-data/frameworks';
import { allRules } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';

/**
 * Categories whose rules guard against a security weakness. Keep in sync with
 * the "Security metadata" section of docs/RULE_AUTHORING_GUIDE.md.
 */
const SECURITY_CATEGORIES: ReadonlySet<string> = new Set([
    'Authentication',
    'Session-Management',
    'Service-Hardening',
    'Protocol-Security',
    'Security-Profiles',
    'VPN',
]);

const CWE_ID = /^CWE-[1-9]\d*$/;
const FRAMEWORK_PREFIX = /^(nist-|pci-dss-|cis-net-)/i;

const categoriesOf = (rule: IRule): string[] =>
    rule.category === undefined ? [] : Array.isArray(rule.category) ? rule.category : [rule.category];

const isSecurityRule = (rule: IRule): boolean => categoriesOf(rule).some((c) => SECURITY_CATEGORIES.has(c));

describe('Security metadata (decision 0003)', () => {
    test('the security categories are in use', () => {
        expect(allRules.filter(isSecurityRule).length).toBeGreaterThan(50);
    });

    test('every security-category rule has at least one CWE id', () => {
        const missing = allRules
            .filter(isSecurityRule)
            .filter((r) => (r.metadata.security?.cwe?.length ?? 0) === 0)
            .map((r) => `${r.id} (${categoriesOf(r).join(', ')})`);
        expect(missing).toEqual([]);
    });

    test('CWE ids are formatted CWE-<number>', async () => {
        const bad: string[] = [];
        for (const rule of await collectAllExportedRules()) {
            for (const cwe of rule.metadata.security?.cwe ?? []) {
                if (!CWE_ID.test(cwe)) bad.push(`${rule.id}: ${cwe}`);
            }
        }
        expect(bad).toEqual([]);
    });

    test('CVSS scores are in range and vectors are CVSS v3', async () => {
        const bad: string[] = [];
        for (const rule of await collectAllExportedRules()) {
            const sec = rule.metadata.security;
            if (sec?.cvssScore !== undefined && !(sec.cvssScore >= 0 && sec.cvssScore <= 10)) {
                bad.push(`${rule.id}: cvssScore ${sec.cvssScore}`);
            }
            if (sec?.cvssVector !== undefined && !/^CVSS:3\.[01]\//.test(sec.cvssVector)) {
                bad.push(`${rule.id}: cvssVector ${sec.cvssVector}`);
            }
            if (sec?.cvssVector !== undefined && sec.cvssScore === undefined) {
                bad.push(`${rule.id}: cvssVector without cvssScore`);
            }
        }
        expect(bad).toEqual([]);
    });

    test('framework mappings live only in the checked mapping files (decision 0022)', async () => {
        const bad: string[] = [];
        for (const rule of await collectAllExportedRules()) {
            for (const tag of rule.metadata.tags ?? []) {
                if (tag.type === 'compliance' || FRAMEWORK_PREFIX.test(tag.label)) {
                    bad.push(`${rule.id}: tag ${tag.type}:${tag.label}`);
                }
            }
            for (const category of categoriesOf(rule)) {
                if (FRAMEWORK_PREFIX.test(category)) bad.push(`${rule.id}: category ${category}`);
            }
        }
        expect(bad).toEqual([]);

        // The mapping files load (every entry checked, every rule id active) and hold at least one mapping.
        const frameworks = loadFrameworks(join(import.meta.dir, '../content/frameworks'), new Set(allRules.map((r) => r.id)));
        const mappings = frameworks.flatMap((f) => f.controls.flatMap((c) => c.rules));
        expect(mappings.length).toBeGreaterThan(0);
    });
});
