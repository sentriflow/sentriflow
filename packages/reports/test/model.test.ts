import { describe, expect, test } from 'bun:test';
import { getVendor, RuleEngine, RuleSet, scan, type IRule } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { readFileSync } from 'node:fs';
import { generateRuleTitles } from '../scripts/generate-rule-titles';
import { isFailedEvaluation } from '../src/evaluation';
import { buildAssessment, safeActionGuidance, type Audience, type InputFile, type ReportInput } from '../src/model';
import { publicRuleTitles } from '../src/public-rule-titles';

const generatedAt = '2026-12-15T03:00:00.000Z';
const version = '0.24.1';
const trustedRuleIds = new Set(['NET-SVC-002', 'NET-MGMT-005', 'NET-DOC-001', 'CISCO-SEC-001']);
const base = { generatedAt, version, trustedRuleIds };
type Result = InputFile['results'][number];

function result(ruleId: string, options: Partial<Result> = {}): Result {
    return { passed: false, ruleId, message: 'private result text', level: 'warning', ...options };
}

function file(name: string, options: Partial<InputFile> = {}): InputFile {
    return { name, state: 'scanned', results: [], ...options };
}

describe('buildAssessment', () => {
    test('groups by rule, severity, omission and coverage, and counts unique affected files', () => {
        const warning = result('NET-DOC-001', { absent: true, loc: { startLine: 1 } });
        const files = [
            file('z', { results: [warning, result('NET-DOC-001', { passed: true })] }),
            file('x', { state: 'partial', results: [warning], suppressed: 2 }),
            file('a', { results: [
                warning,
                { ...warning, loc: { startLine: 3 } },
                { ...warning, level: 'error', absent: false, loc: { startLine: 0 } },
                { ...warning, absent: false, loc: undefined },
            ] }),
        ];
        const report = buildAssessment({ ...base, files });
        expect(report).toEqual(buildAssessment({ ...base, files: files.toReversed() }));
        expect(report.summary).toMatchObject({
            total: 3, included: 2, affected: 2, withErrors: 1, partial: 1,
            errors: 1, warnings: 4, info: 0, suppressed: 2, excludedFindings: 1,
        });
        expect(report.devices.map(({ id, name }) => [id, name])).toEqual([
            ['D1', 'a'], ['D2', 'x'], ['D3', 'z'],
        ]);
        expect(report.actions.map(({ id, level, absent, included, count, affected }) =>
            [id, level, absent, included, count, affected])).toEqual([
            ['A1', 'error', false, true, 1, 1],
            ['A2', 'warning', true, true, 3, 2],
            ['A3', 'warning', false, true, 1, 1],
            ['A4', 'warning', true, false, 1, 1],
        ]);
        expect(report.actions[3]).toMatchObject({
            title: 'Review excluded evidence',
            recommendation: expect.stringContaining('rescan before making changes'),
        });
        expect(report.findings.find(({ level }) => level === 'error')).toMatchObject({
            deviceId: 'D1', actionId: 'A1', id: 'F2', line: 1,
        });
        expect(report.findings.find(({ absent, line }) => absent && line === 2)?.actionId).toBe('A2');
    });

    test('prioritises affected files, then occurrences, within a severity', () => {
        const crowded = Array.from({ length: 5 }, () => result('A'));
        const report = buildAssessment({
            ...base,
            files: [
                file('first', { results: [...crowded, result('Z'), result('B')] }),
                file('second', { results: [result('Z')] }),
            ],
        });
        expect(report.actions.map(({ ruleId }) => ruleId)).toEqual(['Z', 'A', 'B']);
    });

    test('keeps expected inventory scope, capture status and discovery failures separate', () => {
        const files: InputFile[] = [
            file('fresh required', { scope: 'required', freshness: 'fresh', results: [result('NET-DOC-001')] }),
            file('fresh optional', { scope: 'optional', freshness: 'fresh' }),
            file('stale', { scope: 'required', freshness: 'stale', results: [result('NET-DOC-001')] }),
            file('future', { scope: 'required', freshness: 'future' }),
            file('unknown', { scope: 'optional' }),
            file('partial', { scope: 'optional', freshness: 'fresh', state: 'partial' }),
            file('failed', { scope: 'optional', freshness: 'fresh', state: 'error' }),
            file('unsupported', { scope: 'optional', freshness: 'fresh', state: 'unsupported' }),
            file('undetected', { scope: 'optional', freshness: 'fresh', state: 'undetected' }),
            file('too large', { scope: 'optional', freshness: 'fresh', state: 'tooLarge' }),
            file('no statements', { scope: 'optional', freshness: 'fresh', state: 'noStatements' }),
            file('missing', { scope: 'required', state: 'missing' }),
            file('extra', { scope: 'unexpected', results: [result('NET-DOC-001')] }),
        ];
        const report = buildAssessment({ ...base, files, inventory: true, maxAgeHours: 48, discoveryWarnings: 3 });
        expect(report.summary).toMatchObject({
            total: 13, required: 4, requiredIncluded: 1, included: 2, affected: 1,
            warnings: 1, excludedFindings: 2, missing: 1, stale: 1, unexpected: 1, partial: 1,
            failed: 1, unsupported: 1, undetected: 1, tooLarge: 1, noStatements: 1,
            unknownFreshness: 1, future: 1, discoveryWarnings: 3,
        });
        expect(buildAssessment({ ...base, files: [file('stale', { freshness: 'stale' })] }).summary.included).toBe(0);
    });

    test('physically excludes labels and metadata from restricted audiences', () => {
        const privateText = [
            'private title', 'private name', 'private vendor', 'private path',
            'private capture', 'Z-CUSTOM-PRIVATE-ID', 'private result text', 'private remedy', 'private metadata',
            'private hash', 'private time', 'private version',
        ];
        const input: ReportInput = {
            ...base,
            title: 'private title', generatedAt: 'private time', version: 'private version', ruleHash: 'private hash',
            categoryFiltered: true,
            trustedRuleIds: new Set(['NET-MGMT-005', 'Z-CUSTOM-PRIVATE-ID']),
            files: [file('private name', {
                path: 'private path', vendor: 'private vendor', capturedAt: 'private capture',
                results: [
                    result('NET-MGMT-005'),
                    result('NET-DOC-001'),
                    result('Z-CUSTOM-PRIVATE-ID', { loc: { startLine: 9 }, remediation: 'private remedy' }),
                ],
            })],
            guidance: () => ({ title: 'private metadata', remediation: 'private metadata' }),
        };

        const internal = buildAssessment(input);
        expect(internal.categoryFiltered).toBe(true);
        expect(internal.title).toBe('private title');
        expect(internal.devices[0]).toMatchObject({ path: 'private path', vendor: 'private vendor', capturedAt: 'private capture' });
        expect(internal.findings.find(({ ruleId }) => ruleId === 'Z-CUSTOM-PRIVATE-ID')).toMatchObject({
            message: 'private result text', remediation: 'private remedy', line: 10,
        });
        for (const audience of ['executive', 'anonymised'] as const) {
            const report = buildAssessment({ ...input, audience, guidance: () => { throw new Error('unexpected guidance call'); } });
            const serialized = JSON.stringify(report);
            for (const value of privateText) expect(serialized).not.toContain(value);
            expect(report).not.toHaveProperty('ruleHash');
            expect(report.categoryFiltered).toBe(true);
            expect(report.actions.find(({ publicRule }) => publicRule)).toMatchObject({
                ruleId: 'NET-MGMT-005',
                title: publicRuleTitles.get('NET-MGMT-005'),
            });
            expect(report.actions.filter(({ publicRule }) => !publicRule).map(({ ruleId }) => ruleId)).toEqual(['R1', 'R2']);
            if (audience === 'executive') {
                expect(report.devices).toEqual([]);
                expect(report.findings).toEqual([]);
            } else {
                expect(report.devices[0]).toMatchObject({ id: 'D1', name: 'D1' });
                expect(report.devices[0]).not.toHaveProperty('capturedAt');
                expect(report.findings.every(({ message, remediation }) => message === '' && remediation === undefined)).toBe(true);
                expect(report.findings.find(({ line }) => line === 10)).toMatchObject({
                    ruleId: expect.stringMatching(/^R[12]$/), deviceId: 'D1',
                });
            }
        }
        expect(buildAssessment({ ...base, files: [], categoryFiltered: false })).not.toHaveProperty('categoryFiltered');
    });

    test('orders anonymised aliases by a salted key instead of by real names', () => {
        // Each file has one private finding on its own line, so the line identifies the file and rule.
        const names = Array.from({ length: 12 }, (_, index) => `host-${String(index).padStart(2, '0')}`);
        const files = names.map((name, index) =>
            file(name, { path: `captures/${name}.cfg`, results: [result(`Z-PRIVATE-${name}`, { loc: { startLine: index } })] }));
        const aliases = (input: ReportInput, salt?: string) => buildAssessment(input, { salt }).findings
            .map(({ deviceId, ruleId, line }) => `${deviceId}:${ruleId}:${line}`);
        const anonymised: ReportInput = { ...base, audience: 'anonymised', files };
        const alphabetical = names.map((_, index) => `D${index + 1}:R${index + 1}:${index + 1}`).toSorted();

        const first = aliases(anonymised, 'first salt');
        expect(aliases({ ...anonymised, files: files.toReversed() }, 'first salt')).toEqual(first);
        expect(buildAssessment(anonymised, { salt: 'first salt' })).toEqual(buildAssessment(anonymised, { salt: 'first salt' }));
        expect(first.toSorted()).not.toEqual(alphabetical);
        expect(aliases(anonymised, 'second salt').toSorted()).not.toEqual(first.toSorted());
        // Without a salt each build draws its own.
        expect(new Set(Array.from({ length: 5 }, () => aliases(anonymised).toSorted().join())).size).toBeGreaterThan(1);
        // Internal reports keep their alphabetical order.
        expect(aliases({ ...anonymised, audience: 'internal' }, 'first salt'))
            .toEqual(names.map((name, index) => `D${index + 1}:Z-PRIVATE-${name}:${index + 1}`));
    });

    test('places a tied private rule among public rules by a salted key in every restricted audience', () => {
        // Its position among tied public rules would otherwise bound the private ID alphabetically.
        const publicIds = [...publicRuleTitles.keys()].slice(0, 9);
        const ids = [...publicIds, 'Z-PRIVATE-RULE'];
        const input: ReportInput = {
            ...base, trustedRuleIds: new Set(publicIds),
            files: [file('device', { results: ids.map((id) => result(id)) })],
        };
        const position = (audience: Audience, salt: string): number =>
            buildAssessment({ ...input, audience }, { salt }).actions.findIndex(({ ruleId }) => ruleId === 'R1');
        const salts = Array.from({ length: 8 }, (_, index) => `salt ${index}`);
        for (const audience of ['executive', 'anonymised'] as const) {
            expect(position(audience, 'salt 0')).toBe(position(audience, 'salt 0'));
            expect(new Set(salts.map((salt) => position(audience, salt))).size).toBeGreaterThan(1);
        }
        expect(buildAssessment(input, { salt: 'salt 0' }).actions.map(({ ruleId }) => ruleId)).toEqual(ids);
    });

    test('rejects invalid runtime status and severity without displaying their contents', () => {
        for (const malformed of [{ passed: 'unexpected' }, { level: 'unexpected' }, { level: 'constructor' }]) {
            const bad = { ...result('NET-DOC-001'), ...malformed } as unknown as Result;
            expect(() => buildAssessment({ ...base, files: [file('example', { results: [bad] })] }))
                .toThrow('Invalid report result.');
        }
    });

    test('omits failed evaluations and excludes remaining findings on the same file', () => {
        const report = buildAssessment({
            ...base,
            files: [file('example', {
                results: [result('CUSTOM-ABORT', { level: 'error', message: '**** execution error: failed' }), result('NET-DOC-001')],
            })],
        });
        expect(report.summary).toMatchObject({ partial: 1, included: 0, errors: 0, excludedFindings: 1 });
        expect(report.actions.map(({ ruleId }) => ruleId)).toEqual(['NET-DOC-001']);
    });
});

describe('public guidance', () => {
    test('the checked-in catalogue matches the public rule YAML titles', () => {
        const saved = new URL('../src/public-rule-titles.ts', import.meta.url);
        expect(readFileSync(saved, 'utf8')).toBe(generateRuleTitles());
    });

    test('every bundled default rule has a public title for restricted reports', () => {
        const untitled = allRules.map(({ id }) => id).filter((id) => !publicRuleTitles.has(id));
        expect(untitled, `Bundled rules without a public report title: ${untitled.join(', ')}. `
            + 'Give each rule page in packages/rules-default/content/rules a title, '
            + 'then run bun packages/reports/scripts/generate-rule-titles.ts.').toEqual([]);
        expect(allRules.length).toBeGreaterThan(0);
    });

    test('distinguishes explicit, assumed and uncertain IP source routing states', () => {
        const explicit = safeActionGuidance('NET-SVC-002', 'error', false);
        const assumed = safeActionGuidance('NET-SVC-002', 'warning', true);
        const uncertain = safeActionGuidance('NET-SVC-002', 'info', true);
        expect(explicit.recommendation).toContain('explicit ip source-route');
        expect(assumed.recommendation).toContain('assumes source routing is enabled');
        expect(uncertain.recommendation).toContain('before deciding whether to change it');
        expect(uncertain.verification).toContain('show running-config all');
        expect(safeActionGuidance('NET-DOC-001', 'warning', true).recommendation).toContain('purpose');
    });

    test('uses internal metadata remediation for other public rules', () => {
        const report = buildAssessment({
            ...base,
            files: [file('example', { results: [result('CISCO-SEC-001')] })],
            guidance: () => ({ title: 'Custom title', remediation: 'Internal remediation' }),
        });
        expect(report.actions[0]).toMatchObject({
            title: publicRuleTitles.get('CISCO-SEC-001'),
            recommendation: 'Internal remediation',
        });
    });
});

test('classifies runtime evaluation errors with masked markers and keeps ordinary findings', () => {
    for (const message of [
        'CUSTOM-ABORT: rule evaluation aborted (resource limit); result unknown',
        'CUSTOM-ABORT: **** evaluation aborted (runtime error: detail); result unknown',
        '****: rule **** aborted (runtime error: ****); result ****',
        '****: **** **** **** (****: ****); **** ****',
        '**** rule evaluation aborted (resource limit); result unknown',
        'CUSTOM-ABORT: **** evaluation aborted (resource ****; result unknown',
        'Rule execution error: description',
        'Rule execution **** oops',
        '**** **** ****: description',
        'Rule CUSTOM-ABORT failed to execute. Check rule implementation.',
        'Rule CUSTOM-ABORT failed to **** Check rule implementation.',
        'Rule CUSTOM-ABORT failed to execute. Check rule ****',
        '**** **** **** to execute. Check **** implementation.',
    ]) {
        const error = result('CUSTOM-ABORT', { level: 'error', message });
        expect(isFailedEvaluation(error)).toBe(true);
        expect(isFailedEvaluation({ ...error, passed: true })).toBe(false);
        expect(isFailedEvaluation({ ...error, level: 'warning' })).toBe(false);
    }
    for (const message of [
        'OTHER: rule evaluation aborted (runtime error: detail); result unknown',
        'Rule OTHER failed to execute. Check rule implementation.',
        'The configuration says Rule execution error: message',
        'An ordinary error finding.',
    ]) {
        expect(isFailedEvaluation(result('CUSTOM-ABORT', { level: 'error', message }))).toBe(false);
    }
});

test('detects execution failures after engine masking consumes diagnostic punctuation', () => {
    const rule: IRule = {
        id: 'CHECK-MASK',
        selector: 'snmp-server',
        metadata: { level: 'error', obu: 'test', owner: 'test' },
        check: () => { throw new Error('oops'); },
    };
    const vendor = getVendor('cisco-ios');
    const engine = new RuleEngine({ enableTimeoutProtection: true });
    const cases: { credential: string; engine?: RuleEngine; rule: IRule; message: string }[] = [
        {
            credential: 'execute.', engine, rule,
            message: 'Rule CHECK-MASK failed to **** Check rule implementation.',
        },
        { credential: 'error:', rule, message: 'Rule execution **** oops' },
        {
            credential: 'CHECK-MASK:',
            rule: {
                ...rule,
                check: () => ({
                    passed: false,
                    level: 'error',
                    ruleId: rule.id,
                    message: 'CHECK-MASK: rule evaluation aborted (resource limit); result unknown',
                    nodeId: '',
                }),
            },
            message: '**** rule evaluation aborted (resource limit); result unknown',
        },
    ];
    for (const fixture of cases) {
        const { results } = scan(`snmp-server community ${fixture.credential} RO\n`, {
            vendor,
            rules: new RuleSet([fixture.rule]),
            engine: fixture.engine,
        });
        expect(results).toHaveLength(1);
        expect(results[0]?.message).toBe(fixture.message);
        expect(results.some(isFailedEvaluation)).toBe(true);
    }
});
