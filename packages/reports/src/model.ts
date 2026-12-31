import { createHmac, randomBytes } from 'node:crypto';
import { isFailedEvaluation } from './evaluation';
import { publicRuleTitles } from './public-rule-titles';

export type Audience = 'internal' | 'executive' | 'anonymised';
export type Level = 'error' | 'warning' | 'info';
export type State = 'scanned' | 'partial' | 'unsupported' | 'undetected' | 'tooLarge' | 'noStatements' | 'error' | 'missing';
export type Freshness = 'fresh' | 'stale' | 'unknown' | 'future';

export interface InputFile {
    name: string;
    path?: string;
    vendor?: string;
    state: State;
    freshness?: Freshness;
    capturedAt?: string;
    scope?: 'required' | 'optional' | 'unexpected';
    results: readonly {
        passed: boolean;
        ruleId: string;
        message: string;
        level: Level;
        absent?: boolean;
        loc?: { startLine: number };
        remediation?: string;
    }[];
    suppressed?: number;
}

export interface ReportInput {
    files: readonly InputFile[];
    audience?: Audience;
    title?: string;
    generatedAt: string;
    version: string;
    inventory?: boolean;
    maxAgeHours?: number;
    ruleCount?: number;
    ruleHash?: string;
    categoryFiltered?: boolean;
    guidance?: (id: string) => { title?: string; remediation?: string } | undefined;
    trustedRuleIds?: ReadonlySet<string>;
    layoutExcluded?: number;
    discoveryWarnings?: number;
}

/** Malformed report input. Messages never repeat the rejected values. */
export class ReportInputError extends Error {
    override name = 'ReportInputError';
}

export interface BuildOptions {
    /**
     * Keys the order of evidence and rules in executive and anonymised reports. Each build
     * draws a new random salt when omitted, so aliases cannot be mapped back through sorted names.
     */
    salt?: string;
    /** Share the randomised device aliases with a companion report in this same export only. */
    onDeviceAlias?: (file: InputFile, id: string) => void;
}

export interface Device {
    id: string;
    name: string;
    path?: string;
    vendor?: string;
    state: State;
    scope?: InputFile['scope'];
    freshness?: Freshness;
    capturedAt?: string;
    included: boolean;
    errors: number;
    warnings: number;
    info: number;
    suppressed: number;
}

export interface Finding {
    id: string;
    actionId: string;
    deviceId: string;
    ruleId: string;
    level: Level;
    line?: number;
    absent: boolean;
    included: boolean;
    message: string;
    remediation?: string;
}

export interface Action {
    id: string;
    ruleId: string;
    title: string;
    level: Level;
    absent: boolean;
    included: boolean;
    count: number;
    affected: number;
    recommendation: string;
    verification: string;
    publicRule?: boolean;
}

export interface Summary {
    total: number;
    required: number;
    requiredIncluded: number;
    included: number;
    affected: number;
    withErrors: number;
    errors: number;
    warnings: number;
    info: number;
    suppressed: number;
    excludedFindings: number;
    missing: number;
    stale: number;
    partial: number;
    unexpected: number;
    failed: number;
    unsupported?: number;
    undetected?: number;
    tooLarge?: number;
    noStatements?: number;
    unknownFreshness?: number;
    future?: number;
    layoutExcluded?: number;
    discoveryWarnings?: number;
}

export interface Assessment {
    audience: Audience;
    title: string;
    generatedAt: string;
    version: string;
    inventory: boolean;
    maxAgeHours?: number;
    ruleCount?: number;
    ruleHash?: string;
    categoryFiltered?: boolean;
    summary: Summary;
    actions: Action[];
    devices: Device[];
    findings: Finding[];
}

type Guidance = Pick<Action, 'title' | 'recommendation' | 'verification'>;

const verify = 'Rescan the updated configuration and confirm that the finding has cleared.';
const curatedRuleIds = new Set(['NET-SVC-002', 'NET-MGMT-005', 'NET-DOC-001']);
const excludedGuidance: Guidance = {
    title: 'Review excluded evidence',
    recommendation: 'Resolve the coverage issue and rescan before making changes based on this finding.',
    verification: 'Confirm that the new scan meets the inclusion criteria and review its results.',
};

export function safeActionGuidance(ruleId: string, level: Level, absent: boolean): Guidance {
    const title = publicRuleTitles.get(ruleId);
    if (ruleId === 'NET-SVC-002') {
        const verification = 'Check the effective setting with show running-config all and rescan a fresh configuration export.';
        if (!absent) {
            return {
                title: 'Disable explicitly enabled IP source routing',
                recommendation: 'Review the explicit ip source-route setting. If the service is unnecessary, disable it with no ip source-route.',
                verification,
            };
        }
        if (level === 'info') {
            return {
                title: 'Verify the IP source routing default',
                recommendation: 'Check the effective setting for the platform and software release before deciding whether to change it.',
                verification,
            };
        }
        return {
            title: 'Confirm the assumed IP source routing default',
            recommendation: 'The check assumes source routing is enabled by default on this configuration. Confirm the effective setting and disable it if appropriate.',
            verification,
        };
    }
    if (ruleId === 'NET-MGMT-005') {
        return {
            title: title ?? 'Review the HTTP and HTTPS servers',
            recommendation: 'Confirm whether each enabled web management service is needed. Disable unused services or restrict access to trusted management addresses.',
            verification: 'Review the effective HTTP and HTTPS settings and rescan a fresh configuration export.',
        };
    }
    if (ruleId === 'NET-DOC-001') {
        return {
            title: title ?? 'Review interface descriptions',
            recommendation: 'Confirm the purpose of each affected interface and add a description using the local naming convention.',
            verification: verify,
        };
    }
    return {
        title: title ?? 'Review a private rule finding',
        recommendation: title
            ? 'Review the public rule and confirm that it applies to the affected evidence before making changes.'
            : 'Review the rule with its owner and confirm that it applies to the affected evidence before making changes.',
        verification: verify,
    };
}

const levelOrder: Record<Level, number> = { error: 0, warning: 1, info: 2 };
const countByLevel = { error: 'errors', warning: 'warnings', info: 'info' } as const;
const states: readonly State[] = ['scanned', 'partial', 'unsupported', 'undetected', 'tooLarge', 'noStatements', 'error', 'missing'];
const freshnessValues: readonly Freshness[] = ['fresh', 'stale', 'unknown', 'future'];
const scopes: readonly NonNullable<InputFile['scope']>[] = ['required', 'optional', 'unexpected'];

type Result = InputFile['results'][number];
interface Group {
    ruleId: string;
    level: Level;
    absent: boolean;
    included: boolean;
    count: number;
    affected: Set<string>;
}

type PendingFinding = {
    group: Group;
    finding: Omit<Finding, 'id' | 'actionId' | 'ruleId'>;
};

function compare(a: string, b: string): number {
    return a < b ? -1 : a > b ? 1 : 0;
}

function lineOf(result: Result): number | undefined {
    const line = result.loc?.startLine;
    return line !== undefined && Number.isSafeInteger(line) && line >= 0 ? line + 1 : undefined;
}

/** Orders identifying values by name, or for restricted audiences by a salted hash. */
function orderBy(salt: string | undefined): (a: string, b: string) => number {
    if (salt === undefined) return compare;
    const keys = new Map<string, string>();
    const keyOf = (value: string): string => {
        let key = keys.get(value);
        if (key === undefined) {
            key = createHmac('sha256', salt).update(value).digest('hex');
            keys.set(value, key);
        }
        return key;
    };
    return (a, b) => compare(keyOf(a), keyOf(b)) || compare(a, b);
}

function sortFindings(ruleOrder: (a: string, b: string) => number): (a: Result, b: Result) => number {
    return (a, b) => (lineOf(a) ?? 0) - (lineOf(b) ?? 0)
        || ruleOrder(a.ruleId, b.ruleId)
        || levelOrder[a.level] - levelOrder[b.level]
        || Number(a.absent === true) - Number(b.absent === true)
        || compare(a.message, b.message)
        || compare(a.remediation ?? '', b.remediation ?? '');
}

function makeSummary(total: number, discoveryWarnings: number | undefined): Summary {
    return {
        total, required: 0, requiredIncluded: 0, included: 0, affected: 0, withErrors: 0,
        errors: 0, warnings: 0, info: 0, suppressed: 0, excludedFindings: 0,
        missing: 0, stale: 0, partial: 0, unexpected: 0, failed: 0, unsupported: 0, undetected: 0,
        tooLarge: 0, noStatements: 0, unknownFreshness: 0, future: 0,
        ...(discoveryWarnings !== undefined && { discoveryWarnings }),
    };
}

function addCoverage(summary: Summary, device: Device): void {
    if (device.scope === 'required') summary.required++;
    if (device.scope === 'unexpected') summary.unexpected++;
    switch (device.state) {
        case 'missing': summary.missing++; break;
        case 'partial': summary.partial++; break;
        case 'error': summary.failed++; break;
        case 'unsupported': summary.unsupported = (summary.unsupported ?? 0) + 1; break;
        case 'undetected': summary.undetected = (summary.undetected ?? 0) + 1; break;
        case 'tooLarge': summary.tooLarge = (summary.tooLarge ?? 0) + 1; break;
        case 'noStatements': summary.noStatements = (summary.noStatements ?? 0) + 1; break;
    }
    if (device.freshness === 'stale') summary.stale++;
    if (device.freshness === 'unknown') summary.unknownFreshness = (summary.unknownFreshness ?? 0) + 1;
    if (device.freshness === 'future') summary.future = (summary.future ?? 0) + 1;
    summary.suppressed += device.suppressed;
    if (device.included) {
        summary.included++;
        if (device.scope === 'required') summary.requiredIncluded++;
        if (device.errors !== 0) summary.withErrors++;
        if (device.errors + device.warnings + device.info !== 0) summary.affected++;
        summary.errors += device.errors;
        summary.warnings += device.warnings;
        summary.info += device.info;
    } else {
        summary.excludedFindings += device.errors + device.warnings + device.info;
    }
}

function isCount(value: number | undefined): value is number {
    return Number.isSafeInteger(value) && (value ?? -1) >= 0;
}

/** Project scanner evidence into the chosen audience before handing it to any renderer. */
export function buildAssessment(input: ReportInput, options: BuildOptions = {}): Assessment {
    const audience = input.audience ?? 'internal';
    if (audience !== 'internal' && audience !== 'anonymised' && audience !== 'executive') {
        throw new ReportInputError('Invalid report audience.');
    }
    const internal = audience === 'internal';
    const details = audience !== 'executive';
    const inventory = input.inventory === true;
    const maxAgeHours = input.maxAgeHours;
    if ((maxAgeHours !== undefined && (!Number.isFinite(maxAgeHours) || maxAgeHours < 0))
        || (input.ruleCount !== undefined && !isCount(input.ruleCount))
        || (input.layoutExcluded !== undefined && !isCount(input.layoutExcluded))
        || (input.discoveryWarnings !== undefined && !isCount(input.discoveryWarnings))) {
        throw new ReportInputError('Invalid report metadata.');
    }

    const summary = makeSummary(input.files.length, input.discoveryWarnings);
    if (input.layoutExcluded) summary.layoutExcluded = input.layoutExcluded;
    const devices: Device[] = [];
    const pendingFindings: PendingFinding[] = [];
    const groups = new Map<string, Group>();
    // Restricted aliases (D1…, R1…) and their positions must not follow the alphabetical order of real names.
    const order = orderBy(internal ? undefined : options.salt ?? randomBytes(32).toString('hex'));
    const byFinding = sortFindings(order);
    const sortedFiles = input.files.slice().sort((a, b) =>
        order(a.name, b.name) || order(a.path ?? '', b.path ?? ''));

    for (const [index, file] of sortedFiles.entries()) {
        if (!states.includes(file.state)
            || (file.scope !== undefined && !scopes.includes(file.scope))
            || (file.freshness !== undefined && !freshnessValues.includes(file.freshness))
            || (file.suppressed !== undefined && !isCount(file.suppressed))) {
            throw new ReportInputError('Invalid report evidence.');
        }

        let state = file.state;
        const failures: Result[] = [];
        for (const result of file.results) {
            if (typeof result.passed !== 'boolean'
                || typeof result.level !== 'string'
                || !Object.hasOwn(levelOrder, result.level)
                || typeof result.ruleId !== 'string'
                || typeof result.message !== 'string') {
                throw new ReportInputError('Invalid report result. Each rule result needs a true or false passed value, '
                    + 'a rule ID, a message and a level of error, warning or info.');
            }
            if (isFailedEvaluation(result)) {
                if (state === 'scanned') state = 'partial';
            } else if (!result.passed) {
                failures.push(result);
            }
        }

        const id = `D${index + 1}`;
        if (audience === 'anonymised') options.onDeviceAlias?.(file, id);
        const freshness = file.freshness ?? (maxAgeHours !== undefined && state !== 'missing' && file.scope !== 'unexpected'
            ? 'unknown'
            : undefined);
        const included = state === 'scanned'
            && file.scope !== 'unexpected'
            && (!inventory || file.scope === 'required' || file.scope === 'optional')
            && (freshness === 'fresh' || (freshness === undefined && maxAgeHours === undefined));
        const device: Device = {
            id,
            name: internal ? file.name : id,
            state,
            scope: file.scope,
            freshness,
            included,
            errors: 0,
            warnings: 0,
            info: 0,
            suppressed: file.suppressed ?? 0,
            ...(internal && { path: file.path, vendor: file.vendor, capturedAt: file.capturedAt }),
        };

        for (const result of failures.sort(byFinding)) {
            const { level, ruleId } = result;
            const absent = result.absent === true;
            device[countByLevel[level]]++;
            const key = JSON.stringify([ruleId, level, absent, included]);
            let group = groups.get(key);
            if (!group) {
                group = { ruleId, level, absent, included, count: 0, affected: new Set() };
                groups.set(key, group);
            }
            group.count++;
            group.affected.add(id);

            if (details) {
                pendingFindings.push({
                    group,
                    finding: {
                        deviceId: id, level, absent, included, line: lineOf(result),
                        message: internal ? result.message : '',
                        ...(internal && result.remediation !== undefined && { remediation: result.remediation }),
                    },
                });
            }
        }

        addCoverage(summary, device);
        if (details) devices.push(device);
    }

    const privateIds = new Map<string, string>();
    const actionsByGroup = new Map<Group, Action>();
    const actions = [...groups.values()].sort((a, b) =>
        Number(b.included) - Number(a.included) || levelOrder[a.level] - levelOrder[b.level]
        || b.affected.size - a.affected.size || b.count - a.count
        || order(a.ruleId, b.ruleId) || Number(a.absent) - Number(b.absent)
    ).map((group, index): Action => {
        const { ruleId, level, absent, included, count, affected } = group;
        const publicRule = input.trustedRuleIds?.has(ruleId) === true && publicRuleTitles.has(ruleId);
        if (!internal && !publicRule && !privateIds.has(ruleId)) {
            privateIds.set(ruleId, `R${privateIds.size + 1}`);
        }

        let guidance = included ? safeActionGuidance(publicRule ? ruleId : '', level, absent) : excludedGuidance;
        if (included && internal && (!publicRule || !curatedRuleIds.has(ruleId))) {
            const supplied = input.guidance?.(ruleId);
            guidance = {
                ...guidance,
                title: publicRule ? guidance.title : supplied?.title || ruleId,
                recommendation: supplied?.remediation || guidance.recommendation,
            };
        }
        const action = {
            id: `A${index + 1}`,
            ruleId: internal || publicRule ? ruleId : (privateIds.get(ruleId) ?? ''),
            level, absent, included, count, affected: affected.size, publicRule, ...guidance,
        };
        actionsByGroup.set(group, action);
        return action;
    });

    const findings = pendingFindings.map(({ group, finding }, index): Finding => {
        const action = actionsByGroup.get(group);
        if (!action) throw new Error('Report finding has no action.');
        return { id: `F${index + 1}`, actionId: action.id, ruleId: action.ruleId, ...finding };
    });

    const defaultTitle = audience === 'executive' ? 'SentriFlow Executive Assessment'
        : audience === 'anonymised' ? 'SentriFlow Anonymised Assessment'
            : 'SentriFlow Assessment';
    return {
        audience, title: internal ? input.title || defaultTitle : defaultTitle,
        generatedAt: internal || (typeof input.generatedAt === 'string'
            && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(input.generatedAt))
            ? input.generatedAt : 'Unknown',
        version: internal || (typeof input.version === 'string' && /^\d+\.\d+\.\d+$/.test(input.version))
            ? input.version : 'unknown',
        inventory, maxAgeHours, ruleCount: input.ruleCount,
        ...(input.categoryFiltered === true && { categoryFiltered: true }),
        ...(internal && { ruleHash: input.ruleHash }),
        summary, actions, devices, findings,
    };
}
