// Loads the rule engine from an explicit repo root (gecko#60). Nothing is
// resolved ambiently: the rule list, the examples and core all come from
// `<root>`, so a run from another directory cannot see a different rule set.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { IRule, JsonRuleFile } from '@sentriflow/core';
import type * as Core from '../../packages/core/src/index';
import type { RuleExample, runExample } from '../../packages/rules-default/examples/index';
import type { Engine } from './types';

export class SiteDataError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'SiteDataError';
    }
}

function need(root: string, rel: string): string {
    const path = join(root, rel);
    if (!existsSync(path)) throw new SiteDataError(`Missing ${rel} under ${root}`);
    return path;
}

async function load<T>(path: string, rel: string): Promise<T> {
    try {
        return (await import(pathToFileURL(path).href)) as T;
    } catch (e) {
        throw new SiteDataError(`Cannot load ${rel}: ${e instanceof Error ? e.message : String(e)}`);
    }
}

export async function loadEngine(root: string): Promise<Engine> {
    const corePath = need(root, 'packages/core/src/index.ts');
    const rulesPath = need(root, 'packages/rules-default/src/index.ts');
    const examplesPath = need(root, 'packages/rules-default/examples/index.ts');
    const jsonDir = need(root, 'packages/rules-default/src/json');
    const cliPackage = need(root, 'packages/cli/package.json');

    const core = await load<typeof Core>(corePath, 'packages/core/src/index.ts');
    const rulesModule = await load<{ allRules?: IRule[] }>(rulesPath, 'packages/rules-default/src/index.ts');
    const examplesModule = await load<{ RULE_EXAMPLES?: Readonly<Record<string, RuleExample>>; runExample?: typeof runExample }>(
        examplesPath,
        'packages/rules-default/examples/index.ts',
    );
    if (!rulesModule.allRules) throw new SiteDataError('packages/rules-default/src/index.ts does not export allRules');
    if (!examplesModule.RULE_EXAMPLES || !examplesModule.runExample) {
        throw new SiteDataError('packages/rules-default/examples/index.ts does not export RULE_EXAMPLES and runExample');
    }

    const version: unknown = (JSON.parse(readFileSync(cliPackage, 'utf8')) as { version?: unknown }).version;
    if (typeof version !== 'string') throw new SiteDataError('packages/cli/package.json has no version');

    const jsonRuleFiles = readdirSync(jsonDir)
        .filter((f) => f.endsWith('.json'))
        .sort()
        .map((f) => JSON.parse(readFileSync(join(jsonDir, f), 'utf8')) as JsonRuleFile);

    return {
        root,
        version,
        rules: rulesModule.allRules,
        core,
        examples: examplesModule.RULE_EXAMPLES,
        runExample: examplesModule.runExample,
        jsonRuleFiles,
    };
}
