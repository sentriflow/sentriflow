// Site data record types (gecko#60). Build-time code: it may import engine
// types. The site has its own plain copies in packages/site/src/data/types.ts.

import type { IRule, JsonRuleFile } from '@sentriflow/core';
import type * as Core from '../../packages/core/src/index';
import type { RuleExample, runExample } from '../../packages/rules-default/examples/index';
import type { Source } from './content';

export type Level = 'error' | 'warning' | 'info';

/** One finding from running a failing example. `line` is 1-based; 0 means no location. */
export interface ExampleFinding {
    line: number;
    level: Level;
    message: string;
}

export interface SiteRule {
    id: string;
    title?: string;
    /** Vendor ids where ruleAppliesToVendor(rule, id), in vendors.yaml order. */
    vendors: string[];
    level: Level;
    /** metadata.level first, then other levels seen in the failing example. */
    levels: Level[];
    category: string;
    cwe: string[];
    remediation: string;
    description?: string;
    checks?: string;
    /** Present only when the content has a `checked` record. */
    why?: string;
    sources: Source[];
    checked?: { against: Source; date: string };
    topic?: string;
    examples?: { fail: { text: string; findings: ExampleFinding[] }; pass: { text: string } };
    /** Distinct failing-example messages, else the JSON rule's failureMessage, else []. */
    messages: string[];
    /** A failing-example message contains the secret mask. */
    masksSecrets: boolean;
    /** Faithful to the corpus summary; pages apply `minFilesForRate`. */
    prevalence: Record<string, { applicableFiles: number; filesFired: number; findings: number }>;
    /** Repo-relative file and 1-based line of the rule id. */
    source: { path: string; line: number };
    since?: string;
    /** Git date of the content file, else the release date. */
    lastModified: string;
    completeness: { title: boolean; why: boolean; examples: boolean };
    indexable: boolean;
    /** Same topic on other rules. */
    sameCheck: string[];
    /** Up to 6 rules of the same category sharing a vendor, by id. */
    sameCategory: string[];
    /** Filled by plan 1C. */
    frameworks: [];
}

export interface Engine {
    root: string;
    version: string;
    rules: IRule[];
    core: typeof Core;
    examples: Readonly<Record<string, RuleExample>>;
    runExample: typeof runExample;
    jsonRuleFiles: JsonRuleFile[];
}
