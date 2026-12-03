// Shared helpers for rule unit tests: run one rule against a configuration,
// load a committed fixture, and find a line number.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';

/** Failing results of `rule` on `config`, parsed with `vendor` (default parser when omitted). */
export const failures = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] => {
    const parser = vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser();
    return new RuleEngine()
        .run(parser.parse(config), [rule])
        .filter((r) => r.ruleId === rule.id && !r.passed);
};

/** Contents of `test/fixtures/<path>`. */
export const fixture = (path: string): string =>
    readFileSync(join(import.meta.dir, '..', 'fixtures', path), 'utf8');

/** 0-based index of the first line of `config` containing `needle` (-1 when absent). */
export const lineOf = (config: string, needle: string): number =>
    config.split('\n').findIndex((l) => l.includes(needle));
