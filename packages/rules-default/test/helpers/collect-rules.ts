// Collects every IRule-shaped export from every module under src/ (TS rule
// files and compiled JSON rules), including rules that are exported but not
// registered in `allRules`.

import { Glob } from 'bun';
import { join } from 'path';
import type { IRule } from '@sentriflow/core';
import { allRules } from '../../src/index';

const isRule = (v: unknown): v is IRule =>
    typeof v === 'object' &&
    v !== null &&
    typeof (v as { id?: unknown }).id === 'string' &&
    typeof (v as { check?: unknown }).check === 'function';

export const collectAllExportedRules = async (): Promise<IRule[]> => {
    const srcDir = join(import.meta.dir, '..', '..', 'src');
    const found = new Set<IRule>(allRules);
    for await (const file of new Glob('**/*.ts').scan(srcDir)) {
        const mod = (await import(join(srcDir, file))) as Record<string, unknown>;
        for (const value of Object.values(mod)) {
            if (isRule(value)) found.add(value);
            else if (Array.isArray(value)) for (const item of value) if (isRule(item)) found.add(item);
        }
    }
    return [...found];
};
