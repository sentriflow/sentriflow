import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const content = new URL('../../rules-default/content/rules/', import.meta.url);
const destination = new URL('../src/public-rule-titles.ts', import.meta.url);

/** Only the public catalogue supplies titles for restricted reports. */
export function generateRuleTitles(): string {
    const entries = readdirSync(content).filter((name) => name.endsWith('.yaml')).sort();
    const lines = [
        '// Generated from packages/rules-default/content/rules by bun packages/reports/scripts/generate-rule-titles.ts.',
        'export const publicRuleTitles: ReadonlyMap<string, string> = new Map([',
    ];
    for (const name of entries) {
        const rule: unknown = Bun.YAML.parse(readFileSync(new URL(name, content), 'utf8'));
        if (rule == null) continue;
        if (typeof rule !== 'object' || Array.isArray(rule)) {
            throw new Error(`Public rule content must be a mapping in ${name}`);
        }
        if (!('title' in rule)) continue;
        if (typeof rule.title !== 'string' || !rule.title.trim()) {
            throw new Error(`Public rule title must be a non-empty string in ${name}`);
        }
        lines.push(`    [${JSON.stringify(name.slice(0, -5))}, ${JSON.stringify(rule.title)}],`);
    }
    return [...lines, ']);', ''].join('\n');
}

if (import.meta.main) writeFileSync(destination, generateRuleTitles());
