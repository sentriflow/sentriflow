// packages/rules-default/test/message-templates.test.ts

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

interface RawRule {
  id: string;
  selector: string;
  failureMessage?: string;
}

const jsonDir = join(import.meta.dir, '../src/json');
const ruleFiles = readdirSync(jsonDir).filter((name) => name.endsWith('-json-rules.json'));

describe('JSON rule failure message templates', () => {
  test('every JSON rule file is scanned', () => {
    expect(ruleFiles.length).toBeGreaterThanOrEqual(3);
  });

  test('substituting {nodeId} never doubles a word', () => {
    const offenders: string[] = [];
    let checked = 0;
    for (const name of ruleFiles) {
      const file = JSON.parse(readFileSync(join(jsonDir, name), 'utf8')) as { rules: RawRule[] };
      for (const rule of file.rules) {
        if (!rule.failureMessage) continue;
        checked++;
        // A node id starts with the rule selector (e.g. "line vty 0 4").
        const message = rule.failureMessage.replaceAll('{nodeId}', `${rule.selector} 0 4`);
        if (/\b(\w+) \1\b/i.test(message)) offenders.push(`${rule.id}: ${message}`);
      }
    }
    expect(checked).toBeGreaterThanOrEqual(8);
    expect(offenders).toEqual([]);
  });
});
