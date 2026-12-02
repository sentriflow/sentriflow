// packages/rules-default/test/message-templates.test.ts

import { describe, expect, test } from 'bun:test';

import ciscoJsonFile from '../src/json/cisco-json-rules.json';
import commonJsonFile from '../src/json/common-json-rules.json';
import juniperJsonFile from '../src/json/juniper-json-rules.json';

interface RawRule {
  id: string;
  selector: string;
  failureMessage?: string;
}

const files: Array<{ rules: RawRule[] }> = [
  ciscoJsonFile as unknown as { rules: RawRule[] },
  commonJsonFile as unknown as { rules: RawRule[] },
  juniperJsonFile as unknown as { rules: RawRule[] },
];

describe('JSON rule failure message templates', () => {
  test('substituting {nodeId} never doubles a word', () => {
    const offenders: string[] = [];
    for (const file of files) {
      for (const rule of file.rules) {
        if (!rule.failureMessage) continue;
        // A node id starts with the rule selector (e.g. "line vty 0 4").
        const message = rule.failureMessage.replaceAll('{nodeId}', `${rule.selector} 0 4`);
        if (/\b(\w+) \1\b/i.test(message)) offenders.push(`${rule.id}: ${message}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});
