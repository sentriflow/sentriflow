// packages/cli/test/statement-id-spacing.test.ts
// SARIF and JSON output of findings on a line written with repeated spaces or
// tabs: the node id is the collapsed statement, the region and the partial
// fingerprint are those of the line written with one space.

declare global {
  var __VERSION__: string;
}
globalThis.__VERSION__ = '0.0.0-test';

import { describe, expect, test } from 'bun:test';
import { buildSarif, maskedLinesOf } from '../src/sarif';
import { CiscoIOSSchema, ConfigDocument, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import { SnmpNoDefaultCommunity } from '../../rules-default/src/cisco/ios-rules';

const scan = (text: string) => {
  const document = ConfigDocument.from({ roots: new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(text), text, vendor: CiscoIOSSchema });
  const results = new RuleEngine().run(document, [SnmpNoDefaultCommunity]).filter((r) => !r.passed);
  const maskedLines = maskedLinesOf(document, results);
  const sarif = buildSarif(results, 'r1.cfg', [SnmpNoDefaultCommunity], { maskedLines, relativePaths: true, baseDir: '.' });
  const [result] = sarif.runs[0]?.results ?? [];
  return { results, result };
};

describe('output for a respaced statement', () => {
  const single = scan('hostname R1\nsnmp-server community public RO\n');

  for (const [name, line] of [
    ['double spaces', 'snmp-server  community  public  RO'],
    ['tabs', 'snmp-server\tcommunity\tpublic\tRO'],
  ] as const) {
    test(`${name}: JSON node id, SARIF region and fingerprint match the single-spaced line`, () => {
      const respaced = scan(`hostname R1\n${line}\n`);
      expect(respaced.results.map((r) => r.nodeId)).toEqual(single.results.map((r) => r.nodeId));
      expect(JSON.stringify(respaced.results)).toBe(JSON.stringify(single.results));
      expect(respaced.result?.locations).toEqual(single.result?.locations);
      expect(respaced.result?.partialFingerprints).toEqual(single.result?.partialFingerprints);
    });
  }
});
