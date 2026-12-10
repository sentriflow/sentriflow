import { describe, expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';

const eos = 'arista-eos';
const mode = 'spanning-tree mode mstp';
const marker = 'example-spanning-tree-value';

describe('Arista spanning-tree masking in copied configurations', () => {
  test.each([
    ['password AAA ' + marker, 'password **** ****'],
    ['password\n  ' + marker, '  ****'],
  ])('masks source lines in a copy that omits virtual roots (%j)', (body, expected) => {
    const text = [mode, body].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
    const copy = ConfigDocument.from({ roots, text, vendor: original.vendor });

    expect(SecretIndex.of(copy).maskedLine(text.split('\n').length - 1)).toBe(expected);
  });

  test('masks values quoted or listed in a finding on the retained header', () => {
    const command = 'ip ospf authentication-key ' + marker;
    const text = [mode, command].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor });
    const header = copy.firstStatement();
    if (!header) throw new Error('missing spanning-tree statement');

    const finding = SecretIndex.of(copy).maskResult({
      ruleId: 'T-SPANNING-TREE-HEADER', passed: false, level: 'warning', nodeId: header.id, loc: header.loc,
      message: 'Review "' + marker + '"', remediation: 'Replace ' + command,
    }, header);
    expect(JSON.stringify(finding)).not.toContain(marker);
    expect(finding.remediation).toContain('ip ospf authentication-key');
  });

  test('retains the uncertainty consulted by older rule helpers on a clipped source-less copy', () => {
    const text = ['interface Ethernet1', '  shutdown', mode, 'password all'].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.loc.startLine >= 2));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 2 });
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');

    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedId(password)).toBe('password ****');
  });
});
