// packages/core/test/huawei-snmp-agent-spacing.test.ts

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { getVendor } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';

/** Each node as its id and the ids of its children. */
const shape = (nodes: readonly ConfigNode[]): unknown =>
  nodes.map((node) => [node.id, node.children.map((child) => child.id)]);

const parse = (text: string): ConfigNode[] =>
  new SchemaAwareParser({ vendor: getVendor('huawei-vrp') }).parse(text);

describe('a Huawei snmp-agent one-liner is recognised whatever its spacing', () => {
  const text = (separator: string): string =>
    'interface GigabitEthernet0/0/1\n description uplink\n#\n' +
    'snmp-agent\n' +
    `snmp-agent${separator}community read cipher Example-Key-1\n` +
    'snmp-agent sys-info version v3\n#\n';

  test.each([['two spaces', '  '], ['a tab', '\t'], ['a space and a tab', ' \t']])(
    'the community line joins the snmp-agent section when separated by %s',
    (_name, separator) => {
      const expected = shape(parse(text(' ')));
      expect(expected).toEqual([
        ['interface GigabitEthernet0/0/1', ['description uplink']],
        ['snmp-agent', ['snmp-agent community read cipher Example-Key-1', 'snmp-agent sys-info version v3']],
      ]);
      expect(shape(parse(text(separator)))).toEqual(expected);
    }
  );
});
