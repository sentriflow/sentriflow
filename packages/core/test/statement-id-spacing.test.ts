// packages/core/test/statement-id-spacing.test.ts
// A statement's id collapses each run of spaces and tabs outside quoted
// strings to one space; rawText and locations keep the line as written.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { sanitizeText } from '../src/parser/Sanitizer';
import { collapseSpacing, lexLine } from '../src/parser/lexLine';
import { CiscoIOSSchema, getVendor } from '../src/parser/vendors';
import { RuleEngine } from '../src/engine/Runner';
import { applySuppressions, parseInlineDirectives } from '../src/suppressions';
import { hasAaaAuthentication } from '../src/helpers/huawei/helpers';
import type { IRule, RuleResult } from '../src/types/IRule';
import type { ConfigNode } from '../src/types/ConfigNode';

const ios = new SchemaAwareParser({ vendor: CiscoIOSSchema });

/** Every node of a tree, depth-first, without virtual roots. */
const flat = (nodes: readonly ConfigNode[]): ConfigNode[] =>
  nodes.flatMap((n) => [...(n.type === 'virtual_root' ? [] : [n]), ...flat(n.children)]);

/** The node whose rawText contains `text`. */
const nodeWith = (nodes: readonly ConfigNode[], text: string): ConfigNode => {
  const found = flat(nodes).find((n) => n.rawText.includes(text));
  if (!found) throw new Error(`no node with ${text}`);
  return found;
};

describe('statement ids collapse repeated whitespace', () => {
  test('runs of spaces and tabs become one space; rawText, params and loc stay', () => {
    const ast = ios.parse('hostname R1\nsnmp-server  community\tpublic \t RO\ninterface\tGi1\n ip  address 192.0.2.1  255.255.255.0\n');
    const snmp = nodeWith(ast, 'community');
    expect(snmp.id).toBe('snmp-server community public RO');
    expect(snmp.rawText).toBe('snmp-server  community\tpublic \t RO');
    expect(snmp.params).toEqual(['snmp-server', 'community', 'public', 'RO']);
    expect(snmp.loc).toEqual({ startLine: 1, endLine: 1 });
    const iface = nodeWith(ast, 'Gi1');
    expect(iface.id).toBe('interface Gi1');
    const address = nodeWith(ast, 'ip  address');
    expect(address.id).toBe('ip address 192.0.2.1 255.255.255.0');
    expect(address.rawText).toBe(' ip  address 192.0.2.1  255.255.255.0');
    expect(address.loc).toEqual({ startLine: 3, endLine: 3 });
  });

  test('a single-spaced statement keeps its sanitized text as its id', () => {
    for (const line of ['snmp-server community public RO', 'ip address 192.0.2.1 255.255.255.0', 'description "a b"']) {
      expect(lexLine(line).id).toBe(line);
    }
    const text = 'hostname R1\ninterface Gi1\n description Uplink to core\n ip address 192.0.2.1 255.255.255.0\n';
    for (const node of flat(ios.parse(text))) expect(node.id).toBe(sanitizeText(node.rawText));
  });

  test('quoted strings keep their spacing', () => {
    expect(lexLine('description  "Core  uplink\tA"  x').id).toBe('description "Core  uplink\tA" x');
    expect(lexLine("set  comments 'two  spaces'").id).toBe("set comments 'two  spaces'");
    // An apostrophe inside a word is a character of the word, as in parameter parsing: spacing after it collapses.
    expect(lexLine("description  Bob's  link").id).toBe("description Bob's link");
    expect(lexLine(" local-user l'admin password  cipher X").id).toBe("local-user l'admin password cipher X");
    // A quote that starts a word still opens one: the rest is kept as written.
    expect(lexLine("description  'Bob  link").id).toBe("description 'Bob  link");
    expect(lexLine('a  "b  c"  d  "e  f"').id).toBe('a "b  c" d "e  f"');
    // Only the quote that opened a string closes it.
    expect(lexLine(`description  "it's  a  test"  x`).id).toBe(`description "it's  a  test" x`);
    expect(lexLine(`set  name  'say  "hi"  now'  y`).id).toBe(`set name 'say  "hi"  now' y`);
    // The line is trimmed before its spacing is collapsed.
    expect(lexLine('a \t ').id).toBe('a');
    // collapseSpacing itself reads untrimmed text as given (the parser's rebuilt statements, the SR OS helper's rawText).
    expect(collapseSpacing(" local-user l'admin password  cipher X")).toBe(" local-user l'admin password cipher X");
    expect(collapseSpacing('a \t ')).toBe('a ');
    expect(collapseSpacing('    port  1/1/1')).toBe(' port 1/1/1');

    const ast = ios.parse('interface Gi1\n description  "Core  uplink"\n');
    expect(nodeWith(ast, 'description').id).toBe('description "Core  uplink"');
    const fortigate = new SchemaAwareParser({ vendor: getVendor('fortinet-fortigate') });
    const fgt = fortigate.parse('config firewall policy\n    edit 1\n        set  name  "Allow  web"\n    next\nend\n');
    expect(nodeWith(fgt, 'set  name').id).toBe('set name "Allow  web"');
  });

  test('the incremental parser gives the ids of a full parse', () => {
    const before = 'hostname R1\n!\ninterface Gi1\n description Uplink\n ip address 192.0.2.1 255.255.255.0\n!\nsnmp-server community x RO\n';
    const after = before.replace(' ip address', ' ip  address\t').replace('snmp-server community', 'snmp-server\tcommunity');
    const incremental = new IncrementalParser();
    incremental.parse('file:///r1.cfg', before, 1, CiscoIOSSchema);
    const updated = incremental.parse('file:///r1.cfg', after, 2, CiscoIOSSchema);
    const full = ios.parse(after);
    const shape = (nodes: readonly ConfigNode[]) => flat(nodes).map((n) => [n.id, n.rawText, n.loc.startLine]);
    expect(shape(updated)).toEqual(shape(full));
    expect(flat(full).map((n) => n.id)).toContain('ip address 192.0.2.1 255.255.255.0');
  });
});

describe('helpers that read statement ids', () => {
  test('the Huawei AAA lookup ignores case and spacing', () => {
    const vrp = new SchemaAwareParser({ vendor: getVendor('huawei-vrp') });
    const vty = (body: string): ConfigNode => {
      const node = vrp.parse(`user-interface vty 0 4\n${body}`).find((n) => n.type === 'section');
      if (!node) throw new Error('no section');
      return node;
    };
    expect(hasAaaAuthentication(vty(' Authentication-Mode  AAA\n'))).toBe(true);
    expect(hasAaaAuthentication(vty(' authentication-mode\taaa\n'))).toBe(true);
    expect(hasAaaAuthentication(vty(' authentication-mode password\n'))).toBe(false);
  });
});

describe('consumers of statement ids', () => {
  /** A rule that fails on every node it sees and quotes the node's id and raw text. */
  const echo: IRule = {
    id: 'T-ECHO',
    selector: 'snmp-server community',
    metadata: { level: 'warning', obu: 't', owner: 't' },
    check: (node: ConfigNode): RuleResult => ({
      passed: false,
      message: `id <${node.id}> raw <${node.rawText.trim()}>`,
      ruleId: 'T-ECHO',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    }),
  };
  const run = (text: string): RuleResult[] => new RuleEngine().run(ios.parse(text), [echo]);

  test('secrets on a respaced line are masked in the node id and in the message', () => {
    for (const line of [
      'snmp-server community S3cret-Example RO',
      'snmp-server  community  S3cret-Example  RO',
      'snmp-server\tcommunity\tS3cret-Example\tRO',
    ]) {
      const results = run(`${line}\n`);
      expect(results).toHaveLength(1);
      const [result] = results;
      expect(JSON.stringify(result)).not.toContain('S3cret-Example');
      expect(result?.nodeId).toBe('snmp-server community ****');
    }
  });

  test('inline directives and suppression-file entries match a respaced line', () => {
    const text = 'hostname R1\n! sentriflow-disable-next-line T-ECHO\nsnmp-server  community  S3cret-Example RO\nsnmp-server\tcommunity Other-Example RO\n';
    const results = run(text);
    expect(results).toHaveLength(2);
    const inline = parseInlineDirectives(text, CiscoIOSSchema);
    const byInline = applySuppressions(results, { inline });
    expect(byInline.suppressed.map((s) => s.result.loc?.startLine)).toEqual([2]);
    // A `match` entry is compared with the line as written in the file.
    const byFile = applySuppressions(results, {
      file: [{ ruleId: 'T-ECHO', file: 'r1.cfg', match: 'snmp-server\tcommunity Other-Example', reason: 'test' }],
      filePath: 'r1.cfg',
      sourceText: text,
    });
    expect(byFile.suppressed.map((s) => s.result.loc?.startLine)).toEqual([3]);
  });

  test('result locations are the lines as written', () => {
    const results = run('hostname R1\n\nsnmp-server  community x RO\n');
    expect(results.map((r) => r.loc)).toEqual([{ startLine: 2, endLine: 2 }]);
  });
});
