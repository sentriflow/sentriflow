import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SecretIndex, getVendor, scan, scanDocument, type IRule } from '../src';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const eos = 'arista-eos';
const vendor = getVendor(eos);
const user = 'snmp-server user example-reader example-group v3 auth sha example-a9q8t priv aes 128 example-b7z2m';
const settings = [
  'snmp-server community example-c5q9p ro',
  'snmp-server group example-group v3 priv read example-view',
  'snmp-server view example-view system include',
  user,
  'snmp-server host 192.0.2.40 version 2c example-h8r4k',
  'SNMP-SERVER\tCONTACT example team',
  'snmp-server vrf BLUE',
];

describe('Arista global SNMP settings', () => {
  test.each(settings)('%s ends a flat or indented interface and takes no body', (setting) => {
    for (const indent of ['', '   ']) {
      const text = ['interface Ethernet1', indent + 'snmp trap link-change', setting, 'hostname example-leaf'].join(indent ? '\r\n' : '\n');
      const doc = parsedDocument(eos, text);
      const [port, trap, header, hostname] = doc.statements();
      if (!port || !trap || !header || !hostname) throw new Error('missing statement');
      expect(doc.parentOf(trap)).toBe(port);
      expect(trap.type).toBe('command');
      expect(doc.topLevel()).toEqual([port, header, hostname]);
      expect(header).toMatchObject({ type: 'section', children: [], loc: { startLine: 2, endLine: 2 } });
      expect(doc.parentOf(header)).toBeNull();
      expect(doc.lineTable()?.statementAt(2)).toBe(header);
      expect(doc.lineTable()?.statementAt(3)).toBe(hostname);
      expect(hostname.placedBy).toBeUndefined();
      expect(doc.uncertainTopLevel(hostname)).toBe(false);
      expect(doc.hierarchy()).toBe(indent ? 'indentation' : 'schema');
    }
  });

  test('other SNMP syntax retains its scope', () => {
    const commands = ['snmp trap link-status', 'no snmp-server vrf BLUE', 'default snmp-server vrf BLUE', 'shutdown'];
    const doc = parsedDocument(eos, ['interface Ethernet1', ...commands].join('\n'));
    expect(doc.topLevel()).toHaveLength(1);
    expect(doc.firstStatement()?.children.map((node) => node.id)).toEqual(commands);
    const nested = parsedDocument(eos, 'interface Ethernet2\n  snmp-server vrf BLUE\n  shutdown');
    expect(nested.firstStatement()?.children.map((node) => [node.type, node.id])).toEqual([
      ['command', 'snmp-server vrf BLUE'], ['command', 'shutdown'],
    ]);
    for (const other of ['host-name example', 'community', 'location example']) {
      const otherDoc = parsedDocument(eos, 'snmp-server ' + other + '\nhostname example-leaf');
      expect(otherDoc.firstStatement()?.children[0]?.id).toBe('hostname example-leaf');
    }
  });

  test('consecutive settings and a directive leave the next command at the root', () => {
    const text = ['interface Ethernet1', 'shutdown', ...settings, '! sentriflow-disable-next-line T-HOST', 'hostname example-leaf'].join('\n');
    const rule: IRule = {
      id: 'T-HOST',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => node.id.startsWith('hostname ') ? {
        passed: false, ruleId: 'T-HOST', level: 'warning', loc: node.loc, nodeId: node.id, message: 'Review host',
      } : [],
    };
    const { document, results, suppressed, directiveWarnings } = scan(text, { vendor, rules: { forVendor: () => [rule] } });
    expect(document?.topLevel().at(-1)?.id).toBe('hostname example-leaf');
    expect(results).toHaveLength(0);
    expect(suppressed).toHaveLength(1);
    expect(directiveWarnings).toEqual([]);
    expectHiddenEverywhere(eos, text, ['example-a9q8t', 'example-b7z2m', 'example-c5q9p', 'example-h8r4k']);
  });

  test('indentation evidence is shared with other snmp-server forms in both directions', () => {
    for (const pair of [['contact example', 'location example'], ['location example', 'contact example']]) {
      const text = 'snmp-server ' + pair[0] + '\n  description example\nsnmp-server ' + pair[1] + '\ncommunity example-q92rm';
      expectHiddenEverywhere(eos, text, ['example-q92rm']);
    }
  });

  test('a copied fragment with or without its SNMP header still masks the detached values', () => {
    const text = 'interface Ethernet1\n  description example-port\nsnmp-server contact example\n  community example-q92rm';
    const doc = parsedDocument(eos, text);
    expect(doc.topLevel().at(-1)?.id).toBe('community example-q92rm');
    for (const roots of [doc.roots, doc.roots.filter((node) => node.type === 'virtual_root' || node.children.length)]) {
      const copy = ConfigDocument.from({ roots: structuredClone(roots), text });
      expect(SecretIndex.of(copy).maskedLine(3)).toBe('  community ****');
    }
  });

  test('without a vendor, a multiline community stays masked across the detached statements', () => {
    const text = 'snmp-server vrf BLUE\ncommunity "example-first\nexample-interior\nexample-last"';
    const { roots } = parsedDocument(eos, text);
    const copy = ConfigDocument.from({ roots: structuredClone(roots), text });
    const index = SecretIndex.of(copy);
    expect(index.maskedLine(2)).toBe('****');
    expect(index.maskedLine(3)).not.toContain('example-last');
  });

  test('the detached context ends at the next real section', () => {
    const text = [
      'snmp-server group example-group v3 priv',
      'community example-q92rm',
      'password all',
      'route-map example-map permit 10',
      'set community 64512:100',
    ].join('\n');
    expectHiddenEverywhere(eos, text, ['example-q92rm', 'all'], ['64512:100']);
  });

  test('both an ordinary separator and an explicit exit leave the next command at the root', () => {
    for (const end of ['!', 'exit']) {
      const text = ['snmp-server contact example', end, 'hostname example-leaf'].join('\r\n');
      const doc = parsedDocument(eos, text);
      const hostname = doc.topLevel().at(-1);
      if (!hostname) throw new Error('missing hostname');
      expect(hostname.id).toBe('hostname example-leaf');
      expect(doc.uncertainTopLevel(hostname)).toBe(false);
      expect(doc.lineTable()?.statementAt(2)).toBe(hostname);
    }
  });

  test.each([true, false])('a filtered copy keeps a later line password masked (vendor included: %s)', (known) => {
    for (const fragment of [
      ['snmp-server contact example', 'class first', '  description example'],
      ['snmp-server location example', '  description example', 'snmp-server contact example', 'hostname example'],
    ]) {
      const text = [...fragment, 'line vty 0 4', 'password AAA example-q92rm'].join('\n');
      const original = parsedDocument(eos, text);
      const roots = structuredClone(original.roots.filter((node) => node.children.length));
      const copy = ConfigDocument.from({ roots, text, vendor: known ? vendor : undefined });
      const password = copy.statements().at(-1);
      if (!password) throw new Error('missing password');
      const index = SecretIndex.of(copy);
      expect(index.maskedLine(fragment.length + 1)).not.toContain('example-q92rm');
      expect(index.maskedId(password)).not.toContain('example-q92rm');
    }
  });

  test('a filtered copy can lose both the SNMP setting and every projected child', () => {
    const text = [
      'interface Ethernet1', '  description example', 'snmp-server contact example',
      'class first', 'line vty 0 4', 'password AAA example-q92rm',
    ].join('\n');
    const original = parsedDocument(eos, text);
    for (const subset of [
      original.roots.filter((node) => node.children.length),
      original.roots.filter((node) => !node.id.startsWith('line vty')),
    ]) {
      const copy = ConfigDocument.from({ roots: structuredClone(subset), text, vendor });
      expect(SecretIndex.of(copy).maskedLine(5)).not.toContain('example-q92rm');
    }
  });

  test('a copy without text or vendor still protects a missing line password scope', () => {
    for (const [branch, line, password, removeEmpty] of [
      ['class first', 'line vty 0 4', 'AAA example-control', true],
      ['class first', 'line vty 0 4', 'all', true],
      ['address-family ipv4', 'management console', 'AAA example-control', true],
      ['class first', 'line vty 0 4', 'all', false],
      ['address-family ipv4', 'management console', 'all', false],
      ['class first', 'line vty 0 4', 'complexity', false],
      ['class first', 'line vty 0 4', 'AAA example-control', false],
    ] as const) {
      const text = [
        ...(removeEmpty ? ['interface Ethernet1', '  description sample'] : []),
        'snmp-server contact example', branch, ...(removeEmpty ? [] : ['  description sample']),
        line, 'password ' + password,
      ].join('\n');
      const roots = parsedDocument(eos, text).roots.filter((root) => removeEmpty ? root.children.length : root.id !== line);
      const copy = ConfigDocument.of(structuredClone(roots));
      const node = copy.statements().at(-1);
      const value = password.split(' ').at(-1);
      if (!node || !value || node.id !== 'password ' + password) throw new Error('missing retained password');
      const index = SecretIndex.of(copy);
      const result = index.maskResult({
        ruleId: 'T-LINE', passed: false, level: 'warning', nodeId: node.id, loc: node.loc,
        message: 'Review "' + value + '"', remediation: 'Review ' + node.id,
      }, node);
      for (const output of [index.maskedId(node), result.message, result.remediation]) expect(output).not.toContain(value);
    }
  });

  test('a separate reported section cannot supply the scope of a sibling password ID', () => {
    const text = [
      'snmp-server contact example', 'class first', 'line vty 0 4', 'hostname example-switch',
      'password AAA example-control', 'interface Ethernet7', '  description example',
    ].join('\n');
    const roots = parsedDocument(eos, text).roots.filter((root) => root.children.length);
    const copy = ConfigDocument.of(structuredClone(roots));
    const anchor = copy.byFirstWord('hostname')[0];
    const password = copy.byFirstWord('password')[0];
    const port = copy.byFirstWord('interface')[0];
    if (!anchor || !password || !port) throw new Error('missing retained statements');
    const result = SecretIndex.of(copy).maskResult({
      ruleId: 'T-RELATED', level: 'warning', passed: false, loc: port.loc, nodeId: password.id,
      message: 'Review "example-control"', remediation: 'Replace example-control',
    }, anchor);
    expect(JSON.stringify(result)).not.toContain('example-control');
  });

  test('a section-only copy without a vendor still protects a missing multiline opener', () => {
    const text = 'snmp-server contact example\n  community "example-first\naddress-family ipv4\n  example-end"';
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.type === 'section'));
    const copy = ConfigDocument.from({ roots, text });
    const end = copy.statements().at(-1);
    if (!end) throw new Error('missing multiline value');
    const index = SecretIndex.of(copy);
    expect(index.maskedLine(3)).not.toContain('example-end');
    expect(index.maskedId(end)).not.toContain('example-end');
  });

  test.each([true, false])('a parent listing its child keeps header secrets masked (alias: %s)', (alias) => {
    const key = 'example-q92rm';
    const text = 'snmp-server community ' + key + ' ro\nhostname ' + (alias ? key : 'example-leaf');
    const rule: IRule = {
      id: 'T-CHILD',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node, context) => node.children.map((child) => ({
        passed: false, ruleId: 'T-CHILD', level: 'warning', loc: child.loc, nodeId: child.id,
        message: 'Review "' + context.doc?.firstStatement()?.params[2] + '"', remediation: 'Replace ' + child.id,
      })),
    };
    const { results, document } = scan(text, { vendor, rules: { forVendor: () => [rule] } });
    expect(results).toHaveLength(1);
    expect(JSON.stringify(results)).not.toContain(key);
    if (alias && document) expect(SecretIndex.of(document).maskedLine(1)).not.toContain(key);
  });

  test.each([true, false])('a finding masks a sibling branch (header retained: %s)', (retainHeader) => {
    const text = 'snmp-server contact example\nhostname example-router\nclass first\ncommunity example-q92rm';
    const rule: IRule = {
      id: 'T-SIBLING',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node, context) => {
        const host = node.children.find((child) => child.id.startsWith('hostname '));
        const sibling = context.doc?.statements().at(-1);
        if (!host || !sibling) return [];
        return {
          passed: false, ruleId: 'T-SIBLING', level: 'warning', loc: host.loc, nodeId: host.id,
          message: 'Review "' + sibling.params.at(-1) + '"', remediation: 'Replace ' + sibling.id,
        };
      },
    };
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((root) => retainHeader || root.children.length));
    const copy = ConfigDocument.from({ roots, text, vendor, inputFormat: 'indent' });
    const { results } = scanDocument(copy, { rules: { forVendor: () => [rule] } });
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ message: 'Review "****"', remediation: 'Replace community ****' });
  });

  test.each([false, true])('a finding without its header hides only the retained alias from its own group (nested: %s)', (nested) => {
    const marker = 'example-retained-alias';
    const text = [
      'snmp-server community ' + marker + ' ro',
      'hostname example-router',
      ...(nested ? ['class first'] : []),
      'description ' + marker,
      'snmp-server contact example',
      'description example-other-group',
    ].join('\n');
    const original = parsedDocument(eos, text);
    const roots = original.roots.filter((root) => root.children.length);
    const first = roots[0]?.loc.startLine;
    if (first !== 1) throw new Error('expected a fragment starting after the missing header');
    const rule: IRule = {
      id: 'T-RETAINED',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node, context) => {
        const host = node.children.find((child) => child.id.startsWith('hostname '));
        if (!host) return [];
        const [alias, control] = context.doc?.byFirstWord('description') ?? [];
        if (!alias || !control) throw new Error('missing retained descriptions');
        return {
          passed: false, ruleId: 'T-RETAINED', level: 'warning', loc: host.loc, nodeId: 'related-configuration',
          message: 'Check ' + alias.params.at(-1) + ' or ' + control.params.at(-1),
          remediation: 'Replace ' + alias.params.at(-1),
        };
      },
    };
    const excerpt = text.split('\n').slice(first).join('\n');
    for (const origin of [{ startLine: 0 }, { startLine: first }, { startLine: first, text: excerpt }]) {
      const copy = ConfigDocument.from({ roots: structuredClone(roots), ...origin, vendor, inputFormat: 'indent' });
      const { results } = scanDocument(copy, { rules: { forVendor: () => [rule] }, suppressions: false });
      expect(results).toHaveLength(1);
      expect(results[0]).toMatchObject({
        message: 'Check **** or example-other-group', remediation: 'Replace ****', nodeId: 'related-configuration',
      });
    }
  });

  test('a finding on the original header masks quotes and child lists', () => {
    const text = 'snmp-server contact example\ncommunity example-q92rm';
    const rule: IRule = {
      id: 'T-HEADER',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => node.type === 'section' ? {
        passed: false, ruleId: 'T-HEADER', level: 'warning', loc: node.loc, nodeId: node.id,
        message: 'Review "example-q92rm"', remediation: 'Replace community example-q92rm',
      } : [],
    };
    const { results } = scan(text, { vendor, rules: { forVendor: () => [rule] } });
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ message: 'Review "****"', remediation: 'Replace community ****' });
  });

  test('incremental placement and masking follow indentation outside the edit window', () => {
    const ports = [1, 2, 3].flatMap((n) => ['interface Ethernet' + n, '  description example-port']);
    const lines = [
      'snmp-server location example', '  description example', ...ports,
      'snmp-server contact example', 'hostname example-name', 'community example-q92rm', ...ports,
    ];
    for (const edit of [lines.with(9, 'class first'), lines.with(8, user), lines.toSpliced(2, 0, '  description example-new')]) {
      const parser = new IncrementalParser();
      parser.parseDocument(eos, lines.join('\n'), 1, vendor);
      const text = edit.join('\n');
      const edited = parser.parseDocument(eos, text, 2, vendor);
      const full = parsedDocument(eos, text);
      expect(edited.roots).toEqual(full.roots);
      expect(SecretIndex.of(edited).maskedLine(edit.indexOf('community example-q92rm'))).toBe('community ****');
    }
  });
});
