// packages/core/test/brace-statements.test.ts
//
// Brace-hierarchy parsing of lines that hold several blocks or statements,
// and of quoted values and comments that contain braces.

import { describe, expect, test } from 'bun:test';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { JuniperJunOSSchema } from '../src/parser/vendors/juniper-junos';
import { PaloAltoPANOSSchema } from '../src/parser/vendors/paloalto-panos';
import { VyOSSchema } from '../src/parser/vendors/vyos-vyos';
import type { ConfigNode } from '../src/types/ConfigNode';
import type { VendorSchema } from '../src/parser/VendorSchema';

const parse = (config: string, vendor: VendorSchema = JuniperJunOSSchema): ConfigNode[] =>
  new SchemaAwareParser({ vendor }).parse(config);

/**
 * Renders a tree as `id` lines indented by depth, for readable assertions.
 * virtual_root wrappers of top-level commands are left out.
 */
const outline = (nodes: ConfigNode[], depth = 0): string[] =>
  nodes.flatMap((node) =>
    node.type === 'virtual_root'
      ? outline(node.children, depth)
      : [`${'  '.repeat(depth)}${node.id}`, ...outline(node.children, depth + 1)]
  );

const find = (nodes: ConfigNode[], id: string): ConfigNode | undefined => {
  for (const node of nodes) {
    if (node.id === id) return node;
    const child = find(node.children, id);
    if (child) return child;
  }
  return undefined;
};

describe('Brace hierarchy: several blocks on one line', () => {
  test('nests one-line blocks inside their parent (audit repro)', () => {
    const ast = parse(`system {
    syslog { file messages { any any; } }
    host-name r1;
}`);
    expect(outline(ast)).toEqual([
      'system',
      '  syslog',
      '    file messages',
      '      any any',
      '  host-name r1',
    ]);
  });

  test('compact form equals the expanded form', () => {
    const compact = parse('a { b { c; } d; }');
    const expanded = parse(`a {
    b {
        c;
    }
    d;
}`);
    expect(outline(compact)).toEqual(['a', '  b', '    c', '  d']);
    expect(outline(compact)).toEqual(outline(expanded));
  });

  test('closing braces before an opening brace on the same line', () => {
    const ast = parse(`a {
    b {
        c;
    } d {
        e;
    }
}`);
    expect(outline(ast)).toEqual(['a', '  b', '    c', '  d', '    e']);
  });

  test('statements on one line all map to that line', () => {
    const ast = parse(`system {
    host-name r1; domain-name example.com; services { ssh; }
}`);
    const ids = ['host-name r1', 'domain-name example.com', 'services', 'ssh'];
    for (const id of ids) {
      const node = find(ast, id);
      expect(node?.loc.startLine).toBe(1);
      expect(node?.loc.endLine).toBe(1);
    }
    expect(find(ast, 'system')?.loc.startLine).toBe(0);
  });

  test('a statement left open at a closing brace is kept', () => {
    // VyOS statements have no terminator
    const ast = parse('service { ssh { port 22 } }', VyOSSchema);
    expect(outline(ast)).toEqual(['service', '  ssh', '    port 22']);
  });

  test('an opening brace on its own line keeps braces balanced', () => {
    const ast = parse(`a {
    b
    {
        c;
    }
    d;
}
e;`);
    // `d` stays inside `a`, and `e` is top-level again
    expect(find(ast, 'a')?.children.map((n) => n.id)).toContain('d');
    expect(outline(ast)).toContain('e');
    expect(outline(ast)).not.toContain('  e');
  });
});

describe('Brace hierarchy: quoted strings', () => {
  test('braces inside double quotes do not change depth', () => {
    const ast = parse(`interfaces {
    ge-0/0/0 {
        description "x { y }";
        description "only open {";
        unit 0;
    }
    ge-0/0/1;
}
system;`);
    expect(outline(ast)).toEqual([
      'interfaces',
      '  ge-0/0/0',
      '    description "x { y }"',
      '    description "only open {"',
      '    unit 0',
      '  ge-0/0/1',
      'system',
    ]);
  });

  test('semicolons inside quotes do not end the statement', () => {
    const ast = parse('system { login { message "a; b"; } }');
    expect(find(ast, 'message "a; b"')).toBeDefined();
  });

  test('escaped quotes inside a quoted string', () => {
    const ast = parse('system { login { message "say \\"}\\" now"; } host-name r1; }');
    expect(outline(ast)).toEqual([
      'system',
      '  login',
      '    message "say \\"}\\" now"',
      '  host-name r1',
    ]);
  });

  test('PAN-OS quoted values with braces', () => {
    const ast = parse(
      'deviceconfig { system { login-banner "Authorized { only"; hostname fw1; } }',
      PaloAltoPANOSSchema
    );
    expect(outline(ast)).toEqual([
      'deviceconfig',
      '  system',
      '    login-banner "Authorized { only"',
      '    hostname fw1',
    ]);
  });

  test('VyOS single-quoted values with braces', () => {
    const ast = parse(
      `interfaces {
    ethernet eth0 {
        description 'WAN } link'
    }
    ethernet eth1
}`,
      VyOSSchema
    );
    expect(outline(ast)).toEqual([
      'interfaces',
      '  ethernet eth0',
      "    description 'WAN } link'",
      '  ethernet eth1',
    ]);
  });
});

describe('Brace hierarchy: comments', () => {
  test('trailing ## comments are not part of the statement', () => {
    const ast = parse(`system {
    root-authentication {
        encrypted-password "$6$abc"; ## SECRET-DATA
    }
}`);
    expect(find(ast, 'encrypted-password "$6$abc"')).toBeDefined();
  });

  test('braces inside /* */ comments are ignored', () => {
    const ast = parse(`system {
    /* old { block */ host-name r1;
    services { /* } */ ssh; }
}
interfaces;`);
    expect(outline(ast)).toEqual(['system', '  host-name r1', '  services', '    ssh', 'interfaces']);
  });

  test('multi-line /* */ comments are skipped', () => {
    const ast = parse(`system {
    /* first line {
       second line } */
    host-name r1;
}`);
    expect(outline(ast)).toEqual(['system', '  host-name r1']);
  });

  test('a slash-star inside a value is not a comment', () => {
    const ast = parse(
      'profiles { url-list { member www.example.com/*; member b.example.com; } }',
      PaloAltoPANOSSchema
    );
    expect(outline(ast)).toEqual([
      'profiles',
      '  url-list',
      '    member www.example.com/*',
      '    member b.example.com',
    ]);
  });

  test('Junos protection keeps active names and original word offsets', () => {
    const line = '  protect: system { protect: host-name r1; inactive: protect: login { } }';
    const ast = parse(line);
    expect(outline(ast)).toEqual(['system', '  host-name r1']);
    const host = find(ast, 'host-name r1');
    expect(host?.rawText).toBe(line);
    expect(host?.words[0]?.start).toBe(line.indexOf('host-name'));
    expect(outline(parse('protect: inactive: system { host-name r1; }'))).toEqual([]);
    expect(outline(parse('protect: system { host-name r1; }', VyOSSchema))[0]).toBe('protect: system');
  });

  test('deactivation ends before the next protected sibling on the same line', () => {
    for (const mark of ['inactive: protect:', 'protect: inactive:', 'replace: protect: inactive:']) {
      const ast = parse(`${mark} system { host-name retired; } protect: snmp { location live; }`);
      expect(outline(ast)).toEqual(['snmp', '  location live']);
    }
  });

  test('a deactivated JunOS block does not unbalance braces', () => {
    const ast = parse(`system {
    inactive: syslog {
        file messages {
            any any;
        }
    }
    host-name r1;
}
interfaces;`);
    // The inactive block is ignored, like inactive statements
    expect(outline(ast)).toEqual(['system', '  host-name r1', 'interfaces']);
  });
});

describe('Brace hierarchy: unbalanced braces', () => {
  test('an unclosed brace is reported', () => {
    const parser = new SchemaAwareParser({ vendor: JuniperJunOSSchema });
    parser.parse('system {\n    host-name r1;\n');
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNBALANCED_BRACES', [0]],
    ]);
  });

  test('a brace that closes nothing is reported', () => {
    const parser = new SchemaAwareParser({ vendor: JuniperJunOSSchema });
    const ast = parser.parse('system {\n    host-name r1;\n}\n}\ninterfaces;');
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNBALANCED_BRACES', [3]],
    ]);
    expect(outline(ast)).toEqual(['system', '  host-name r1', 'interfaces']);
  });

  test('balanced configurations have no warnings', () => {
    const parser = new SchemaAwareParser({ vendor: JuniperJunOSSchema });
    parser.parse('system { host-name r1; login { message "a { b"; } }');
    expect(parser.getWarnings()).toEqual([]);
  });
});

describe('Brace hierarchy: incremental parsing', () => {
  const v1 = `system {
    host-name r1;
}
interfaces {
    ge-0/0/0 {
        description "a";
    }
}
protocols {
    ospf;
}`;

  const editCases: Array<[string, string]> = [
    [
      'header line rewritten as a one-line block',
      v1.replace('interfaces {', 'interfaces { ge-0/0/9 { description "x { y }"; } }\ninterfaces {'),
    ],
    [
      'statement rewritten with a quoted brace',
      v1.replace('description "a";', 'description "a { b";'),
    ],
    [
      'compact nested block on a top-level line',
      v1.replace('system {', 'system { syslog { file messages { any any; } }'),
    ],
    [
      'edit that leaves a brace unclosed',
      v1.replace('interfaces {', 'interfaces { {'),
    ],
    [
      'edit that closes a block early',
      v1.replace('interfaces {', 'interfaces { }'),
    ],
  ];

  for (const [name, v2] of editCases) {
    test(`${name}: incremental result equals a full parse`, () => {
      const incremental = new IncrementalParser({ vendor: JuniperJunOSSchema });
      incremental.parse('doc', v1, 1);
      const updated = incremental.parse('doc', v2, 2);
      expect(updated).toEqual(parse(v2));
    });
  }
});
