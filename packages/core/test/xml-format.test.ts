// packages/core/test/xml-format.test.ts
//
// PAN-OS XML configuration support. The XML export is converted
// into the hierarchy the brace display (`show config running`) produces, so
// rules see the same nodes whichever format a configuration is exported in.

import { describe, it, expect } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  ConfigDocument,
  SchemaAwareParser,
  IncrementalParser,
  getVendor,
  detectVendor,
  detectVendorWithConfidence,
  MAX_NESTING_DEPTH,
} from '../src';
import type { ConfigNode } from '../src/types/ConfigNode';
import { xmlPasswordBodyRangesOf } from '../src/engine/document';
import * as parserInternals from '../src/parser/SchemaAwareParser';
import { decodeXmlEntities, looksLikeXml, parseXml, type XmlElement } from '../src/parser/xmlFormat';
import { compareAstStructure } from './helpers/ast-compare';
import { PALOALTO_PANOS_XML_FIXTURE_PAIRS } from './helpers/fixture-pairs';

const PACKAGES_CORE = join(__dirname, '..');

function parser(): SchemaAwareParser {
  return new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
}

function parse(text: string): ConfigNode[] {
  return parser().parse(text);
}

/** `id` of each node, indented by depth (virtual roots skipped). */
function outline(nodes: ConfigNode[], depth = 0): string[] {
  return nodes.flatMap((node) =>
    node.type === 'virtual_root'
      ? outline(node.children, depth)
      : [`${'  '.repeat(depth)}${node.id}`, ...outline(node.children, depth + 1)]
  );
}

function find(nodes: ConfigNode[], id: string): ConfigNode | undefined {
  for (const node of nodes) {
    if (node.id === id) return node;
    const found = find(node.children, id);
    if (found) return found;
  }
  return undefined;
}

/** Index of the first line of `text` containing `needle`. */
function lineOf(text: string, needle: string): number {
  return text.split('\n').findIndex((line) => line.includes(needle));
}

function maxDepth(nodes: ConfigNode[]): number {
  let depth = 0;
  const stack: Array<[ConfigNode, number]> = nodes.map((n) => [n, 1]);
  while (stack.length > 0) {
    const [node, d] = stack.pop()!;
    depth = Math.max(depth, d);
    for (const child of node.children) stack.push([child, d + 1]);
  }
  return depth;
}

// `show config running` brace display of RUNNING_CONFIG_XML below
const RUNNING_CONFIG_BRACE = `config {
  mgt-config {
    users {
      admin {
        phash $5$abcdefgh$0123456789;
        permissions {
          role-based {
            superuser yes;
          }
        }
      }
    }
  }
  shared {
    application;
    address {
      "web servers" {
        ip-netmask 10.0.1.0/24;
        description "Web tier";
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname fw1;
          login-banner "Authorized access only";
          permitted-ip {
            10.0.0.0/8;
          }
        }
      }
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip {
                  192.0.2.1/24;
                }
              }
            }
          }
        }
        virtual-router {
          default {
            interface [ ethernet1/1 ethernet1/2 ];
          }
        }
      }
      vsys {
        vsys1 {
          zone {
            trust {
              network {
                layer3 ethernet1/2;
              }
            }
          }
          rulebase {
            security {
              rules {
                "allow web" {
                  from trust;
                  to [ dmz untrust ];
                  application [ ssl web-browsing ];
                  action allow;
                  disabled no;
                }
              }
            }
          }
        }
      }
    }
  }
}
`;

const RUNNING_CONFIG_XML = `<?xml version="1.0"?>
<config version="11.1.0" urldb="paloaltonetworks" detail-version="11.1.2">
  <mgt-config>
    <users>
      <entry name="admin">
        <phash>$5$abcdefgh$0123456789</phash>
        <permissions>
          <role-based>
            <superuser>yes</superuser>
          </role-based>
        </permissions>
      </entry>
    </users>
  </mgt-config>
  <shared>
    <application/>
    <address>
      <entry name="web servers">
        <ip-netmask>10.0.1.0/24</ip-netmask>
        <description>Web tier</description>
      </entry>
    </address>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>fw1</hostname>
          <login-banner>Authorized access only</login-banner>
          <permitted-ip>
            <entry name="10.0.0.0/8"/>
          </permitted-ip>
        </system>
      </deviceconfig>
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3>
                <ip>
                  <entry name="192.0.2.1/24"/>
                </ip>
              </layer3>
            </entry>
          </ethernet>
        </interface>
        <virtual-router>
          <entry name="default">
            <interface>
              <member>ethernet1/1</member>
              <member>ethernet1/2</member>
            </interface>
          </entry>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <zone>
            <entry name="trust">
              <network>
                <layer3>
                  <member>ethernet1/2</member>
                </layer3>
              </network>
            </entry>
          </zone>
          <rulebase>
            <security>
              <rules>
                <entry name="allow web" uuid="9b1d2c3e-4f50-4a61-8b72-c3d4e5f60718">
                  <from>
                    <member>trust</member>
                  </from>
                  <to>
                    <member>dmz</member>
                    <member>untrust</member>
                  </to>
                  <application>
                    <member>ssl</member>
                    <member>web-browsing</member>
                  </application>
                  <action>allow</action>
                  <disabled>no</disabled>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
`;

describe('PAN-OS XML: same hierarchy as the brace display', () => {
  it('parses an XML export into the tree the brace display gives', () => {
    const p = parser();
    const xmlAst = p.parse(RUNNING_CONFIG_XML);
    expect(p.getInputFormat()).toBe('xml');
    expect(p.getWarnings()).toEqual([]);

    const braceParser = parser();
    const braceAst = braceParser.parse(RUNNING_CONFIG_BRACE);
    expect(braceParser.getInputFormat()).toBe('brace');

    const comparison = compareAstStructure(braceAst, xmlAst);
    expect(comparison.differences).toEqual([]);
    expect(outline(xmlAst)).toEqual(outline(braceAst));
  });

  it('maps entries, member lists, text and empty elements as the brace display does', () => {
    const ast = parse(RUNNING_CONFIG_XML);
    const lines = outline(ast);
    expect(lines).toContain('                "allow web"'); // <entry name="allow web">
    expect(lines).toContain('                  from trust'); // one <member>
    expect(lines).toContain('                  to [ dmz untrust ]'); // several <member>s
    expect(lines).toContain('                  action allow'); // text element
    expect(lines).toContain('    application'); // empty element
    expect(lines).toContain('            10.0.0.0/8'); // empty <entry name>

    const rule = find(ast, '"allow web"');
    expect(rule?.type).toBe('section');
    expect(rule?.params).toEqual(['allow web']);
    // Attributes other than the entry name (uuid) are not shown
    expect(outline(ast).join('\n')).not.toContain('uuid');
    expect(find(ast, 'to [ dmz untrust ]')?.type).toBe('command');
  });

  it('gives each node the line of its XML element', () => {
    const ast = parse(RUNNING_CONFIG_XML);
    const xmlLines = RUNNING_CONFIG_XML.split('\n');
    const check = (nodes: ConfigNode[]): void => {
      for (const node of nodes) {
        if (node.type !== 'virtual_root') {
          const line = xmlLines[node.loc.startLine] ?? '';
          expect(node.rawText).toBe(line);
          expect(line.trimStart().startsWith('<')).toBe(true);
          expect(node.loc.endLine).toBe(node.loc.startLine);
        }
        check(node.children);
      }
    };
    check(ast);

    expect(find(ast, 'hostname fw1')?.loc.startLine).toBe(lineOf(RUNNING_CONFIG_XML, '<hostname>'));
    expect(find(ast, '"allow web"')?.loc.startLine).toBe(lineOf(RUNNING_CONFIG_XML, '"allow web"'));
    expect(find(ast, 'to [ dmz untrust ]')?.loc.startLine).toBe(lineOf(RUNNING_CONFIG_XML, '<to>'));
  });

  it('offsets line numbers by startLine and keeps CRLF line numbering', () => {
    const xml = '<config>\r\n  <deviceconfig>\r\n    <system>\r\n      <hostname>fw1</hostname>\r\n';
    const closed = `${xml}    </system>\r\n  </deviceconfig>\r\n</config>\r\n`;
    const p = new SchemaAwareParser({ vendor: getVendor('paloalto-panos'), startLine: 100 });
    const ast = p.parse(closed);
    expect(find(ast, 'hostname fw1')?.loc.startLine).toBe(103);
  });

  it('unwraps an XML API <response><result>', () => {
    const xml =
      '<response status="success"><result total-count="1" count="1">\n' +
      '  <deviceconfig><system><hostname>fw1</hostname></system></deviceconfig>\n' +
      '</result></response>\n';
    expect(outline(parse(xml))).toEqual(['deviceconfig', '  system', '    hostname fw1']);
  });

  it('quotes names and values the way the brace display does', () => {
    const xml = [
      '<address>',
      '  <entry name="db server"><description>say "hi"</description></entry>',
      '  <entry name="a;b"><fqdn>x.example.com</fqdn></entry>',
      '  <entry name="empty"><description></description></entry>',
      '</address>',
    ].join('\n');
    expect(outline(parse(xml))).toEqual([
      'address',
      '  "db server"',
      `    description 'say "hi"'`,
      '  "a;b"',
      '    fqdn x.example.com',
      '  empty',
      '    description',
    ]);
  });

  it('joins multi-line text (certificates, keys) into one statement', () => {
    const xml = '<certificate><entry name="ca"><common-name>CA</common-name>' +
      '<public-key>-----BEGIN CERTIFICATE-----\nMIIB\nAAAA\n-----END CERTIFICATE-----</public-key>' +
      '</entry></certificate>';
    const node = find(parse(xml), 'public-key "-----BEGIN CERTIFICATE----- MIIB AAAA -----END CERTIFICATE-----"');
    expect(node).toBeDefined();
  });
});

describe('PAN-OS XML: bounded raw body capture', () => {
  const collect = (source: string) => {
    const bodies: { owner: XmlElement; kind: 'text' | 'cdata'; start: number; end: number }[] = [];
    const doc = parseXml(source, undefined, {
      select: (name, parent) => name === 'password' && parent === 'config',
      add: (owner, kind, start, end) => bodies.push({ owner, kind, start, end }),
    });
    return { doc, bodies };
  };

  it('captures the raw UTF-16 intervals of selected plain and CDATA leaves', () => {
    for (const eol of ['\n', '\r\n']) {
      const plain = ['plain&amp;&#x1f642;', 'continued'].join(eol);
      const cdata = ['literal <password /> &amp;', 'last'].join(eol);
      const source = [
        '\uFEFF<config note="\u{1f642}>">',
        `<password label="left>right">${plain}</password \t>`,
        '<description>ordinary &amp; text</description>',
        `<password><![CDATA[${cdata}]]></password>`,
        '<group><password>same name outside the selected parent</password></group>',
        '</config>',
      ].join(eol);
      const { doc, bodies } = collect(source);
      const children = doc.roots[0]?.children;
      expect(doc).toEqual(parseXml(source));
      expect(doc.problems).toEqual([]);
      expect(bodies.map(({ kind, start, end }) => ({ kind, start, end }))).toEqual([
        { kind: 'text', start: source.indexOf(plain), end: source.indexOf(plain) + plain.length },
        { kind: 'cdata', start: source.indexOf(cdata), end: source.indexOf(cdata) + cdata.length },
      ]);
      expect(bodies[0]?.owner).toBe(children?.[0]);
      expect(bodies[1]?.owner).toBe(children?.[2]);
      expect(children?.[0]?.attributes.get('label')).toBe('left>right');
      expect(children?.[0]?.text).toBe(`plain&\u{1f642}${eol}continued`);
      expect(children?.[1]?.text).toBe('ordinary & text');
      expect(children?.[2]?.text).toBe(cdata);
      expect(bodies.map(({ start, end }) => source.slice(start, end))).toEqual([plain, cdata]);
    }
  });

  it('admits only a contiguous body and its exact own end tag', () => {
    for (const inside of [
      '<!-- <password>comment text</password> -->',
      '<?sample <password>instruction text</password>?>',
      '<description><![CDATA[<password>literal markup</password>]]></description>',
      '<password before="a>b"/>',
      '<password>one<!-- note -->two</password>',
      '<password>one<?sample todo?>two</password>',
      '<password>one<child/>two</password>',
      '<password>one<![CDATA[two]]></password>',
      '<password><![CDATA[one]]>two</password>',
      '<password><![CDATA[one]]><![CDATA[two]]></password>',
      '<password><![CDATA[one]]><!-- note --></password>',
      '<password><![CDATA[one]]></ password>',
      '<password>one</password\u00a0>',
      '<password bad=unquoted>one</password>',
      '<password>one</another>',
      '<password><![CDATA[not closed</password>',
      '<password>one',
    ]) {
      const source = '<config>' + inside + '</config>';
      const { doc, bodies } = collect(source);
      expect(bodies, inside).toEqual([]);
      expect(doc, inside).toEqual(parseXml(source));
    }
  });

  it('keeps the existing single-line banner capture independent', () => {
    const source = '<config>\n<motd-and-banner><message>Authorized use</message></motd-and-banner>' +
      '<password><![CDATA[example first\nexample second]]></password></config>';
    const banners: number[][] = [];
    const bodies: string[] = [];
    const doc = parseXml(source, {
      parent: 'motd-and-banner',
      elements: new Set(['message']),
      add: (line, start, end) => banners.push([line, start, end]),
    }, {
      select: (name) => name === 'password',
      add: (_owner, _kind, start, end) => bodies.push(source.slice(start, end)),
    });
    expect(doc).toEqual(parseXml(source));
    expect(banners).toEqual([[1, 26, 40]]);
    expect(bodies).toEqual(['example first\nexample second']);
  });
});

describe('PAN-OS XML: password body source transport', () => {
  const vendor = getVendor('paloalto-panos');
  const read = xmlPasswordBodyRangesOf;

  it('binds the exact plain and CDATA ranges to the ordinary document at its parser start line', () => {
    for (const eol of ['\n', '\r\n']) {
      for (const kind of ['text', 'cdata'] as const) {
        const body = ['example first&amp;', 'example second'].join(eol);
        const wrapped = kind === 'cdata' ? `<![CDATA[${body}]]>` : body;
        const source = ['\uFEFF<config mark="\u{1f642}">', `<password>${wrapped}</password>`, '</config>'].join(eol);
        const startLine = 100;
        const parser = new SchemaAwareParser({ vendor, startLine });
        const roots = parser.parse(source);
        const nodeOnly = ConfigDocument.of(roots);
        expect(read(nodeOnly)).toBeUndefined();

        const doc = ConfigDocument.from({ roots, text: source, vendor, startLine, inputFormat: parser.getInputFormat() });
        const start = source.indexOf(body);
        const ranges = read(doc);
        expect(ranges).toEqual([{ kind, start, end: start + body.length }]);
        expect(ranges?.map(({ start, end }) => source.slice(start, end))).toEqual([body]);
        expect(Object.isFrozen(ranges)).toBe(true);
        expect(ranges?.every(Object.isFrozen)).toBe(true);
        expect(read(doc)).toBe(ranges);
        expect(doc).toBe(nodeOnly);
        expect(doc.roots).toBe(roots);
        expect(doc.inputFormat).toBe('xml');
        expect(parser.getWarnings()).toEqual([]);
        const value = kind === 'cdata' ? 'example first&amp; example second' : 'example first& example second';
        expect(find(doc.roots, `password "${value}"`)?.loc.startLine).toBe(startLine + 1);

        expect(read(ConfigDocument.from({ roots: [...roots], text: source, startLine }))).toBeUndefined();
        const other = source.replace('example first', 'example other');
        expect(read(ConfigDocument.from({ roots: parser.parse(source), text: other, startLine }))).toBeUndefined();
        expect(read(ConfigDocument.from({ roots: parser.parse(source), text: source, startLine: 0 }))).toBeUndefined();
        expect(read(doc)).toBe(ranges);
      }
    }
  });

  it('keeps a stale incremental read paired with its cached text and returns fresh ranges after an edit', () => {
    const original = '<config>\r\n<password><![CDATA[example first\r\nexample second]]></password>\r\n</config>\r\n';
    const edited = original.replace('example second', 'example longer second');
    const incremental = new IncrementalParser({ vendor });
    const first = incremental.parseDocument('doc', original, 1);
    const currentRoots = incremental.parse('doc', edited, 2);
    expect(incremental.getLastStats()?.fullParseReason).toBe('xml_format');
    expect(currentRoots).not.toBe(first.roots);
    // The stale request creates the document for the new roots before any current-version request.
    const stale = incremental.parseDocument('doc', original, 1);
    const current = incremental.parseDocument('doc', edited, 2);
    expect(current.roots).toBe(currentRoots);
    expect(stale).toBe(current);
    expect(stale.text).toBe(edited);
    const fresh = new SchemaAwareParser({ vendor });
    expect(read(ConfigDocument.from({ roots: fresh.parse(edited), text: original }))).toBeUndefined();
    expect(read(ConfigDocument.from({ roots: fresh.parse(original), text: edited }))).toBeUndefined();
    const firstRanges = read(first);
    const currentRanges = read(current);
    expect(firstRanges?.map(({ start, end }) => original.slice(start, end))).toEqual(['example first\r\nexample second']);
    expect(currentRanges?.map(({ start, end }) => edited.slice(start, end))).toEqual(['example first\r\nexample longer second']);
    expect(read(stale)).toBe(currentRanges);
  });

  it('limits transport to the selected multiline leaf and preserves the banner collection route', () => {
    const source = '<config>\n<motd-and-banner><message>Authorized use</message></motd-and-banner>\n' +
      '<group><password>ordinary first\nordinary second</password></group>\n' +
      '<description>ordinary first\nordinary second</description>\n' +
      '<password>ordinary single line</password>\n' +
      '<password>example first\nexample second</password>\n</config>';
    const parser = new SchemaAwareParser({ vendor });
    const banners: number[][] = [];
    const roots = parserInternals.parseWithXmlTextCapture(parser, source, {
      parent: 'motd-and-banner',
      elements: new Set(['message']),
      add: (line, start, end) => banners.push([line, start, end]),
    });
    expect(banners).toEqual([[1, 26, 40]]);
    expect(roots).toEqual(parse(source));
    expect(parser.getWarnings()).toEqual([]);
    const body = 'example first\nexample second';
    const start = source.indexOf(body);
    expect(read(ConfigDocument.from({ roots, text: source }))).toEqual([{ kind: 'text', start, end: start + body.length }]);

    const unselected = source.replace(body, 'ordinary single line');
    expect(read(ConfigDocument.from({ roots: parse(unselected), text: unselected }))).toBeUndefined();
    const mixed = source.replace(body, 'example first<!-- ordinary -->\nexample second');
    expect(read(ConfigDocument.from({ roots: parse(mixed), text: mixed }))).toBeUndefined();
    const nonXml = 'set deviceconfig system hostname example';
    expect(read(ConfigDocument.from({ roots: parse(nonXml), text: nonXml }))).toBeUndefined();
  });
});

describe('PAN-OS XML: parser safety', () => {
  it('decodes predefined entities and character references only', () => {
    expect(decodeXmlEntities('a &lt;b&gt; &amp; &quot;c&quot; &apos;d&apos;')).toBe(`a <b> & "c" 'd'`);
    expect(decodeXmlEntities('&#65;&#x42;')).toBe('AB');
    expect(decodeXmlEntities('&xxe; &#0; &#xD800; &#x110000;')).toBe('&xxe; &#0; &#xD800; &#x110000;');
  });

  it('never expands DTD entities (no XXE, no entity expansion)', () => {
    const xml = [
      '<?xml version="1.0"?>',
      '<!DOCTYPE config [',
      '  <!ENTITY xxe SYSTEM "file:///etc/passwd">',
      '  <!ENTITY lol "lol">',
      '  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">',
      ']>',
      '<config><deviceconfig><system>',
      '  <hostname>&xxe;</hostname>',
      '  <login-banner>&lol2;</login-banner>',
      '</system></deviceconfig></config>',
    ].join('\n');
    const p = parser();
    const ast = p.parse(xml);
    expect(find(ast, 'hostname "&xxe;"')).toBeDefined();
    expect(find(ast, 'login-banner "&lol2;"')).toBeDefined();
    expect(p.getWarnings().map((w) => w.code)).toEqual(['XML_DTD_IGNORED']);
    expect(p.getWarnings()[0]?.lines).toEqual([1]);
  });

  it('keeps CDATA content verbatim', () => {
    const ast = parse('<config><login-banner><![CDATA[<b>Authorized</b> & logged]]></login-banner></config>');
    expect(find(ast, 'login-banner "<b>Authorized</b> & logged"')).toBeDefined();
  });

  it('ignores comments and processing instructions', () => {
    const xml = '<?xml version="1.0"?>\n<!-- <rulebase/> -->\n<config><?pi x?><zone/></config>\n';
    expect(outline(parse(xml))).toEqual(['config', '  zone']);
  });

  it('bounds nesting depth without recursion limits', () => {
    const depth = 20_000;
    const xml = '<config>' + '<a>'.repeat(depth) + '<leaf>x</leaf>' + '</a>'.repeat(depth) + '</config>';
    const p = parser();
    const ast = p.parse(xml);
    expect(p.getWarnings()).toEqual([]);
    expect(maxDepth(ast)).toBeLessThanOrEqual(MAX_NESTING_DEPTH + 1);
    expect(find(ast, 'leaf x')).toBeDefined();
  });

  it('recovers from malformed XML and reports it', () => {
    const xml = [
      '<config>',
      '  <deviceconfig>',
      '    <system>',
      '      <hostname>fw1</hostname>',
      '    </deviceconfig>',
      '  <rulebase>',
      '    <security>',
    ].join('\n');
    const p = parser();
    const ast = p.parse(xml);
    expect(find(ast, 'hostname fw1')).toBeDefined();
    expect(find(ast, 'rulebase')).toBeDefined();
    const warnings = p.getWarnings();
    expect(warnings.map((w) => w.code)).toEqual(['XML_MALFORMED']);
    expect(warnings[0]?.lines).toEqual([4, 0]);
  });

  it('reports an unterminated comment and stray text', () => {
    const p = parser();
    p.parse('<config><zone/></config>\ntrailing text\n<!-- never closed');
    expect(p.getWarnings().map((w) => w.code)).toEqual(['XML_MALFORMED']);
    expect(p.getWarnings()[0]?.lines).toEqual([1, 2]);
  });

  it('handles attribute values with > and quotes, and bad attributes', () => {
    const doc = parseXml(`<a x='1>2' name="q'uote"><b c=d/><e/></a>`);
    const root = doc.roots[0];
    expect(root?.attributes.get('x')).toBe('1>2');
    expect(root?.attributes.get('name')).toBe("q'uote");
    expect(root?.children.map((c) => c.name)).toEqual(['b', 'e']);
    expect(doc.problems.map((p) => p.kind)).toEqual(['malformed']);
  });

  it('detects XML by its start: a declaration, a comment or markup inside the root', () => {
    expect(looksLikeXml('<?xml version="1.0"?><config/>')).toBe(true);
    expect(looksLikeXml('\uFEFF\n  <config>\n  <zone/>\n</config>')).toBe(true);
    expect(looksLikeXml('<!-- exported -->\n<config/>')).toBe(true);
    expect(looksLikeXml('<config version="10.1.0"/>')).toBe(true);
    expect(looksLikeXml('<config version="10.1.0">\n  <mgt-config>')).toBe(true);
    expect(looksLikeXml('deviceconfig {\n  system { hostname "<fw>"; }\n}')).toBe(false);
    expect(looksLikeXml('set deviceconfig system hostname fw1')).toBe(false);
    expect(looksLikeXml('< not a tag')).toBe(false);
  });

  it('does not take a CLI prompt or an HTML wrapper for XML', () => {
    expect(looksLikeXml('<HUAWEI>display current-configuration\n#\nsysname HUAWEI\n')).toBe(false);
    expect(looksLikeXml('<HUAWEI>\n<HUAWEI>display current-configuration\n#\nsysname HUAWEI\n')).toBe(false);
    expect(looksLikeXml('<Core-SW01>dis cur\n#\nsysname Core-SW01\n')).toBe(false);
    expect(looksLikeXml('<pre>\nhostname r1\n!\ninterface Gi0/1\n</pre>\n')).toBe(false);
  });

  it('parses a large export quickly', () => {
    const rules = Array.from(
      { length: 5000 },
      (_, i) =>
        `<entry name="r${i}"><from><member>trust</member></from><to><member>untrust</member></to>` +
        `<application><member>ssl</member><member>web-browsing</member></application><action>allow</action></entry>`
    ).join('\n');
    const xml = `<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><rulebase><security><rules>\n${rules}\n</rules></security></rulebase></entry></vsys></entry></devices></config>`;
    // The time check is in xml-format.timing.test.ts.
    const ast = parse(xml);
    expect(find(ast, 'r4999')?.loc.startLine).toBe(5000);
  });
});

describe('PAN-OS XML: hostile input is read in linear time', () => {
  // Each input took seconds or minutes when some step of the reader was
  // quadratic in its length. The time checks are in xml-format.timing.test.ts.
  const read = (text: string): { parser: SchemaAwareParser; ast: ConfigNode[] } => {
    const p = parser();
    return { parser: p, ast: p.parse(text) };
  };

  it('a run of `<` characters', () => {
    const { parser: p } = read('<config>' + '<'.repeat(200_000));
    expect(p.getWarnings().map((w) => w.code)).toContain('XML_MALFORMED');
  });

  it('`<` runs between tags are kept as text', () => {
    const doc = parseXml('<a><<<b/><c>x<< y</c></a>');
    const root = doc.roots[0];
    expect(root?.text).toBe('<<');
    expect(root?.children.map((c) => [c.name, c.text])).toEqual([
      ['b', ''],
      ['c', 'x<< y'],
    ]);
  });

  it('end tags that match no open element, over a deep stack', () => {
    const n = 50_000;
    const { parser: p } = read('<config>' + '<a>'.repeat(n) + '</x>'.repeat(n));
    expect(p.getWarnings().map((w) => w.code)).toEqual(['XML_MALFORMED']);
  });

  it('end tags still close the nearest matching element', () => {
    const doc = parseXml('<a><b><c></b><d/></a>');
    expect(doc.roots[0]?.children.map((c) => c.name)).toEqual(['b', 'd']);
    expect(doc.roots[0]?.children[0]?.children.map((c) => c.name)).toEqual(['c']);
    expect(doc.problems.map((p) => p.message)).toEqual(['end tag </b> closes unclosed <c>']);
  });

  it('a long whitespace run in a value', () => {
    const { ast } = read('<config><a>' + ' '.repeat(200_000) + 'x</a></config>');
    expect(find(ast, 'a x')).toBeDefined();
  });

  it('whitespace with line breaks in a value becomes one space, other whitespace is kept', () => {
    const ast = parse('<config><a>p \t\r\n \n q  r\n</a></config>');
    expect(find(ast, 'a "p q  r"')).toBeDefined();
  });
});

describe('PAN-OS XML: vendor detection', () => {
  for (const pair of PALOALTO_PANOS_XML_FIXTURE_PAIRS) {
    it(`${pair.name}: detected as PAN-OS`, () => {
      const text = readFileSync(join(PACKAGES_CORE, pair.xmlPath), 'utf-8');
      expect(detectVendor(text).id).toBe('paloalto-panos');
      expect(detectVendorWithConfidence(text).confidence).toBe('high');
    });
  }

  it('detects a running-config.xml, an XML API response and Panorama fragments', () => {
    expect(detectVendor(RUNNING_CONFIG_XML).id).toBe('paloalto-panos');
    expect(
      detectVendor('<response status="success"><result><config version="10.1.0" urldb="paloaltonetworks"/></result></response>').id
    ).toBe('paloalto-panos');
    expect(detectVendor('<device-group><entry name="dg1"/></device-group>').id).toBe('paloalto-panos');
    expect(detectVendor('<rulebase><security><rules/></security></rulebase>').id).toBe('paloalto-panos');
  });

  it('does not detect JunOS XML (or other XML) as any supported vendor', () => {
    const junos = [
      '<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">',
      '    <configuration junos:commit-seconds="1700000000">',
      '            <system>',
      '                <host-name>edge-01</host-name>',
      '                <services><ssh/></services>',
      '            </system>',
      '    </configuration>',
      '</rpc-reply>',
    ].join('\n');
    const junosResult = detectVendorWithConfidence(junos);
    expect(junosResult.vendor).toBeNull();
    expect(junosResult.reason).toContain('Juniper JunOS XML');

    const bare = '<configuration>\n  <system><host-name>r1</host-name></system>\n</configuration>';
    expect(detectVendorWithConfidence(bare).vendor).toBeNull();

    const other = '<?xml version="1.0"?>\n<data>\n<hostname>r1</hostname>\n<interface>eth0</interface>\n</data>';
    const otherResult = detectVendorWithConfidence(other);
    expect(otherResult.vendor).toBeNull();
    expect(otherResult.confidence).toBe('none');
  });

  it('parses XML only for vendors that support it', () => {
    const p = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    p.parse('<configuration><system><host-name>r1</host-name></system></configuration>');
    expect(p.getInputFormat()).toBe('brace');
  });
});

describe('PAN-OS XML: incremental parsing', () => {
  it('re-parses an edited XML document in full', () => {
    const incremental = new IncrementalParser({ vendor: getVendor('paloalto-panos') });
    incremental.parse('doc', RUNNING_CONFIG_XML, 1);
    const edited = RUNNING_CONFIG_XML.replace('<hostname>fw1</hostname>', '<hostname>fw2</hostname>');
    const ast = incremental.parse('doc', edited, 2);
    expect(incremental.getLastStats()?.fullParseReason).toBe('xml_format');
    expect(find(ast, 'hostname fw2')?.loc.startLine).toBe(lineOf(edited, '<hostname>'));
    expect(compareAstStructure(parse(edited), ast).differences).toEqual([]);
  });
});
