// packages/core/test/secret-running-values.test.ts
//
// A secret value that runs over several lines is hidden on every line it covers. Masking is security
// behaviour: a value quoted over lines, continued after a `\` that ends a line, or written as XML
// element text on a line of its own leaves the line that names it, so each later line of it is read as
// all part of that value, on every path a configuration line can leave by. The statement after the
// value's end is read on its own again.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, SchemaAwareParser, SecretIndex, getVendor, maskSecretText, maskSecretWords, sanitizeConfig, secretValueOffset } from '../src';
import { secretSpans } from '../src/engine/secrets/spans';
import { K1, K2, coreOutputs, expectHiddenEverywhere, lineContextsOf, parsedDocument, revealsIn } from './helpers/every-path';

const TAIL = 'example-tail-word';

const junos = (body: string, after = ''): string => `system {\n    radius-server {\n        192.0.2.1 {\n            ${body}\n        }\n    }\n${after}}`;

const JUNOS_QUOTED = junos(`secret "${K2}\n${K1}"; port 1812;`);
const JUNOS_MARKUP = junos(`secret "${K2}\n<b>x</b>"; secret "${K1}";`);
const SROS_COMMUNITY = `configure\n    system\n        security\n            snmp\n                community "${K2}\n${K1}" r version both\n            exit\n        exit\n    exit\nexit`;
const ROUTEROS_CONTINUED = `/user add name=u password=${K2}\\\n    ${K1} group=full`;
const PANOS_DOCUMENT = `<config>\n  <mgt-config>\n    <users>\n      <entry name="admin">\n        <phash>\n${K1}\n        </phash>\n      </entry>\n    </users>\n  </mgt-config>\n</config>`;
const PANOS_ENTRY = `<entry name="g"><authentication><pre-shared-key><key>\n${K1}\n</key></pre-shared-key></authentication></entry>`;

/** Whether each line of `text` is read as all part of another secret's value. */
const wholeLines = (vendor: string, text: string): boolean[] => [...lineContextsOf(parsedDocument(vendor, text)).values()].map((context) => context.whole === true);

describe('secret values that run over lines', () => {
  test('a value quoted over lines is masked on each of its lines', () => {
    expectHiddenEverywhere('juniper-junos', JUNOS_QUOTED, [K1, K2]);
    expectHiddenEverywhere('juniper-junos', JUNOS_MARKUP, [K1, K2]);
    expectHiddenEverywhere('nokia-sros', SROS_COMMUNITY, [K1, K2]);
    // the line that closes the value is whole, the lines around the value are not
    expect(wholeLines('juniper-junos', JUNOS_QUOTED)).toEqual([false, false, false, false, true, false, false, false]);
    expect(wholeLines('nokia-sros', SROS_COMMUNITY)).toEqual([false, false, false, false, false, true, false, false, false, false]);
  });

  test('a RouterOS value continued after a backslash is masked on the next line', () => {
    expectHiddenEverywhere('mikrotik-routeros', ROUTEROS_CONTINUED, [K1, K2]);
    expect(wholeLines('mikrotik-routeros', ROUTEROS_CONTINUED)).toEqual([false, true]);
    // each line that ends in a backslash carries the value on
    expectHiddenEverywhere('mikrotik-routeros', `/user add name=u password=${K2}\\\n    ${K1}\\\n    ${TAIL} group=full`, [K1, K2, TAIL]);
  });

  test('an XML element whose text stands on its own line is masked', () => {
    expectHiddenEverywhere('paloalto-panos', PANOS_DOCUMENT, [K1]);
    expectHiddenEverywhere('paloalto-panos', PANOS_ENTRY, [K1]);
    // the line of the text takes the element's context, though no statement starts on it
    const contexts = lineContextsOf(parsedDocument('paloalto-panos', PANOS_DOCUMENT));
    expect(contexts.get(5)).toEqual({ nested: true, whole: true });
    expect(contexts.get(6)).toEqual({});
  });

  test('proved PAN-OS password opener payloads mask on every direct line path', () => {
    const after = '<description>Example ordinary neighbor</description>';
    for (const [open, close, maskedClose] of [
      ['<password>', '</password>', '****<****>'],
      ['<password><![CDATA[', ']]></password>', '****]]><****>'],
    ] as const) {
      const text = `<config>\n${open}${K1}\nexample-z8w5r4k${close}\n${after}\n</config>\n`;
      const outputs = coreOutputs('paloalto-panos', text);
      for (const path of ['T', 'W', 'S', 'O', 'L'] as const) {
        expect(outputs[path].split('\n').slice(1, 4), path).toEqual([
          `${open}****`, path === 'O' ? '****' : maskedClose, after,
        ]);
      }
      const index = SecretIndex.of(parsedDocument('paloalto-panos', text));
      const context = index.lineContext(1);
      const spans = index.lineSpans(1);
      expect(context).toEqual({ nested: true });
      expect(Object.isFrozen(context)).toBe(true);
      expect(spans).toEqual([{ start: open.length, end: open.length + K1.length, kind: 'xml' }]);
      expect(Object.isFrozen(spans)).toBe(true);
      expect(spans.every(Object.isFrozen)).toBe(true);
      expect(revealsIn(outputs, [K1, 'example-z8w5r4k']).filter((hit) => !hit.startsWith('Z'))).toEqual([]);
    }
  });

  test('proved PAN-OS CDATA delimiters and XML attributes stay outside direct word masks', () => {
    for (const [open, body, close, maskedLine] of [
      ['<password><![CDATA[', 'CDATA', ']]></password>', '<password><![****[****'],
      [`<password label="${K1}">`, K1, '</password>', '<password label="****">****'],
    ] as const) {
      const text = `<config>\n${open}${body}\nexample-z8w5r4k${close}\n</config>`;
      const outputs = coreOutputs('paloalto-panos', text);
      expect(outputs.W.split('\n')[1]).toBe(`${open}****`);
      expect(outputs.L.split('\n')[1]).toBe(maskedLine);
    }
  });

  test('PAN-OS indexed line masks keep the word separators used by fingerprints', () => {
    for (const [open, close] of [
      ['<password>', '</password>'],
      ['<password><![CDATA[', ']]></password>'],
    ] as const) {
      const text = `<config>\n${open}example first\nexample second${close}\n</config>`;
      const outputs = coreOutputs('paloalto-panos', text);
      expect(outputs.W.split('\n')[1]).toBe(`${open}****`);
      expect(outputs.L.split('\n')[1]).toBe(`${open}**** ****`);
    }
  });

  test('a PAN-OS opener does not supply rule pieces to an ordinary sibling on its row', () => {
    const value = 'example ordinary neighbor';
    const description = `<description>${value}</description>`;
    const text = `<config>\n${description}<password>${value}\nexample second</password>\n</config>`;
    const outputs = coreOutputs('paloalto-panos', text);
    expect(outputs.W.split('\n')[1]).toBe(`${description}<password>****`);
    expect(outputs.L.split('\n')[1]).toBe('<description>**** **** ****</description><password>**** **** ****');
    expect(outputs.M).toContain(`description "${value}" [description|${value}]`);
    expect(outputs.N.split('\n')).toEqual(['config', `description "${value}"`, 'password ****']);
    expect(outputs.M).toContain('password "**** **** **** **** ****" [password|**** **** **** **** ****]');
  });

  test('PAN-OS opener ranges use raw columns and the matching source at a nonzero origin', () => {
    const vendor = getVendor('paloalto-panos');
    const parser = new SchemaAwareParser({ vendor, startLine: 100 });
    const open = '<password label="\u{1f642}">';
    const body = 'example&amp; first';
    const row = `${open}${body}`;
    const following = '<snmp-community-string>public</snmp-community-string>';
    const text = ['\uFEFF<config>', row, 'example second</password>', following, '</config>'].join('\r\n');
    const doc = ConfigDocument.from({ roots: parser.parse(text), text, vendor, inputFormat: parser.getInputFormat(), startLine: 100 });
    const index = SecretIndex.of(doc);
    const context = index.lineContext(101);
    const spans = [{ start: open.length, end: row.length, kind: 'xml' as const }];
    expect(secretSpans(row, context)).toEqual(spans);
    expect(index.lineSpans(101)).toEqual(spans);
    expect(secretValueOffset(row, context)).toBe(open.length);
    expect(maskSecretText(row, context)).toBe(`${open}****`);
    expect(maskSecretWords(row, context)).toBe(`${open}****`);
    expect(index.maskedLine(101)).toBe(`${open}****&amp; ****`);
    expect(index.maskedLine(103)).toBe(following);
    expect(secretSpans(row, { ...context })).toEqual([]);

    const substituted = text.replace('&amp;', '&lt;');
    const stale = ConfigDocument.from({ roots: parser.parse(text), text: substituted, vendor, inputFormat: 'xml', startLine: 100 });
    expect(SecretIndex.of(stale).lineSpans(101)).toEqual([]);
    const copied = ConfigDocument.from({ roots: [...doc.roots], text, vendor, inputFormat: 'xml', startLine: 100 });
    expect(SecretIndex.of(copied).lineSpans(101)).toEqual([]);
    const nodesOnly = ConfigDocument.of(parser.parse(text));
    expect(SecretIndex.of(nodesOnly).lineSpans(101)).toEqual([]);
  });

  test('a CRLF file masks as LF, and a bare-CR file as the one line the parser reads', () => {
    for (const [vendor, text] of [
      ['juniper-junos', JUNOS_QUOTED],
      ['mikrotik-routeros', ROUTEROS_CONTINUED],
    ] as const) {
      expect(revealsIn(coreOutputs(vendor, text.replaceAll('\n', '\r\n')), [K1, K2])).toEqual([]);
      const oneLine = text.replaceAll('\n', '\r');
      expect(parsedDocument(vendor, oneLine).lines()).toHaveLength(1);
      expect(revealsIn(coreOutputs(vendor, oneLine), [K1, K2])).toEqual([]);
    }
  });

  test('a value over three lines and one left open to the section end are masked', () => {
    const three = junos(`secret "${K2}\n${K1}\n${TAIL}"; port 1812;`);
    expectHiddenEverywhere('juniper-junos', three, [K1, K2, TAIL]);
    expect(wholeLines('juniper-junos', three)).toEqual([false, false, false, false, true, true, false, false, false]);

    // no closing quote: the value runs to the end of its section, and no further
    const open = junos(`secret "${K2}\n${K1}`, '    host-name example-r1;\n');
    const outputs = coreOutputs('juniper-junos', open);
    expect(revealsIn(outputs, [K1, K2])).toEqual([]);
    expect(outputs.W).toContain('example-r1');
    expect(outputs.M).toContain('example-r1');
    expect(wholeLines('juniper-junos', open)).toEqual([false, false, false, false, true, true, true, false, false]);
    expectHiddenEverywhere('juniper-junos', junos(`secret "${K2}\n${K1}`), [K1, K2]);
  });

  test('the statement after a closed value reads on its own', () => {
    const afterQuote = coreOutputs('juniper-junos', junos(`secret "${K2}\n${K1}"; port 1812;`, '    host-name example-r1;\n'));
    expect(revealsIn(afterQuote, [K1, K2])).toEqual([]);
    const afterBackslash = coreOutputs('mikrotik-routeros', `${ROUTEROS_CONTINUED}\n/system identity set name=example-r1`);
    expect(revealsIn(afterBackslash, [K1, K2])).toEqual([]);
    for (const outputs of [afterQuote, afterBackslash]) {
      expect(outputs.W).toContain('example-r1');
      expect(outputs.M).toContain('example-r1');
    }
  });

  test('a line that closes one value and opens another keeps the run going', () => {
    const third = 'example-third-word';
    const text = junos(`secret "${K2}\n${K1}"; secret "${third}\n${TAIL}"; port 1812;\n            timeout 5;`);
    const outputs = coreOutputs('juniper-junos', text);
    expect(revealsIn(outputs, [K1, K2, third, TAIL])).toEqual([]);
    expect(wholeLines('juniper-junos', text)).toEqual([false, false, false, false, true, true, false, false, false, false]);
    expect(outputs.W).toContain('timeout 5;');
  });

  test('past the end of its section a value takes only the top-level line that closes it', () => {
    // the parser takes the unindented closing line for a top-level statement: it is still part of the value
    const closed = `configure\n    system\n        security\n            password "${K2}\n${K1}"\n            exit\n        exit\n    log\n        exit\nexit`;
    expectHiddenEverywhere('nokia-sros', closed, [K1, K2]);
    expect(wholeLines('nokia-sros', closed)).toEqual([false, false, false, false, true, false, false, false, false, false]);
    // a top-level line that does not close the value ends the run: the section is the bound
    const middle = `configure\n    system\n        security\n            snmp\n                community "${K2}\nexample-r1\n${TAIL}" r version both\n            exit\n        exit\n    exit\nexit`;
    expect(wholeLines('nokia-sros', middle)).toEqual([false, false, false, false, false, false, false, false, false, false, false]);
    expect(revealsIn(coreOutputs('nokia-sros', middle), [K2])).toEqual([]);
  });

  test('a document built from nodes alone reads the lines of a running value from its statements', () => {
    const parsed = parsedDocument('juniper-junos', junos(`secret "${K2}\n${K1}"; port 1812;`, '    host-name example-r1;\n'));
    const doc = ConfigDocument.of(parsed.roots);
    const index = SecretIndex.of(doc);
    expect([3, 4, 5, 7].map((line) => index.lineContext(line).whole === true)).toEqual([false, true, false, false]);
    const [closing] = doc.statements().filter((node) => node.loc.startLine === 4);
    if (!closing) throw new Error('no statement starts on the line that closes the value');
    expect(closing.id).toContain(K1);
    expect(index.contextOf(closing).whole).toBe(true);
    expect(index.maskedId(closing)).not.toContain(K1);
  });

  test('no quoted run starts on a platform whose quotes stay on one line, or in set input', () => {
    const top = `enable secret "${K2}\nhostname example-r1\nip domain-name lab.example.net\ninterface GigabitEthernet0/1\n description uplink`;
    expect(wholeLines('cisco-ios', top)).toEqual([false, false, false, false, false]);
    const outputs = coreOutputs('cisco-ios', top);
    expect(revealsIn(outputs, [K2])).toEqual([]);
    expect(outputs.W).toContain('hostname example-r1\nip domain-name lab.example.net');
    const line = `line vty 0 4\n password "${K2}\n login\ninterface GigabitEthernet0/1\n description uplink`;
    expect(wholeLines('cisco-ios', line)).toEqual([false, false, false, false, false]);
    for (const vendor of ['arista-eos', 'cisco-nxos']) expect(wholeLines(vendor, `username u1 secret 0 ab"${K2}\nhostname example-r1`)).toEqual([false, false]);
    // each set line names its own path, and the parser joins a value quoted over lines there
    const set = `set system ntp authentication-key 2 value s"${K2}\nset system host-name example-r1\nset system ntp server 192.0.2.1`;
    expect(wholeLines('juniper-junos', set)).toEqual([false, false, false]);
    expect(coreOutputs('juniper-junos', set).W).toContain('set system host-name example-r1');
    const joined = `set system radius-server 192.0.2.1 secret "${K2}\n${K1}"\nset system host-name example-r1`;
    expectHiddenEverywhere('juniper-junos', joined, [K1, K2]);
    expect(wholeLines('juniper-junos', joined)).toEqual([false, true, false]);
    // a backslash that ends the line carries a value on every platform
    expect(wholeLines('cisco-ios', `username u password 0 ${K2}\\\n password 7 rw\nhostname example-r1`)).toEqual([false, true, false]);
  });

  test('a statement on a line of a running value keeps what its own section masks', () => {
    // an SNMP section below the open value: its community is masked as a community, whatever it is spelled like
    for (const community of ['simple', 'cipher', 'Zq7']) {
      const text = `system {\n    foo {\n        secret "${K2}\n        snmp {\n            community ${community};\n        }\n    }\n}`;
      const outputs = coreOutputs('juniper-junos', text);
      expect(revealsIn(outputs, [K2])).toEqual([]);
      for (const path of ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'] as const) expect([path, outputs[path].includes(`community ${community}`)]).toEqual([path, false]);
      expect(lineContextsOf(parsedDocument('juniper-junos', text)).get(4)).toEqual({ snmp: true, nested: true, whole: true });
    }
    // nested statements below a top-level one that carries its value on: a short password is still a password
    const below = [`username u password 0 ${K2}\\\n password 7 rw\nhostname example-r1`, `username u password 0 ab"${K2}\n password rw\n password 7 rw\nhostname r1`];
    for (const text of below) {
      const outputs = coreOutputs('cisco-ios', text);
      expect(revealsIn(outputs, [K2])).toEqual([]);
      for (const path of ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'] as const) {
        expect([path, outputs[path].includes('password 7 rw') || outputs[path].includes('password rw')]).toEqual([path, false]);
      }
    }
    // a statement on such a line takes the SNMP section of the statement that opened the value too
    const sros = lineContextsOf(parsedDocument('nokia-sros', SROS_COMMUNITY));
    expect(sros.get(5)).toEqual({ snmp: true, nested: true, whole: true });
  });

  test('quotes are counted: a quote inside a word counts as one', () => {
    // an odd count in a statement that ends in a secret: the rest of its section is read whole (fail closed)
    const odd = junos(`secret ab"${K2};\n            port 1812;`, '    host-name example-r1;\n');
    expect(wholeLines('juniper-junos', odd)).toEqual([false, false, false, false, true, true, true, false, false]);
    const outputs = coreOutputs('juniper-junos', odd);
    expect(revealsIn(outputs, [K2])).toEqual([]);
    expect(outputs.W).toContain('host-name example-r1');
    // an even count closes: an inch mark before an open quote reads as a closed value, and starts no run
    const even = junos(`secret 19" "${K2}\n            port 1812;`);
    expect(wholeLines('juniper-junos', even)).toEqual([false, false, false, false, false, false, false, false]);
    expect(revealsIn(coreOutputs('juniper-junos', even), [K2])).toEqual([]);
    // an inch mark on a line that ends in no secret starts none either
    expect(wholeLines('juniper-junos', junos(`description 19" secret ${K2} x;\n            port 1812;`))).toEqual([false, false, false, false, false, false, false, false]);
  });

  test("only a double quote opens a run: a value opened with ' reads line by line", () => {
    const text = junos(`secret '${K2}\nhost-name example-r1;`);
    expect(wholeLines('juniper-junos', text)).toEqual([false, false, false, false, false, false, false, false]);
    expect(revealsIn(coreOutputs('juniper-junos', text), [K2])).toEqual([]);
  });

  test('sanitising the sanitised text of a running value changes nothing', () => {
    const three = junos(`secret "${K2}\n${K1}\n${TAIL}"; port 1812;`);
    const continuedTwice = `/user add name=u password=${K2}\\\n    ${K1}\\\n    ${TAIL} group=full`;
    for (const [vendorId, text] of [
      ['juniper-junos', JUNOS_QUOTED],
      ['juniper-junos', JUNOS_MARKUP],
      ['juniper-junos', three],
      ['nokia-sros', SROS_COMMUNITY],
      ['mikrotik-routeros', ROUTEROS_CONTINUED],
      ['mikrotik-routeros', continuedTwice],
    ] as const) {
      for (const keepText of [false, true]) {
        const once = sanitizeConfig(text, { vendorId, keepText }).text;
        expect([vendorId, keepText, sanitizeConfig(once, { vendorId, keepText }).text]).toEqual([vendorId, keepText, once]);
        // the quote that closes the value and what ends its statement stay as written
        expect(once.split('"').length).toBe(text.split('"').length);
        expect(once.split(';').length).toBe(text.split(';').length);
      }
    }
    // the line that closes the value keeps its close; every word after it is replaced
    expect(sanitizeConfig(JUNOS_QUOTED, { vendorId: 'juniper-junos' }).text.split('\n')[4]).toBe('sfsecret-2"; sfsecret-3 sfsecret-4;');
    expect(sanitizeConfig(SROS_COMMUNITY, { vendorId: 'nokia-sros' }).text.split('\n')[5]).toMatch(/^sfsecret-\d+" sfcommunity-\d+ sfsecret-\d+ sfsecret-\d+$/);
  });

  test('a quoted value that is no secret, and one a statement closes itself, start no run', () => {
    // a description left open is text, not a secret: the lines after it read as they stand
    const text = junos(`description "${K2}\nhost-name example-r1;`);
    expect(wholeLines('juniper-junos', text)).toEqual([false, false, false, false, false, false, false, false]);
    expect(wholeLines('juniper-junos', junos(`secret "${K2}"; port 1812;\nhost-name example-r1;`))).toEqual([false, false, false, false, false, false, false, false]);
  });
});
