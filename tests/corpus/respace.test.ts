// Respacing (scripts/corpus/respace.ts): the spacing between the words of each line changes, nothing else.

import { describe, expect, test } from 'bun:test';
import { RESPACE_MODES, isRespaceMode, respace } from '../../scripts/corpus/respace';

describe('respace', () => {
  test('respace keeps quoted strings, indentation and line count', () => {
    const line = ' description "a b"  x';
    expect(respace(line, 'double')).toBe(' description  "a b"  x');
    expect(respace(line, 'tab')).toBe(' description\t"a b"  x');
    for (const mode of RESPACE_MODES) {
      const out = respace(line, mode);
      expect(out.startsWith(' description')).toBe(true);
      expect(out).toContain('"a b"');
      expect(out.endsWith('"a b"  x')).toBe(true);
    }

    const text = 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n\n  shutdown\n';
    for (const mode of RESPACE_MODES) {
      const out = respace(text, mode);
      const lines = out.split('\n');
      expect(lines.length).toBe(text.split('\n').length);
      expect(lines.map((l) => l.length - l.trimStart().length)).toEqual(text.split('\n').map((l) => l.length - l.trimStart().length));
      expect(out.replace(/\s+/g, ' ')).toBe(text.replace(/\s+/g, ' '));
    }
    // double: two spaces between every pair of words outside a quote
    expect(respace(text, 'double')).toBe('interface  GigabitEthernet0/1\n ip  address  192.0.2.1  255.255.255.0\n\n  shutdown\n');
    expect(respace(text, 'tab')).toBe('interface\tGigabitEthernet0/1\n ip\taddress\t192.0.2.1\t255.255.255.0\n\n  shutdown\n');
  });

  test('mixed with one seed gives the same text twice, and uses both separators', () => {
    const text = Array.from({ length: 20 }, (_, i) => `set system name-server 192.0.2.${i} routing-instance mgmt`).join('\n');
    const once = respace(text, 'mixed');
    expect(respace(text, 'mixed')).toBe(once);
    expect(respace(text, 'mixed', 7)).toBe(respace(text, 'mixed', 7));
    expect(once).toContain('\t');
    expect(once).toContain('  ');
    expect(once).not.toMatch(/\S \S/);
  });

  test('a quote opens as in the parser: either quote character, unclosed to the end of the line', () => {
    expect(respace("description 'it s a b\nhostname r1", 'double')).toBe("description  'it s a b\nhostname  r1");
    // a quote right after a letter or digit is a character of its word, as in the parser
    expect(respace("description it's a b\nrack 19\" x", 'double')).toBe("description  it's  a  b\nrack  19\"  x");
    expect(respace('name "a b" c "d e', 'double')).toBe('name  "a b"  c  "d e');
    expect(respace('a""b c', 'tab')).toBe('a""b\tc');
  });

  test('keeps runs that are not one space, line ends and blank lines', () => {
    expect(respace('a  b\tc d\r\n\r\n e f \r', 'double')).toBe('a  b\tc  d\r\n\r\n e  f \r');
    expect(respace('', 'mixed')).toBe('');
  });

  test('isRespaceMode', () => {
    expect(RESPACE_MODES.every(isRespaceMode)).toBe(true);
    expect(isRespaceMode('triple')).toBe(false);
  });
});
