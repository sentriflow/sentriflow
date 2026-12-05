// packages/core/test/fortinet-telnet-access.test.ts
// hasTelnetAccess and getTelnetAccessSettings: every management-access list of
// a FortiGate interface, read in statement order.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { FortinetFortiGateSchema } from '../src/parser/vendors';
import { getEditEntries, getTelnetAccessSettings, hasTelnetAccess } from '../src/helpers/fortinet';

/** The first interface of a `config system interface` whose body is `body`. */
const iface = (body: string) => {
  const ast = new SchemaAwareParser({ vendor: FortinetFortiGateSchema }).parse(
    `config system interface\n    edit "port1"\n${body}    next\nend\n`
  );
  const entry = getEditEntries(ast.find((n) => n.id === 'config system interface')!)[0];
  if (!entry) throw new Error('no interface entry');
  return entry;
};

describe('getTelnetAccessSettings / hasTelnetAccess', () => {
  const cases: Array<[string, string, string[]]> = [
    ['no access list', '        set vdom "root"\n', []],
    ['allowaccess without telnet', '        set allowaccess ping https ssh\n', []],
    ['allowaccess with telnet', '        set allowaccess ping telnet\n', ['allowaccess']],
    ['upper case and quotes', '        set allowaccess PING "TELNET"\n', ['allowaccess']],
    ['comma list, telnet first', '        set allowaccess telnet, ping\n', ['allowaccess']],
    ['the telnets token is not telnet', '        set allowaccess telnets\n', []],
    ['append adds', '        set allowaccess ping\n        append allowaccess telnet\n', ['allowaccess']],
    ['select replaces', '        set allowaccess ping\n        select allowaccess telnet\n', ['allowaccess']],
    ['select replaces away', '        set allowaccess ping telnet\n        select allowaccess ping\n', []],
    ['unselect removes', '        set allowaccess ping telnet\n        unselect allowaccess telnet\n', []],
    ['unset empties', '        set allowaccess ping telnet\n        unset allowaccess\n', []],
    ['unset then append', '        set allowaccess ping\n        unset allowaccess\n        append allowaccess telnet\n', ['allowaccess']],
    ['a later set replaces', '        set allowaccess ping telnet\n        set allowaccess ping\n', []],
    ['the verb and key are case-insensitive', '        SET ALLOWACCESS telnet\n', ['allowaccess']],
    ['ip6-allowaccess', '        set allowaccess ping\n        config ipv6\n            set ip6-allowaccess ping telnet\n        end\n', ['ip6-allowaccess']],
    ['ip6-allowaccess unset', '        config ipv6\n            set ip6-allowaccess telnet\n            unset ip6-allowaccess\n        end\n', []],
    [
      'both families',
      '        set allowaccess telnet\n        config ipv6\n            set ip6-allowaccess telnet\n        end\n',
      ['allowaccess', 'ip6-allowaccess'],
    ],
    [
      'second secondary address',
      '        config secondaryip\n            edit 1\n                set ip 192.0.2.9 255.255.255.0\n                set allowaccess ping\n            next\n            edit 2\n                set ip 192.0.2.10 255.255.255.0\n                set allowaccess ping telnet\n            next\n        end\n',
      ['secondaryip allowaccess'],
    ],
  ];
  for (const [name, body, settings] of cases) {
    test(name, () => {
      const entry = iface(body);
      expect(getTelnetAccessSettings(entry)).toEqual(settings);
      expect(hasTelnetAccess(entry)).toBe(settings.length > 0);
    });
  }
});
