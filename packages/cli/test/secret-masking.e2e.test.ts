// packages/cli/test/secret-masking.e2e.test.ts
//
// Secret values never reach the CLI output (gecko#60, gecko#85):
// configurations whose secrets hold spaces, escaped quotes, a trailing option,
// a second secret keyword and unicode are scanned in every output format,
// passed results included, and no piece of a secret may appear. Some lines
// are read by rules that do not mask secrets themselves (CISCO-REF-002 on an
// undefined ACL, SNMP trap hosts): the engine masks them.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'secret-masking-'));

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

// Every secret below contains this marker; no 4-character piece of a secret
// (each holds one of Z, X, V, 8, K, J or a non-ASCII character) may be printed.
const SECRETS = ['ZqXVj8KwJ', 'ZqX Vj8KwJ', 'ZqX\\" Vj8KwJ', 'ZqXé中KwJ', 'ZqXV\\" start-time j8KwJ', 'ZqXV secret j8KwJ'];

const pieces = (secret: string): string[] => {
  const chars = [...secret];
  const out: string[] = [];
  for (let i = 0; i + 4 <= chars.length; i++) {
    const piece = chars.slice(i, i + 4).join('');
    if (/[ZXV8KJ]/.test(piece) || [...piece].some((c) => (c.codePointAt(0) ?? 0) > 0x7f)) out.push(piece);
  }
  return out;
};

/** One configuration per vendor; `{S}` is replaced by each secret in turn. */
const CONFIGS: Array<[vendor: string, template: string]> = [
  [
    'juniper-junos',
    'system {\n    radius-server {\n        10.1.1.2 {\n            secret "{S}";\n        }\n    }\n}\nprotocols {\n    bgp {\n        group G {\n            authentication-key "{S}";\n        }\n    }\n}\n',
  ],
  ['juniper-junos', 'set system tacplus-server 10.1.1.3 secret "{S}"\nset security ike policy P pre-shared-key ascii-text "{S}"\n'],
  [
    'nokia-sros',
    'configure\n    system\n        security\n            radius\n                server 4 address 10.1.1.4 secret "{S}"\n            exit\n        exit\n    exit\nexit\n',
  ],
  ['huawei-vrp', 'snmp-agent community read simple "{S}"\nbgp 100\n peer 10.1.1.1 password simple "{S}"\naaa\n local-user admin password simple "{S}"\n'],
  ['aruba-aosswitch', 'password manager user-name "plaintext" plaintext "{S}"\nradius-server host 10.0.0.20 key "{S}"\nkey-chain "kc" key 1 key-string "{S}"\n'],
  ['arista-eos', 'tacacs-server host 10.0.0.1 key 0 "{S}"\nusername admin secret 0 "{S}"\nsnmp-server community "{S}" ro\n'],
  ['cisco-nxos', 'radius-server host 10.1.1.1 key 3 "{S}"\ntacacs-server key 0 "{S}"\nusername admin password 0 "{S}" role network-admin\n'],
  ['cisco-ios', 'username admin secret 9 "{S}"\ntacacs-server key 0 "{S}"\nenable password "{S}"\nline vty 0 4\n password "{S}"\n'],
  [
    'cisco-ios',
    'snmp-server community "{S}" RO 99\nsnmp-server user U G v3 auth sha "{S}" priv aes 128 "{S}" access NOACL\nsnmp-server host 10.1.1.1 version 2c "{S}"\n',
  ],
  ['arista-eos', 'snmp-server host 10.1.1.1 version 2c "{S}"\naaa root secret "{S}"\n'],
  ['juniper-junos', 'snmp {\n    community "{S}" {\n        authorization read-only;\n    }\n}\n'],
  ['huawei-vrp', 'snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname "{S}" v2c\n'],
  ['mikrotik-routeros', '/snmp community\nadd addresses=::/0 name="{S}"\n'],
];

const FORMATS: string[][] = [['-f', 'json'], ['-f', 'sarif', '--include-passed'], ['-f', 'human', '--include-passed']];

describe('secret values never reach the CLI output', () => {
  CONFIGS.forEach(([vendor, template], n) => {
    test(`${vendor} #${n}: json, sarif and human output`, () => {
      const leaks: string[] = [];
      SECRETS.forEach((secret, s) => {
        const file = join(dir, `c${n}-${s}.cfg`);
        writeFileSync(file, template.replaceAll('{S}', secret));
        for (const format of FORMATS) {
          const p = Bun.spawnSync(['bun', entry, file, '-v', vendor, '--allow-external', ...format], { stdout: 'pipe', stderr: 'pipe' });
          const out = p.stdout.toString() + p.stderr.toString();
          expect(out).toContain(format[1] === 'json' ? '"ruleId"' : format[1] === 'sarif' ? '"results"' : 'problem');
          for (const piece of pieces(secret)) {
            if (out.includes(piece)) leaks.push(`${format.join(' ')} ${JSON.stringify(secret)}: ${JSON.stringify(piece)}`);
          }
        }
      });
      expect(leaks).toEqual([]);
    }, 60_000);
  });
});
