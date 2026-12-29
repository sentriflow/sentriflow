import { describe, expect, test } from 'bun:test';
import { ConfigDocument, JuniperJunOSSchema, SchemaAwareParser } from '../src';
import { extractConsistency } from '../src/consistency/extract';

function profile(...lines: string[]) {
  const vendor = JuniperJunOSSchema;
  const parser = new SchemaAwareParser({ vendor });
  const text = lines.join('\n');
  const roots = parser.parse(text);
  return extractConsistency(ConfigDocument.from({
    roots, vendor, text, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
  }), vendor.id)!;
}

describe('Junos consistency evidence', () => {
  test('reads configured Junos set endpoints, routing instances, and hostname', () => {
    const read = profile(
      'set system host-name junos-01',
      'set system ntp server NTP.example. prefer',
      'set system ntp server NTP.example. routing-instance Mgmt',
      'set system name-server 2001:db8::53 routing-instance Mgmt',
      'set system syslog host Log.example. any notice',
      'set system syslog host Log.example. port 06514',
      'set system syslog host Log.example. transport tcp',
      'set system radius-server 192.0.2.33 port 1812',
      'set system radius-server 192.0.2.33 secret "synthetic-radius-secret"',
      'set system tacplus-server 192.0.2.34',
      'set system ntp server 192.0.2.35',
      'deactivate system ntp server 192.0.2.35',
    );
    expect(read).toMatchObject({
      hostname: 'junos-01',
      ntp: { values: ['ntp.example vrf Mgmt'], lines: [2, 3] },
      dns: { values: ['2001:db8:0:0:0:0:0:53 vrf Mgmt'], lines: [4] },
      syslog: { values: ['log.example tcp 6514'], lines: [5, 6, 7] },
      aaa: { values: ['radius 192.0.2.33 auth-port 1812', 'tacacs+ 192.0.2.34'], lines: [8, 10] },
      managementAcl: null,
    });
    expect(JSON.stringify(read)).not.toContain('synthetic-radius-secret');
  });

  test('reads hierarchical and inline statements and skips dormant branches', () => {
    const read = profile(
      'system {',
      '  host-name "Junos-02";',
      '  name-server { 192.0.2.53; 2001:db8::53 { routing-instance Mgmt; } }',
      '  ntp {',
      '    inactive: server 192.0.2.35;',
      '    server NTP.example.;',
      '  }',
      '  syslog {',
      '    file messages { any notice; }',
      '    host Log.example. { any notice; port 06514; }',
      '    inactive: host 192.0.2.37 { any notice; }',
      '  }',
      '  radius-server {',
      '    192.0.2.33 { secret "synthetic-radius-secret"; accounting-port 1813; }',
      '  }',
      '  tacplus-server 192.0.2.34 { port 49; }',
      '}',
      'groups { unused { system { ntp { server 192.0.2.38; } } } }',
    );
    expect(read).toMatchObject({
      hostname: 'Junos-02',
      ntp: { values: ['ntp.example'], lines: [6] },
      dns: { values: ['192.0.2.53', '2001:db8:0:0:0:0:0:53 vrf Mgmt'], lines: [3] },
      syslog: { values: ['log.example udp 6514'], lines: [10] },
      aaa: { values: ['radius 192.0.2.33 acct-port 1813', 'tacacs+ 192.0.2.34 port 49'], lines: [14, 16] },
      managementAcl: null,
    });
  });

  test('keeps malformed or inherited dimensions from casting a partial vote', () => {
    const read = profile(
      'system {',
      '  host-name junos-03;',
      '  ntp { server 192.0.2.1; apply-groups ntp-template; }',
      '  name-server 192.0.2.53',
      '  syslog { host 192.0.2.2 { any notice; } host 192.0.2.3 { transport tls; } }',
      '  radius-server 192.0.2.4 { secret "synthetic-masked-value"; port 0; }',
      '}',
    );
    expect(read).toMatchObject({
      hostname: 'junos-03',
      ntp: null,
      dns: null,
      syslog: null,
      aaa: null,
      issues: { ntp: { lines: [3] }, dns: { lines: [4] }, syslog: { lines: [5] }, aaa: { lines: [6] } },
    });
    expect(JSON.stringify(read)).not.toContain('synthetic-masked-value');
  });

  test('does not infer global settings when the capture applies a group globally', () => {
    const read = profile(
      'set groups base system host-name inherited',
      'set system host-name explicit',
      'set system ntp server 192.0.2.1',
      'set apply-groups base',
    );
    expect(read.hostname).toBeUndefined();
    expect(read.ntp).toBeNull();
    expect(read.dns).toBeNull();
    expect(read.issues?.ntp?.lines).toEqual([4]);
    expect(read.issues?.aaa?.reason).toContain('inheritance');
  });

  test('withholds conflicting hostnames and endpoint qualifiers', () => {
    const read = profile(
      'set system host-name one',
      'set system host-name two',
      'set system ntp server 192.0.2.1 routing-instance First',
      'set system ntp server 192.0.2.1 routing-instance Second',
    );
    expect(read.hostname).toBeUndefined();
    expect(read.ntp).toBeNull();
    expect(read.issues?.ntp?.lines).toEqual([3, 4]);
  });

  test('distinguishes inactive configuration from resets and incomplete set paths', () => {
    const read = profile(
      'set system host-name junos-04',
      'set system ntp server 192.0.2.1',
      'deactivate system ntp server 192.0.2.1',
      'set system name-server 192.0.2.53',
      'delete system name-server 192.0.2.53',
      'set system syslog host',
      'set system syslog host 192.0.2.4 any notice',
      'set apply-groups BASE',
      'deactivate apply-groups BASE',
    );
    expect(read.hostname).toBe('junos-04');
    expect(read.ntp).toEqual({ values: [], lines: [] });
    expect(read.dns).toBeNull();
    expect(read.syslog).toBeNull();
    expect(read.issues?.dns?.lines).toEqual([5]);
    expect(read.issues?.syslog?.lines).toEqual([6]);
  });

  test('withholds evidence captured from a nested CLI configuration context', () => {
    const read = profile('[edit system]', 'set system host-name junos-05', 'set system ntp server 192.0.2.1');
    expect(read.hostname).toBeUndefined();
    expect(read.ntp).toBeNull();
    expect(read.issues?.ntp?.lines).toEqual([1]);
  });

  test('withholds AAA evidence when unsupported accounting servers are configured', () => {
    for (const [config, line] of [
      [['set system host-name x', 'set system accounting destination radius server 192.0.2.10 secret "synthetic-secret"'], 2],
      [['system { accounting { destination { tacplus { server 192.0.2.11 { secret "synthetic-secret"; } } } } }'], 1],
    ] as const) {
      const read = profile(...config);
      expect(read.aaa).toBeNull();
      expect(read.issues?.aaa?.lines).toEqual([line]);
      expect(read.issues?.aaa?.reason).toContain('accounting');
      expect(JSON.stringify(read)).not.toContain('synthetic-secret');
    }
  });
});

test('does not extract words from escaped or ambiguous credentials as routing instances', () => {
  const suffix = String.raw`secret "synthetic\" routing-instance private-canary secret trailing"`;
  for (const capture of [
    ['set system radius-server 192.0.2.10 ' + suffix],
    ['system {', '  radius-server 192.0.2.10 {', '    ' + suffix + ';', '  }', '}'],
    ['set system tacplus-server 192.0.2.20 secret value routing-instance private-canary'],
  ]) {
    const result = profile(...capture);
    expect(result.aaa).toBeNull();
    expect(JSON.stringify(result)).not.toContain('private-canary');
  }
});
