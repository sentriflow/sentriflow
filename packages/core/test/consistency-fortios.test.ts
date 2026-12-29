import { describe, expect, test } from 'bun:test';
import { ConfigDocument, FortinetFortiGateSchema, SchemaAwareParser } from '../src';
import { extractConsistency } from '../src/consistency/extract';

function profile(...lines: string[]) {
  const vendor = FortinetFortiGateSchema;
  const parser = new SchemaAwareParser({ vendor });
  const text = lines.join('\n');
  const roots = parser.parse(text);
  return extractConsistency(ConfigDocument.from({
    roots, vendor, text, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
  }), vendor.id)!;
}

describe('FortiOS consistency evidence', () => {
  test('reads explicit global endpoints in a flat export and keeps source lines', () => {
    const read = profile(
      'config global',
      'config system global',
      'set hostname "FW-01"',
      'set radius-port 1812',
      'end',
      'config system dns',
      'set primary 192.0.2.53',
      'set ip6-secondary 2001:db8::53',
      'end',
      'config system ntp',
      'set ntpsync enable',
      'set type custom',
      'config ntpserver',
      'edit 1',
      'set server "NTP.example."',
      'next',
      'end',
      'end',
      'config log syslogd setting',
      'set status enable',
      'set server "Log.example."',
      'set mode reliable',
      'set port 06514',
      'end',
      'config user radius',
      'edit RADIUS',
      'set server 192.0.2.33',
      'set secondary-server 192.0.2.34',
      'set secret ENC synthetic-radius-secret',
      'next',
      'end',
      'config user tacacs+',
      'edit "TACACS"',
      'set server 192.0.2.35',
      'set key ENC synthetic-tacacs-key',
      'set port 49',
      'next',
      'end',
      'end',
      'config vdom',
      'edit root',
      'config system settings',
      'set comments "hello"',
      'end',
      'next',
      'end',
    );
    expect(read).toMatchObject({
      hostname: 'FW-01',
      ntp: { values: ['ntp.example'], lines: [15] },
      dns: { values: ['192.0.2.53', '2001:db8:0:0:0:0:0:53'], lines: [7, 8] },
      syslog: { values: ['log.example tcp 6514'], lines: [21, 22, 23] },
      aaa: {
        values: ['radius 192.0.2.33 auth-port 1812', 'radius 192.0.2.34 auth-port 1812', 'tacacs+ 192.0.2.35 port 49'],
        lines: [4, 27, 28, 34, 36],
      },
      managementAcl: null,
    });
    expect(JSON.stringify(read)).not.toContain('synthetic-');
  });

  test('normalizes indented CRLF exports with enabled and disabled syslog slots', () => {
    const read = profile(
      'config system ntp\r',
      '  set ntpsync enable\r',
      '  set type fortiguard\r',
      'end\r',
      'config system dns\r',
      '  set primary 0.0.0.0\r',
      '  set secondary 192.0.2.53\r',
      'end\r',
      'config log syslogd setting\r',
      '  set status disable\r',
      '  set server "192.0.2.4"\r',
      'end\r',
      'config log syslogd2 setting\r',
      '  set status enable\r',
      '  set server "192.0.2.5"\r',
      '  set port 514\r',
      'end',
    );
    expect(read.ntp).toEqual({ values: [], lines: [] });
    expect(read.dns).toEqual({ values: ['192.0.2.53'], lines: [7] });
    expect(read.syslog).toEqual({ values: ['192.0.2.5'], lines: [15, 16] });
  });

  test('includes alternate IPv4 DNS servers and rejects an IPv6 address in those fields', () => {
    const config = ['config system dns', '  set primary 192.0.2.53', '  set alt-primary 192.0.2.54'];
    expect(profile(...config, '  set alt-secondary 192.0.2.55', 'end').dns)
      .toEqual({ values: ['192.0.2.53', '192.0.2.54', '192.0.2.55'], lines: [2, 3, 4] });
    const invalid = profile(...config, '  set alt-secondary 2001:db8::55', 'end');
    expect(invalid.dns).toBeNull();
    expect(invalid.issues?.dns?.lines).toEqual([4]);
  });

  test('withholds reset or malformed dimensions without exposing command text', () => {
    const read = profile(
      'config system dns',
      '  set primary 192.0.2.53',
      '  unset secondary',
      'end',
      'config log syslogd setting',
      '  set server "192.0.2.5"',
      '  set port invalid-port',
      'end',
      'config user radius',
      '  edit "RADIUS"',
      '    set server "192.0.2.8"',
      '    set secondary-server "https://synthetic-sensitive-value.example/"',
      '    set secret ENC synthetic-radius-secret',
      '  next',
      'end',
    );
    expect(read.ntp).toEqual({ values: [], lines: [] });
    expect(read.dns).toBeNull();
    expect(read.syslog).toBeNull();
    expect(read.aaa).toBeNull();
    expect(read.issues?.dns?.lines).toEqual([3]);
    expect(read.issues?.syslog?.lines).toEqual([7]);
    expect(read.issues?.aaa?.lines).toEqual([12]);
    expect(JSON.stringify(read)).not.toContain('synthetic-');
  });

  test('keeps VDOM-scoped endpoints from contributing an unscoped vote', () => {
    const read = profile(
      'config global',
      '  config system dns',
      '    set primary 192.0.2.53',
      '  end',
      'end',
      'config vdom',
      '  edit "root"',
      '    config log syslogd override-setting',
      '      set server "192.0.2.3"',
      '    end',
      '    config user radius',
      '      edit "AUTH"',
      '        set server "192.0.2.4"',
      '      next',
      '    end',
      '  next',
      'end',
    );
    expect(read.dns).toEqual({ values: ['192.0.2.53'], lines: [3] });
    expect(read.syslog).toBeNull();
    expect(read.aaa).toBeNull();
    expect(read.issues?.syslog?.lines).toEqual([8]);
    expect(read.issues?.aaa?.lines).toEqual([11]);
  });

  test('rejects VDOM-only, truncated, and misbalanced captures', () => {
    for (const lines of [
      ['config vdom', 'edit root', 'next', 'end'],
      ['config system global', 'set hostname FortiGate-01', 'end', 'config system dns', 'set primary 192.0.2.53'],
      ['config system dns', 'set primary 192.0.2.53', 'next'],
    ]) {
      const read = profile(...lines);
      expect(read.hostname).toBeUndefined();
      expect(read.ntp).toBeNull();
      expect(read.dns).toBeNull();
      expect(read.syslog).toBeNull();
      expect(read.aaa).toBeNull();
      expect(read.issues?.dns?.lines.length).toBeGreaterThan(0);
    }
  });

  test('does not interpret commands inside a multiline quoted value', () => {
    const read = profile(
      'config system global',
      '  set hostname "FortiGate-01"',
      '  set comments "example text',
      'end',
      'config system dns',
      'set primary 192.0.2.3',
      'end',
      '  closing text"',
      'end',
      'config system dns',
      '  set primary 192.0.2.53',
      'end',
    );
    expect(read.hostname).toBe('FortiGate-01');
    expect(read.dns).toEqual({ values: ['192.0.2.53'], lines: [11] });
  });
});
