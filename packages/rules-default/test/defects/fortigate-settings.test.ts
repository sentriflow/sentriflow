import { expect, test } from 'bun:test';
import { FortinetFortiGateSchema, RuleEngine, SchemaAwareParser, type IRule } from '@sentriflow/core';
import {
  DosPolicyRequired,
  NoWanManagementAccess,
  SslProfileStrongProtocol,
  SslVpnStrongSettings,
} from '../../src/fortinet/fortigate-rules';

const failures = (rule: IRule, config: string) => {
  const parser = new SchemaAwareParser({ vendor: FortinetFortiGateSchema });
  return new RuleEngine().run(parser.parse(config), [rule]).filter((result) => !result.passed);
};

const wan = (...commands: string[]) => failures(NoWanManagementAccess, `config system interface
    edit "wan1"
        set role wan
        ${commands.join('\n        ')}
    next
end`);

test('FGT-NET-003 checks the final role and appended management protocols', () => {
  expect(wan('set role lan', 'set role wan', 'set allowaccess ssh')).toHaveLength(1);
  expect(wan('set allowaccess ping', 'append allowaccess https')).toHaveLength(1);
  expect(wan('set allowaccess ssh', 'unset role')).toHaveLength(0);
});

test('FGT-NET-003 handles comma-separated protocols and case-insensitive removal', () => {
  expect(wan('select allowaccess SSH, ping')).toHaveLength(1);
  expect(wan('set allowaccess SSH', 'unselect allowaccess ssh')).toHaveLength(0);
});

test.each(['unset allowaccess', 'set allowaccess ping', 'unselect allowaccess ssh'])(
  'FGT-NET-003 removes stale management access after %s',
  (command) => {
    expect(wan('set allowaccess ping ssh', command)).toHaveLength(0);
  },
);

const vpn = (...commands: string[]) => failures(SslVpnStrongSettings, `config vpn ssl settings
    set source-interface "wan1"
    ${commands.join('\n    ')}
end`);

test.each([
  ['set ssl-min-proto-ver tls1-2', 'set ssl-min-proto-ver tls1-0'],
  ['set login-attempt-limit 2', 'set login-attempt-limit 0'],
  ['set idle-timeout 300', 'set idle-timeout 0'],
  ['set status disable', 'unset status'],
])('FGT-VPN-006 evaluates %s followed by %s', (first, last) => {
  expect(vpn(first, last, ...(last === 'unset status' ? ['set idle-timeout 0'] : []))).toHaveLength(1);
});

test('FGT-VPN-006 honors listener removal and restores scalar defaults', () => {
  expect(vpn('set idle-timeout 0', 'unset source-interface')).toHaveLength(0);
  expect(vpn('set idle-timeout 0', 'unset idle-timeout')).toHaveLength(0);
  expect(vpn('set idle-timeout 0', 'append source-interface wan2', 'unselect source-interface wan1')).toHaveLength(1);
});

const ssl = (...commands: string[]) => failures(SslProfileStrongProtocol, `config firewall ssl-ssh-profile
    edit "deep"
        config https
            set min-allowed-ssl-version tls-1.2
            ${commands.join('\n            ')}
        end
    next
end`);

test('FGT-SSL-002 distinguishes replaced and unset protocol minimums in a re-enabled section', () => {
  expect(ssl('set status disable', 'set status deep-inspection', 'set min-allowed-ssl-version tls-1.0')[0]?.level).toBe('error');
  expect(ssl('unset min-allowed-ssl-version')[0]?.level).toBe('info');
});

const dos = (policy: string, anomaly: string) => failures(DosPolicyRequired, `config firewall DoS-policy
    edit 1
        set status disable
        ${policy}
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set action block
                ${anomaly}
            next
        end
    next
end`);

test.each(['unset action', 'set action pass'])('FGT-DOS-001 detects %s after a blocking action', (command) => {
  expect(dos('unset status', command)[0]?.message).toContain('tcp_syn_flood');
});

test('FGT-DOS-001 applies the disabled anomaly default after an unset', () => {
  expect(dos('set status enable', 'unset status')[0]?.message).toContain('no anomaly detection');
});
