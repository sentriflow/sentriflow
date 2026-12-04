import { describe, expect, test } from 'bun:test';
import { CiscoNXOSSchema } from '@sentriflow/core';
import { CiscoNoPlaintextPasswords, NxosSecretStorage } from '../src/cisco/ios-rules';
import { failures } from './helpers/rule-test';

describe('NET-SEC-001 on NX-OS', () => {
  test('password policy commands are not passwords', () => {
    const cfg = 'hostname leaf1\npassword strength-check\npassword secure-mode\npassword prompt username\n';
    expect(failures(CiscoNoPlaintextPasswords, cfg, CiscoNXOSSchema)).toEqual([]);
  });

  test('a line password is still reported', () => {
    const cfg = 'hostname leaf1\nfeature telnet\nline vty\n  password 0 example-pass\n';
    expect(failures(CiscoNoPlaintextPasswords, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });
});

describe('CISCO-SEC-002 on NX-OS RadSec', () => {
  const host = 'radius-server host 192.0.2.11 key radsec auth-port 2083 acct-port 2083 authentication accounting\n';
  const head = 'hostname leaf1\nfeature password encryption aes\n';

  test('the RadSec shared secret over TLS is not judged', () => {
    expect(failures(NxosSecretStorage, `${head}radius-server secure tls\n${host}`, CiscoNXOSSchema)).toEqual([]);
  });

  test('the exemption does not depend on the order of the two lines', () => {
    expect(failures(NxosSecretStorage, `${head}${host}radius-server secure tls\n`, CiscoNXOSSchema)).toEqual([]);
  });

  test('key radsec without radius-server secure tls is a plain shared secret', () => {
    expect(failures(NxosSecretStorage, `${head}${host}`, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('the DTLS key is still judged', () => {
    const cfg = `${head}radius-server secure dtls\nradius-server host 192.0.2.11 key radius/dtls auth-port 2083 acct-port 2083 authentication accounting\n`;
    expect(failures(NxosSecretStorage, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });

  test('another plain key next to the RadSec line is still judged', () => {
    const cfg = `${head}radius-server secure tls\n${host}radius-server host 192.0.2.12 key example-key\n`;
    expect(failures(NxosSecretStorage, cfg, CiscoNXOSSchema)).toHaveLength(1);
  });
});
