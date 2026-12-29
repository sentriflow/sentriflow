import { expect, test } from 'bun:test';
import { ConfigDocument, extractConsistency, getVendor, SchemaAwareParser } from '../src';

const vendorId = 'mikrotik-routeros';
const vendor = getVendor(vendorId);
const empty = { values: [], lines: [] };

function profile(text: string, source: 'base' | 'snippet' = 'base') {
  const parser = new SchemaAwareParser({ vendor, source });
  const roots = parser.parse(text);
  const document = ConfigDocument.from({ roots, text, vendor, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings() });
  return extractConsistency(document, vendorId)!;
}

test('compares decoded RouterOS note text independently of its explicit display mode', () => {
  const hidden = profile(String.raw`/system note
set note="old note at first"
set note="Authorized user\r\nCaf\C3\A9  \"canary\" and \$5" \
    show-at-login=no`);
  const shown = profile(String.raw`/system/note/set note="Authorized user\nCaf${'é'}  \"canary\" and \24\35" show-at-login=true`);
  const differentSpacing = profile(String.raw`/system/note/set note="Authorized user\nCaf${'é'} \"canary\" and \$5"`);

  expect(hidden.loginBanner?.values).toEqual(shown.loginBanner?.values);
  expect(hidden.loginBanner?.values).toHaveLength(1);
  expect(hidden.loginBanner?.values).not.toEqual(differentSpacing.loginBanner?.values);
  expect(hidden.loginBanner?.lines).toEqual([3]);
  expect(hidden.bannerDisplay).toEqual({ values: ['show-at-login disabled'], lines: [3] });
  expect(shown.bannerDisplay).toEqual({ values: ['show-at-login enabled'], lines: [1] });
  expect(differentSpacing.bannerDisplay).toEqual(empty);
  expect(JSON.stringify(hidden)).not.toContain('canary');
});

test('uses the final explicit management settings and keeps identifying data out of evidence', () => {
  const result = profile(`/system identity set name=Branch
/user
add name=user-canary password="password-canary" group=full
/user aaa
set use-radius=no default-group=write
set use-radius=yes default-group=read
/ip ssh
set strong-crypto=no
/ip/ssh/set strong-crypto=true host-key-type=ed25519
/radius add address=192.0.2.11 service=login secret="radius-canary"
/snmp set enabled=yes trap-version=3 trap-community="trap-canary"
/snmp community
set [ find default=yes ] name="renamed-canary" security=none
set [ find where name="renamed-canary" ] read-access=no write-access=no
add name="operator-canary" security=authorized authentication-password="auth-canary"
add name="network canary" security=private encryption-password="enc-canary"
add name="disabled-canary" security=none disabled=yes`);

  expect(result.sshCrypto).toEqual({ values: ['strong-crypto enabled'], lines: [9] });
  expect(result.aaa).toEqual({ values: ['radius 192.0.2.11'], lines: [10] });
  expect(result.aaaAuthentication).toEqual({ values: ['local then radius'], lines: [6] });
  expect(result.aaaAuthorization).toEqual({ values: ['local group', 'radius default group read', 'radius group'], lines: [6] });
  expect(result.snmpSecurity).toEqual({
    values: ['agent enabled', 'community v3 authNoPriv', 'community v3 authPriv', 'traps v3'], lines: [11, 15, 16],
  });
  expect(result.issues).toBeUndefined();
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('reads legacy SNMP security and distinct local or disabled access modes', () => {
  const result = profile(`/user aaa set use-radius=false
/ip ssh set strong-crypto=no
/snmp set enabled=no trap-version=2
/snmp community set [find name=public] security=none
/system note set note=""`);
  expect(result.loginBanner).toEqual({ values: [], lines: [5] });
  expect(result.sshCrypto).toEqual({ values: ['strong-crypto disabled'], lines: [2] });
  expect(result.aaaAuthentication).toEqual({ values: ['local'], lines: [1] });
  expect(result.aaaAuthorization).toEqual({ values: ['local group'], lines: [1] });
  expect(result.snmpSecurity).toEqual({ values: ['agent disabled', 'community v1/v2c noAuthNoPriv', 'traps v2c'], lines: [3, 4] });
});

test('leaves omitted settings empty and ignores unrelated menu properties', () => {
  const result = profile(`/system identity set name=Edge
/system note set show-at-login=yes
/ip ssh set host-key-type=ed25519
/ip service set ssh max-sessions=5
/ppp aaa set use-radius=yes
/ip hotspot user profile add name=canary idle-timeout=1m session-timeout=1h
/system script add name=canary source="/ip ssh set strong-crypto=no"`);
  expect(result.loginBanner).toEqual(empty);
  expect(result.bannerDisplay).toEqual({ values: ['show-at-login enabled'], lines: [2] });
  for (const dimension of ['sshCrypto', 'aaaAuthentication', 'aaaAuthorization', 'snmpSecurity'] as const) {
    expect(result[dimension]).toEqual(empty);
  }
  for (const dimension of ['sshVersion', 'sshCiphers', 'sshMacs', 'sessionTimeout'] as const) {
    expect(result[dimension]).toBeUndefined();
  }
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('scopes ambiguity to the affected RouterOS access dimension and never echoes invalid text', () => {
  const result = profile(`/system note set note="$bannerCanary" show-at-login=no
/ip ssh set strong-crypto=crypto-canary
/user aaa set use-radius=yes default-group=role-canary
/snmp set trap-version=trap-canary
/snmp community set [ find comment=selector-canary ] security=private`);
  expect(result.loginBanner).toBeNull();
  expect(result.issues?.loginBanner?.lines).toEqual([1]);
  expect(result.bannerDisplay).toEqual({ values: ['show-at-login disabled'], lines: [1] });
  expect(result.sshCrypto).toBeNull();
  expect(result.issues?.sshCrypto?.lines).toEqual([2]);
  expect(result.aaaAuthentication).toEqual({ values: ['local then radius'], lines: [3] });
  expect(result.aaaAuthorization).toBeNull();
  expect(result.issues?.aaaAuthorization?.lines).toEqual([3]);
  expect(result.snmpSecurity).toBeNull();
  expect(result.issues?.snmpSecurity?.lines).toEqual([4, 5]);
  expect(JSON.stringify(result)).not.toMatch(/canary/i);
});

test('rejects script paths, partial captures and indented absolute commands as access evidence', () => {
  const script = profile(`/system script
add name=script-canary source={
/system note set note="banner-canary"
}`);
  expect(script.loginBanner).toBeNull();
  expect(script.issues?.loginBanner?.lines).toEqual([3]);

  const snippet = profile('/system note set note="snippet-canary" show-at-login=yes', 'snippet');
  expect(snippet.loginBanner).toBeNull();
  expect(snippet.bannerDisplay).toBeNull();
  expect(snippet.issues?.loginBanner?.lines).toEqual([1]);

  const misplaced = profile('/system identity\n    /ip ssh set strong-crypto=yes');
  expect(misplaced.sshCrypto).toBeNull();
  expect(misplaced.issues?.sshCrypto?.lines).toEqual([2]);
  expect(JSON.stringify([script, snippet, misplaced])).not.toContain('canary');
});
