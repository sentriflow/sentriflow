// packages/core/test/huawei-helpers.test.ts

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, HuaweiVRPSchema } from '../src';
import type { ConfigNode } from '../src';
import {
  findStanza,
  findStanzas,
  getBgpPeers,
  getCommandValue,
  getDefaultVlan,
  getDescription,
  getIdleTimeout,
  getIdleTimeoutParts,
  getPrivilegeLevel,
  getTrunkAllowedVlans,
  getUrpfMode,
  getVrrpVrid,
  hasAaaAuthentication,
  hasAclInbound,
  hasArpProxyDisabled,
  hasBgpGracefulRestart,
  hasBgpPeerGtsm,
  hasBgpPeerKeychain,
  hasBgpPeerPassword,
  hasBgpPeerPrefixFilter,
  hasBgpPeerRouteLimit,
  hasBpduProtection,
  hasCpuDefendAutoDefend,
  hasCpuDefendPolicy,
  hasDirectedBroadcastDisabled,
  hasEncryptedPassword,
  hasHwtacacsSharedKey,
  hasIcmpRedirectDisabled,
  hasInterfaceIsisAuth,
  hasInterfaceOspfAuth,
  hasLldpDisabled,
  hasLoginBanner,
  hasNtpAuthentication,
  hasPasswordAuthentication,
  hasPlaintextPassword,
  hasPortSecurity,
  hasSshStrongCiphers,
  hasSshStrongHmac,
  hasSshStrongKeyExchange,
  hasStpEdgedPort,
  hasUrpf,
  hasVrrp,
  hasVrrpAuthentication,
  isAccessPort,
  isCpuDefendPolicyApplied,
  isEnabled,
  isFtpDisabled,
  isHttpDisabled,
  isHybridPort,
  isIpSourceRouteDisabled,
  isShutdown,
  isSshEnabled,
  isTelnetEnabled,
  isTftpDisabled,
  isTrunkPort,
} from '../src/helpers/huawei';

const ui = (...lines: string[]) => {
  const ast = new SchemaAwareParser({ vendor: HuaweiVRPSchema }).parse(
    `user-interface vty 0 4\n${lines.map((l) => ` ${l}\n`).join('')}`
  );
  const node = ast[0];
  if (!node) throw new Error('no node');
  return node;
};

describe('getIdleTimeoutParts', () => {
  test('reads minutes and seconds', () => {
    expect(getIdleTimeoutParts(ui('idle-timeout 10 30'))).toEqual({ minutes: 10, seconds: 30 });
    expect(getIdleTimeoutParts(ui('idle-timeout 0 30'))).toEqual({ minutes: 0, seconds: 30 });
    expect(getIdleTimeoutParts(ui('idle-timeout 0 0'))).toEqual({ minutes: 0, seconds: 0 });
  });
  test('seconds default to 0', () => {
    expect(getIdleTimeoutParts(ui('idle-timeout 15'))).toEqual({ minutes: 15, seconds: 0 });
  });
  test('the last line counts', () => {
    expect(getIdleTimeoutParts(ui('idle-timeout 0 0', 'idle-timeout 5 0'))).toEqual({ minutes: 5, seconds: 0 });
  });
  test('none or not a number is undefined', () => {
    expect(getIdleTimeoutParts(ui('authentication-mode aaa'))).toBeUndefined();
    expect(getIdleTimeoutParts(ui('idle-timeout abc'))).toBeUndefined();
  });
  test('getIdleTimeout keeps returning the minutes of the first line', () => {
    expect(getIdleTimeout(ui('idle-timeout 7 20', 'idle-timeout 9 0'))).toBe(7);
    expect(getIdleTimeout(ui('authentication-mode aaa'))).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Respaced statements: a helper gives the answer of the single-spaced line
// when the words of a line are separated by two spaces or by a tab.

describe('respaced statements', () => {
  /** `line` with each space outside quoted strings replaced by `sep`. */
  const respaceLine = (line: string, sep: string): string => {
    let out = '';
    let quote = '';
    for (const char of line) {
      if (quote) {
        out += char;
        if (char === quote) quote = '';
      } else if (char === '"' || char === "'") {
        quote = char;
        out += char;
      } else {
        out += char === ' ' ? sep : char;
      }
    }
    return out;
  };

  /** The first root of `header` with `lines` indented under it, every line respaced with `sep`. */
  const block = (sep: string, header: string, lines: string[]): ConfigNode => {
    const text = [respaceLine(header, sep), ...lines.map((l) => ` ${respaceLine(l, sep)}`)].join('\n');
    const root = new SchemaAwareParser({ vendor: HuaweiVRPSchema }).parse(`${text}\n`)[0];
    // A statement outside any block is wrapped in a virtual root
    const node = root?.type === 'virtual_root' ? root.children[0] : root;
    if (!node) throw new Error('no node');
    return node;
  };

  const IF = 'interface GigabitEthernet0/0/1';
  const VTY = 'user-interface vty 0 4';
  const BGP = 'bgp 64512';
  const PEER = '192.0.2.1';

  // [helper, header, lines, answer on the single-spaced text]
  const cases: Array<[string, string, string[], (node: ConfigNode) => unknown, unknown]> = [
    ['isEnabled', IF, ['undo shutdown'], isEnabled, true],
    ['isShutdown', IF, ['undo shutdown'], isShutdown, false],
    ['isTrunkPort', IF, ['port link-type trunk'], isTrunkPort, true],
    ['isAccessPort', IF, ['port link-type access'], isAccessPort, true],
    ['isHybridPort', IF, ['port link-type hybrid'], isHybridPort, true],
    ['getDefaultVlan', IF, ['port default vlan 10'], getDefaultVlan, '10'],
    ['getTrunkAllowedVlans', IF, ['port trunk allow-pass vlan 10 20'], getTrunkAllowedVlans, '10 20'],
    ['hasStpEdgedPort', IF, ['stp edged-port enable'], hasStpEdgedPort, true],
    ['hasPortSecurity', IF, ['port-security enable'], hasPortSecurity, true],
    ['hasBpduProtection', IF, ['stp bpdu-protection'], hasBpduProtection, true],
    ['getCommandValue', IF, ['port default vlan 10'], (n) => getCommandValue(n, 'port default vlan'), '10'],
    ['isSshEnabled', VTY, ['protocol inbound ssh'], isSshEnabled, true],
    ['isTelnetEnabled', VTY, ['protocol inbound ssh'], isTelnetEnabled, false],
    ['isTelnetEnabled (telnet)', VTY, ['protocol inbound telnet'], isTelnetEnabled, true],
    ['hasAaaAuthentication', VTY, ['authentication-mode aaa'], hasAaaAuthentication, true],
    ['hasPasswordAuthentication', VTY, ['authentication-mode password'], hasPasswordAuthentication, true],
    ['hasAclInbound', VTY, ['acl 2001 inbound'], hasAclInbound, true],
    ['getIdleTimeout', VTY, ['idle-timeout 10 30'], getIdleTimeout, 10],
    ['getIdleTimeoutParts', VTY, ['idle-timeout 10 30'], getIdleTimeoutParts, { minutes: 10, seconds: 30 }],
    ['hasEncryptedPassword', 'aaa', ['local-user admin password irreversible-cipher Example-Key-1'], hasEncryptedPassword, true],
    ['hasPlaintextPassword', 'aaa', ['local-user admin password simple S3cret-Example'], hasPlaintextPassword, true],
    ['getPrivilegeLevel', 'aaa', ['local-user admin privilege level 15'], getPrivilegeLevel, 15],
    ['hasBgpPeerPassword', BGP, [`peer ${PEER} password cipher Example-Key-1`], (n) => hasBgpPeerPassword(n, PEER), true],
    ['hasBgpPeerKeychain', BGP, [`peer ${PEER} keychain K1`], (n) => hasBgpPeerKeychain(n, PEER), true],
    ['hasBgpPeerGtsm', BGP, [`peer ${PEER} valid-ttl-hops 1`], (n) => hasBgpPeerGtsm(n, PEER), true],
    ['hasBgpPeerRouteLimit', BGP, [`peer ${PEER} route-limit 1000`], (n) => hasBgpPeerRouteLimit(n, PEER), true],
    ['hasBgpPeerPrefixFilter', BGP, [`peer ${PEER} ip-prefix IN import`], (n) => hasBgpPeerPrefixFilter(n, PEER), true],
    ['getBgpPeers', BGP, [`peer ${PEER} as-number 64513`], getBgpPeers, [PEER]],
    ['hasBgpGracefulRestart', BGP, ['graceful-restart timer restart 120'], hasBgpGracefulRestart, true],
    ['hasInterfaceOspfAuth', IF, ['ospf authentication-mode md5 1 cipher Example-Key-1'], hasInterfaceOspfAuth, true],
    ['hasInterfaceIsisAuth', IF, ['isis authentication-mode md5 cipher Example-Key-1'], hasInterfaceIsisAuth, true],
    ['hasVrrp', IF, ['vrrp vrid 1 virtual-ip 192.0.2.254'], hasVrrp, true],
    ['hasVrrpAuthentication', IF, ['vrrp vrid 1 authentication-mode md5 Example-Key-1'], hasVrrpAuthentication, true],
    ['getVrrpVrid', IF, ['vrrp vrid 1 virtual-ip 192.0.2.254'], getVrrpVrid, '1'],
    ['hasIcmpRedirectDisabled', IF, ['undo icmp redirect send'], hasIcmpRedirectDisabled, true],
    ['hasDirectedBroadcastDisabled', IF, ['undo ip directed-broadcast enable'], hasDirectedBroadcastDisabled, true],
    ['hasArpProxyDisabled', IF, ['undo arp proxy enable'], hasArpProxyDisabled, true],
    ['hasUrpf', IF, ['urpf strict'], hasUrpf, true],
    ['getUrpfMode', IF, ['urpf loose'], getUrpfMode, 'loose'],
    ['hasLldpDisabled', IF, ['undo lldp enable'], hasLldpDisabled, true],
    ['hasNtpAuthentication', 'ntp-service', ['authentication enable'], hasNtpAuthentication, true],
    ['hasSshStrongCiphers', 'ssh server cipher aes256_ctr', [], hasSshStrongCiphers, true],
    ['hasSshStrongHmac', 'ssh server hmac sha2-256', [], hasSshStrongHmac, true],
    ['hasSshStrongKeyExchange', 'ssh server key-exchange dh-group14-sha1', [], hasSshStrongKeyExchange, true],
    ['hasCpuDefendPolicy', 'cpu-defend policy P1', [], hasCpuDefendPolicy, true],
    ['hasCpuDefendAutoDefend', 'cpu-defend policy P1', ['auto-defend enable'], hasCpuDefendAutoDefend, true],
    ['isCpuDefendPolicyApplied', 'cpu-defend-policy P1', [], isCpuDefendPolicyApplied, true],
    ['hasLoginBanner', 'header login information "Authorized use only"', [], hasLoginBanner, true],
    ['isFtpDisabled', 'undo ftp server enable', [], isFtpDisabled, true],
    ['isHttpDisabled', 'undo http server enable', [], isHttpDisabled, true],
    ['isTftpDisabled', 'undo tftp-server enable', [], isTftpDisabled, true],
    ['isIpSourceRouteDisabled', 'undo ip source-route', [], isIpSourceRouteDisabled, true],
    ['hasHwtacacsSharedKey', 'hwtacacs-server template T1', ['hwtacacs-server shared-key cipher Example-Key-1'], hasHwtacacsSharedKey, true],
    ['findStanza', VTY, ['protocol inbound ssh'], (n) => findStanza(n, 'user-interface vty')?.children.length, 1],
    ['findStanzas', VTY, ['protocol inbound ssh'], (n) => findStanzas(n, 'user-interface vty').length, 1],
  ];

  for (const [name, header, lines, helper, answer] of cases) {
    test(`${name} as written`, () => {
      expect(helper(block(' ', header, lines))).toEqual(answer);
    });
    test(`${name} with two spaces between the words`, () => {
      expect(helper(block('  ', header, lines))).toEqual(answer);
    });
    test(`${name} with a tab between the words`, () => {
      expect(helper(block('\t', header, lines))).toEqual(answer);
    });
  }

  test('the five string helpers take the statement node', () => {
    const root = (text: string): ConfigNode => block(' ', text, []);
    expect(isFtpDisabled(root('Undo  FTP server\tenable'))).toBe(true);
    expect(isFtpDisabled(root('ftp server enable'))).toBe(false);
    expect(isHttpDisabled(root('undo http server enable now'))).toBe(false);
    expect(isTftpDisabled(root('undo\ttftp-server enable'))).toBe(true);
    expect(isIpSourceRouteDisabled(root('undo  ip  source-route'))).toBe(true);
    expect(isCpuDefendPolicyApplied(root('cpu-defend policy P1'))).toBe(false);
  });

  test('getDescription keeps the description as written', () => {
    expect(getDescription(block(' ', IF, ['description To  core  A']))).toBe('To  core  A');
    expect(getDescription(block('\t', IF, ['description Uplink']))).toBe('Uplink');
  });

  test('a control character in a line reads as the line without it', () => {
    expect(isEnabled(block(' ', IF, ['undo shut\u0001down']))).toBe(true);
    expect(isAccessPort(block(' ', IF, ['port link-type acc\u0001ess']))).toBe(true);
    expect(isSshEnabled(block(' ', VTY, ['protocol inbound\u0001 ssh']))).toBe(true);
  });

  test('a respaced local-user line whose name holds an apostrophe still has an encrypted password', () => {
    // The apostrophe in o'neil is part of the word, so the spacing after it collapses in the id as well
    const aaa = (line: string): ConfigNode => {
      const node = new SchemaAwareParser({ vendor: HuaweiVRPSchema }).parse(`aaa\n${line}\n`)[0];
      if (!node) throw new Error('no node');
      return node;
    };
    expect(hasEncryptedPassword(aaa(" local-user o'neil password cipher Example-Key-1"))).toBe(true);
    expect(hasEncryptedPassword(aaa(" local-user o'neil password  cipher Example-Key-1"))).toBe(true);
    expect(hasEncryptedPassword(aaa(" local-user o'neil\tpassword\tcipher Example-Key-1"))).toBe(true);
    expect(hasEncryptedPassword(aaa(" local-user o'neil password  simple Example-Key-1"))).toBe(false);
  });

  test('a quoted string keeps its spacing', () => {
    // Inside quotes, two spaces are not one: the BGP peer is a quoted name here.
    const node = block(' ', BGP, ['peer "a  b" password cipher Example-Key-1']);
    expect(hasBgpPeerPassword(node, '"a  b"')).toBe(true);
    expect(hasBgpPeerPassword(node, '"a b"')).toBe(false);
  });
});
