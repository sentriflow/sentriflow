import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, RuleEngine } from '@sentriflow/core';
import { NoMulticastBroadcastIp } from '../src/index';

const parser = new SchemaAwareParser();
const engine = new RuleEngine();

const failuresFor = (addressLine: string) => {
  const nodes = parser.parse(`interface Ethernet1\n ${addressLine}\n`);
  return engine.run(nodes, [NoMulticastBroadcastIp]).filter((r) => !r.passed);
};

describe('NET-IP-001 address forms (gecko#76)', () => {
  test.each([
    ['IOS mask form host', 'ip address 10.0.0.1 255.255.255.0'],
    ['IOS /31 mask, low address', 'ip address 10.0.0.0 255.255.255.254'],
    ['IOS /31 mask, high address', 'ip address 10.0.0.1 255.255.255.254'],
    ['IOS /32 mask', 'ip address 1.1.1.1 255.255.255.255'],
    ['CIDR host', 'ip address 10.0.0.1/24'],
    ['CIDR /31 low (RFC 3021)', 'ip address 10.0.0.0/31'],
    ['CIDR /31 high (RFC 3021)', 'ip address 10.0.0.1/31'],
    ['CIDR /32', 'ip address 10.255.0.1/32'],
    ['CIDR with secondary', 'ip address 10.0.1.1/24 secondary'],
    ['EOS virtual (VARP) address', 'ip address virtual 10.10.0.1/24'],
    ['EOS virtual secondary address', 'ip address virtual 10.10.1.1/24 secondary'],
  ])('accepts %s', (_name, line) => {
    expect(failuresFor(line)).toHaveLength(0);
  });

  test.each([
    ['CIDR network ID', 'ip address 10.0.0.0/24', 'Network ID'],
    ['CIDR broadcast', 'ip address 10.0.0.255/24', 'Broadcast'],
    ['mask-form network ID', 'ip address 10.0.0.0 255.255.255.0', 'Network ID'],
    ['multicast CIDR', 'ip address 224.0.0.1/24', 'Multicast'],
    ['global broadcast CIDR', 'ip address 255.255.255.255/32', 'Broadcast'],
    ['EOS virtual network ID', 'ip address virtual 10.10.0.0/24', 'Network ID'],
  ])('still rejects %s', (_name, line, text) => {
    const failures = failuresFor(line);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain(text);
  });

  test.each([
    ['octet above 255', 'ip address 10.0.0.256/24'],
    ['octet above 255, mask form', 'ip address 10.0.0.256 255.255.255.0'],
    ['prefix above 32', 'ip address 10.0.0.1/33'],
    ['non-numeric prefix', 'ip address 10.0.0.1/abc'],
    ['empty prefix', 'ip address 10.0.0.1/'],
    ['negative prefix', 'ip address 10.0.0.1/-1'],
    ['too few octets', 'ip address 10.0.1/24'],
    ['double slash', 'ip address 10.0.0.1/24/8'],
  ])('rejects malformed: %s', (_name, line) => {
    const failures = failuresFor(line);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('Invalid IP address format');
  });

  test('rejects an invalid subnet mask', () => {
    const failures = failuresFor('ip address 10.0.0.1 255.0.255.0');
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('Invalid');
  });
});

describe('NET-IP-001 keyword forms (gecko#43)', () => {
  const globalFailures = (config: string) =>
    engine.run(parser.parse(config), [NoMulticastBroadcastIp]).filter((r) => !r.passed);

  test('validates the address of an EOS VRF source-NAT address', () => {
    const config =
      'ip virtual-router mac-address 00:1c:73:00:00:99\n!\n' +
      'ip address virtual source-nat vrf VRF10 address 10.255.10.5\n' +
      'ip address virtual source-nat address 10.255.0.5\n';
    expect(globalFailures(config)).toEqual([]);
  });

  test('still rejects a bad EOS source-NAT address', () => {
    const failures = globalFailures('ip address virtual source-nat vrf VRF10 address 224.0.0.5\n');
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('224.0.0.5 is a Multicast address');
  });

  test('a VRF named "address" does not hide the source-NAT address', () => {
    const failures = globalFailures('ip address virtual source-nat vrf address address 300.1.1.1\n');
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain('Invalid IP address format: 300.1.1.1');
  });

  test.each([
    ['unnumbered', 'ip address unnumbered Loopback0'],
    ['Huawei unnumbered', 'ip address unnumbered interface LoopBack0'],
    ['Huawei PPP negotiation', 'ip address ppp-negotiate'],
    ['Huawei DHCP allocation', 'ip address dhcp-alloc'],
  ])('carries no address to validate: %s', (_name, line) => {
    expect(failuresFor(line)).toEqual([]);
  });

  test.each([
    ['VOSS loopback with an index and slash-dotted mask', 'ip address 1 10.255.0.1/255.255.255.255'],
    ['VOSS slash-dotted mask', 'ip address 10.1.20.1/255.255.255.0'],
    ['VOSS VLAN address with trailing VRRP index', 'ip address 10.1.10.2 255.255.255.0 0'],
  ])('accepts %s', (_name, line) => {
    expect(failuresFor(line)).toEqual([]);
  });

  test.each([
    ['VOSS indexed network ID', 'ip address 1 10.1.20.0/255.255.255.0', 'Network ID'],
    ['VOSS slash-dotted broadcast', 'ip address 10.1.20.255/255.255.255.0', 'Broadcast'],
    ['VOSS slash-dotted bad mask', 'ip address 10.1.20.1/255.0.255.0', 'Invalid subnet mask'],
  ])('still rejects %s', (_name, line, text) => {
    const failures = failuresFor(line);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.message).toContain(text);
  });
});
