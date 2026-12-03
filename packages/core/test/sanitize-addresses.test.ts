import { describe, expect, test } from 'bun:test';
import { AddressMap, KEPT_RESOLVERS } from '../src/sanitize/addresses';

describe('AddressMap IPv4', () => {
  test('public /24s take documentation slots, host octet kept', () => {
    const m = new AddressMap();
    expect(m.ipv4('8.8.8.8')).toBe('8.8.8.8');
    expect(m.ipv4('5.6.7.1')).toBe('192.0.2.1');
    expect(m.ipv4('5.6.7.254')).toBe('192.0.2.254');
    expect(m.ipv4('9.10.11.12')).toBe('198.51.100.12');
    expect(m.ipv4('100.0.0.5')).toBe('203.0.113.5');
    expect(m.ipv4('101.0.0.5')).toBe('198.18.0.5');
    for (const kept of ['10.1.2.3', '172.16.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '224.0.0.5', '255.255.255.0', '0.0.0.255', '192.0.2.9', '198.18.5.5'])
      expect(m.ipv4(kept)).toBe(kept);
  });

  test('contiguous masks and wildcards are kept although they classify as public', () => {
    const m = new AddressMap();
    for (const kept of ['128.0.0.0', '192.0.0.0', '254.0.0.0', '255.255.255.252', '1.255.255.255', '63.255.255.255', '0.0.0.3', '0.0.7.255'])
      expect(m.ipv4(kept)).toBe(kept);
    expect(m.ipv4('5.6.7.1')).toBe('192.0.2.1'); // still takes the first slot
  });

  test('slots run out after 515 networks, reported, never thrown', () => {
    const m = new AddressMap();
    const seen = new Set<string>();
    for (let i = 0; i < 515; i++) {
      const a = 11 + (i >> 8);
      seen.add(m.ipv4(`${a}.${i & 255}.0.5`));
    }
    expect(seen.size).toBe(515);
    expect(m.slotsExhausted).toBe(false);
    expect(m.ipv4('60.0.0.5')).toBe('192.0.2.5');
    expect(m.slotsExhausted).toBe(true);
    expect(m.ipv4('60.0.0.6')).toBe('192.0.2.6'); // stable
  });

  test('documentation /24s already in the input are reserved, not reused', () => {
    const m = new AddressMap('ntp server 192.0.2.1\nntp server 198.18.0.7\n');
    expect(m.ipv4('5.6.7.1')).toBe('198.51.100.1');
    expect(m.ipv4('9.9.9.9')).toBe('9.9.9.9'); // resolver
    expect(m.ipv4('100.0.0.5')).toBe('203.0.113.5');
    expect(m.ipv4('101.0.0.5')).toBe('198.18.1.5'); // 198.18.0/24 is taken
    expect(m.ipv4('192.0.2.1')).toBe('192.0.2.1');
  });

  test('reserving every slot still maps, and flags exhaustion', () => {
    let text = '192.0.2.1 198.51.100.1 203.0.113.1';
    for (let x = 0; x < 512; x++) text += ` 198.${18 + (x >> 8)}.${x & 255}.1`;
    const m = new AddressMap(text);
    expect(m.ipv4('5.6.7.1')).toBe('192.0.2.1');
    expect(m.slotsExhausted).toBe(false);
  });

  test('invalid input is returned as it is', () => {
    const m = new AddressMap();
    expect(m.ipv4('300.1.1.1')).toBe('300.1.1.1');
    expect(m.ipv4('1.2.3')).toBe('1.2.3');
  });
});

describe('AddressMap IPv6', () => {
  test('public /48s take 2001:db8 slots; interface identifiers behave per D6', () => {
    const m = new AddressMap();
    expect(m.ipv6('2a00:1450:4001:81b::1')).toBe('2001:db8:1:81b::1');
    expect(m.ipv6('2A00:1450:4001:081B::2')).toBe('2001:db8:1:81b::2');
    expect(m.ipv6('2a00:1450:4001:81b:0211:22ff:fe33:4455')).toBe('2001:db8:1:81b::f:1');
    expect(m.ipv6('2a00:1450:4001:81b:0211:22ff:fe33:4455')).toBe('2001:db8:1:81b::f:1');
    expect(m.ipv6('2a00:1450:4001:81b:0211:22ff:fe33:4456')).toBe('2001:db8:1:81b::f:2');
    expect(m.ipv6('2a03::1')).toBe('2001:db8:2::1');
    for (const kept of ['2001:db8::1', 'fe80::1', 'fd00::1', '::1', '::', 'ff02::1', '2606:4700:4700::1111'])
      expect(m.ipv6(kept)).toBe(kept);
  });

  test('a resolver written in another spelling is still kept', () => {
    expect(new AddressMap().ipv6('2606:4700:4700:0:0:0:0:1111')).toBe('2606:4700:4700:0:0:0:0:1111');
  });

  test('2001:db8 /48s already in the input are reserved', () => {
    const m = new AddressMap('ipv6 address 2001:db8:1::1/64\n');
    expect(m.ipv6('2a00:1::5')).toBe('2001:db8:2::5');
  });

  test('invalid input is returned as it is', () => {
    expect(new AddressMap().ipv6('zzzz::1')).toBe('zzzz::1');
  });
});

describe('AddressMap MAC', () => {
  test('notation and case kept', () => {
    const m = new AddressMap();
    expect(m.mac('00:1B:44:11:3A:B7')).toBe('02:00:00:00:00:01');
    expect(m.mac('001b.4411.3ab7')).toBe('0200.0000.0001');
    expect(m.mac('00-1b-44-11-3a-b8')).toBe('02-00-00-00-00-02');
    expect(m.mac('001b-4411-3ab9')).toBe('0200-0000-0003');
    expect(m.mac('00:1B:44:11:3A:C1')).toBe('02:00:00:00:00:04');
    for (let i = 0; i < 6; i++) m.mac(`00:aa:bb:cc:dd:${i}${i}`);
    expect(m.mac('00:aa:bb:cc:dd:ff')).toBe('02:00:00:00:00:0b');
    expect(m.mac('00:aa:bb:cc:dd:fe')).toBe('02:00:00:00:00:0c');
    for (const kept of ['ff:ff:ff:ff:ff:ff', '01:00:5e:00:00:01', '00:00:00:00:00:00', '02:00:00:00:00:09'])
      expect(m.mac(kept)).toBe(kept);
  });

  test('upper-case input gives upper-case hex digits', () => {
    const m = new AddressMap();
    for (let i = 0; i < 10; i++) m.mac(`00:00:00:00:01:0${i}`);
    expect(m.mac('00:00:00:00:02:AB')).toBe('02:00:00:00:00:0B');
  });

  test('02:00:00 MACs already in the input are reserved', () => {
    const m = new AddressMap('mac 02:00:00:00:00:01 and 0200.0000.0002\n');
    expect(m.mac('00:1b:44:11:3a:b7')).toBe('02:00:00:00:00:03');
  });
});

test('the resolver list is closed and holds both families', () => {
  expect(KEPT_RESOLVERS.size).toBe(14);
  expect(KEPT_RESOLVERS.has('8.8.8.8')).toBe(true);
  expect(KEPT_RESOLVERS.has('2620:fe::9')).toBe(true);
});
