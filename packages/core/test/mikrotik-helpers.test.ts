// MikroTik RouterOS helpers: property parsing against real `/export` output.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { MikroTikRouterOSSchema } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import {
    getAddCommands,
    getBgpRemoteAs,
    getCommandText,
    getComment,
    getConnectionStates,
    getName,
    hasProperty,
    isDisabledResource,
    parseProperty,
} from '../src/helpers/mikrotik';

const parse = (config: string): ConfigNode[] => new SchemaAwareParser({ vendor: MikroTikRouterOSSchema }).parse(config);

const firstAdd = (config: string): ConfigNode => {
    const section = parse(config)[0];
    const cmd = section ? getAddCommands(section)[0] : undefined;
    if (!cmd) throw new Error('no add command');
    return cmd;
};

describe('parseProperty', () => {
    test('matches the whole property name, not a suffix of another one', () => {
        const cmd = 'set [ find default-name=ether1 ] comment=WAN';
        expect(parseProperty(cmd, 'name')).toBeUndefined();
        expect(parseProperty('add chain=srcnat out-interface-list=WAN', 'out-interface')).toBeUndefined();
        expect(parseProperty('add dst-address=10.0.0.0/8', 'address')).toBeUndefined();
        expect(parseProperty('set ddns-enabled=yes', 'enabled')).toBeUndefined();
        expect(parseProperty('add address=10.0.0.1/24 interface=ether2', 'address')).toBe('10.0.0.1/24');
    });

    test('an empty quoted value is empty, not a pair of quotes', () => {
        expect(parseProperty('set winbox address="" port=8291', 'address')).toBe('');
        expect(parseProperty('set winbox address="" port=8291', 'port')).toBe('8291');
    });

    test('quoted values may contain spaces and escaped quotes', () => {
        expect(parseProperty('add comment="uplink \\"A\\" side" name=x', 'comment')).toBe('uplink \\"A\\" side');
        expect(parseProperty(`set note='hello world'`, 'note')).toBe('hello world');
    });

    test('property names are matched literally', () => {
        expect(parseProperty('add remoteXaddress=1.1.1.1', 'remote.address')).toBeUndefined();
        expect(parseProperty('add a=1', '(a|b)')).toBeUndefined();
        expect(hasProperty('add input.filter=bgp-in', 'input.filter')).toBe(true);
        expect(hasProperty('add output.filter-chain=bgp-out', 'output.filter')).toBe(false);
    });
});

describe('quoted values hide the text inside them', () => {
    test('a property named inside another quoted value is not read', () => {
        const cmd = 'add action=drop chain=input comment="note disabled=yes on backup router"';
        expect(parseProperty(cmd, 'disabled')).toBeUndefined();
        expect(hasProperty(cmd, 'disabled')).toBe(false);
        expect(isDisabledResource(cmd)).toBe(false);
        expect(parseProperty('add name=monitoring comment="security=private planned" addresses=0.0.0.0/0', 'security')).toBeUndefined();
        expect(parseProperty('add action=drop chain=input comment="disabled=yes"', 'disabled')).toBeUndefined();
    });

    test('the requested property is still read when another value quotes it', () => {
        const cmd = 'add comment="protocol=udp only" action=drop protocol=tcp';
        expect(parseProperty(cmd, 'protocol')).toBe('tcp');
        expect(parseProperty(cmd, 'comment')).toBe('protocol=udp only');
        expect(hasProperty(cmd, 'protocol')).toBe(true);
        expect(isDisabledResource('add comment="x" disabled=yes')).toBe(true);
    });

    test('escaped quotes do not end a quoted value', () => {
        const cmd = 'add comment="say \\"hi disabled=yes\\" now" name=x';
        expect(parseProperty(cmd, 'disabled')).toBeUndefined();
        expect(parseProperty(cmd, 'name')).toBe('x');
        expect(parseProperty(cmd, 'comment')).toBe('say \\"hi disabled=yes\\" now');
        // A value ending in an escaped backslash still closes the string.
        expect(parseProperty('add comment="path\\\\" disabled=yes', 'disabled')).toBe('yes');
    });

    test('properties inside [ find ... ] are still read', () => {
        expect(parseProperty('set [ find default-name=ether1 ] comment="a name=b"', 'default-name')).toBe('ether1');
        expect(parseProperty('set [ find default-name=ether1 ] comment="a name=b"', 'name')).toBeUndefined();
    });

    test('RouterOS 7 dotted shorthand inside a quoted value is not expanded or read', () => {
        const text = getCommandText('add comment="x .y=1 remote.as=9" remote.address=1.1.1.1 .as=65001 local.role=ebgp');
        expect(parseProperty(text, 'remote.as')).toBe('65001');
        expect(parseProperty(text, 'remote.y')).toBeUndefined();
    });

    test('long runs of quotes and backslashes stay fast', () => {
        const start = Date.now();
        parseProperty('add .a=1 ' + '"'.repeat(40000) + ' x=1', 'x');
        parseProperty('add comment="' + '\\'.repeat(50001), 'comment');
        hasProperty('add comment="' + 'a disabled=yes '.repeat(5000), 'disabled');
        expect(Date.now() - start).toBeLessThan(500);
    });
});

describe('getCommandText', () => {
    test('joins export continuation lines', () => {
        const cmd = firstAdd(`/ip firewall filter
add action=drop chain=input comment="defconf: drop invalid" \\
    connection-state=invalid
`);
        expect(getCommandText(cmd)).toBe('add action=drop chain=input comment="defconf: drop invalid" connection-state=invalid');
        expect(getConnectionStates(cmd)).toEqual(['invalid']);
    });

    test('joins several continuation lines and a string split mid-word', () => {
        const cmd = firstAdd(`/ip address
add address=10.0.0.1/24 comment="a very long comm\\
    ent" interface=\\
    ether2 network=10.0.0.0
`);
        expect(getCommandText(cmd)).toBe('add address=10.0.0.1/24 comment="a very long comment" interface=ether2 network=10.0.0.0');
        expect(getComment(cmd)).toBe('a very long comment');
    });

    test('expands the RouterOS 7 dotted shorthand (remote.address=... .as=...)', () => {
        const cmd = firstAdd(`/routing bgp connection
add as=65000 local.role=ebgp name=peer1 remote.address=192.0.2.1 \\
    .as=65001 routing-table=main
`);
        expect(getCommandText(cmd)).toContain('remote.as=65001');
        expect(getBgpRemoteAs(cmd)).toBe('65001');
        expect(getName(cmd)).toBe('peer1');
    });

    test('a section header is returned unchanged; its commands are not continuations', () => {
        const section = parse(`/ip firewall filter
add action=accept chain=input
`)[0];
        expect(section).toBeDefined();
        if (!section) return;
        expect(getCommandText(section)).toBe('/ip firewall filter');
    });

    test('quoted values that look like shorthand are left alone', () => {
        expect(getCommandText('add remote.address=1.1.1.1 comment=" .as=1"')).toBe('add remote.address=1.1.1.1 comment=" .as=1"');
    });
});
