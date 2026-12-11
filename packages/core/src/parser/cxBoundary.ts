import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import { hasIndentedFollower, matchesSource, type LineTable } from './lines';
import { isValidIPv4 } from '../ip/extractor';

// A complete local account setting has no body. Still require a global
// command on each following line, including after a redacted ciphertext.
const globals = [
  /^clock timezone (?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)\/[a-z]+(?:[_-][a-z]+)*$/i,
  /^module [1-9]\/(?:[1-9]|1[0-2]) product-number [a-z0-9]{6}$/i,
  /^(?:no ip icmp redirect|profile leaf)$/i,
];
const cxCommands = { test: (id: string) => globals.some(pattern => pattern.test(id)) };

export function cxRequired(id: string): Pick<RegExp, 'test'> | undefined {
  if (/^user [a-z0-9_.-]+ group (?:administrators|operators) password ciphertext (?:[a-z0-9+/]+={0,2}|\*+|<[a-z]+>)$/i.test(id)) {
    return cxCommands;
  }
  const host = /^snmp-server host ([\d.]+) trap version v2c community [a-z0-9_.-]+$/i.exec(id);
  if ((host?.[1] && isValidIPv4(host[1])) || /^snmp-server community (?:[a-z0-9_.-]+|<[a-z]+>)$/i.test(id)) {
    return cxSnmpCommands;
  }
  return undefined;
}

const cxSnmpCommands = {
  test(id: string): boolean {
    const route = /^ip route 0\.0\.0\.0\/0 ([\d.]+)$/i.exec(id);
    return route?.[1] ? isValidIPv4(route[1]) : /^https-server vrf default$/i.test(id);
  },
};

// AOS-Switch emits complete SNMPv3 settings at global scope. Do not
// generalise this evidence to other commands or to CX's different syntax.
const switchSnmpCommands = /^snmpv3 (?:user "[a-z0-9_.-]+" auth sha "[a-z0-9_.-]{8,}" priv aes "[a-z0-9_.-]{8,}"|engineid "(?:[a-f0-9]{2}:){11}[a-f0-9]{2}")$/i;

export function switchSnmpRequired(id: string): RegExp | undefined {
  const host = /^snmp-server host ([\d.]+) community "[a-z0-9_.-]+" trap-level critical$/i.exec(id);
  if ((host?.[1] && isValidIPv4(host[1])) || /^snmp-server community "[a-z0-9_.-]+" operator$/i.test(id)) {
    return switchSnmpCommands;
  }
  return undefined;
}

// Only the exact physical sequence can join an empty section to these
// global peers. In particular a clipped CLI body cannot establish Central.
export function cxPeers(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const lines = doc.lines();
  const source = (node: ConfigNode) => !node.placedBy && matchesSource(node, node.loc.startLine, lines, table);
  const separator = (at: number): boolean => lines[at - table.first] === '!' && table.kind(at) === 'comment';
  let next: number | undefined;
  let expected: 'https' | 'session' | 'central' | undefined;
  for (const node of doc.topLevel()) {
    const at = node.loc.startLine;
    const kind = expected;
    const adjacent = next === at;
    expected = undefined;
    if (node.indent || !source(node)) continue;
    if (node.type === 'section' && node.blockDepth === 0 && !node.children.length) {
      next = at + 1;
      if (/^ntp enable$/i.test(node.id)) expected = 'session';
      else if (separator(next)) {
        const vlan = /^interface vlan ([1-9]\d{0,3})$/i.exec(node.id);
        if (vlan?.[1] && Number(vlan[1]) <= 4094) expected = 'https';
        if (/^aaa authentication login console group tacacs local$/i.test(node.id)) expected = 'central';
        next++;
      }
      continue;
    }
    if (!adjacent || !kind || node.type !== 'command') continue;
    if (kind === 'https') {
      if (!node.children.length && !hasIndentedFollower(lines, table, at) && /^https-server vrf default$/i.test(node.id)) confirmed.add(node);
      continue;
    }
    const child = node.children[0];
    if (node.children.length !== 1 || !child?.indent || child.loc.startLine !== at + 1 ||
        child.type !== 'command' || child.children.length || !source(child)) continue;
    const timeout = /^timeout (0|[1-9]\d{0,3})$/i.exec(child.id);
    if (kind === 'session' && /^cli-session$/i.test(node.id) && timeout && Number(timeout[1]) <= 4320 &&
        separator(at + 2) && !hasIndentedFollower(lines, table, at + 1)) {
      confirmed.add(node);
      next = at + 3;
      while (separator(next)) next++;
      expected = 'central';
    } else if (kind === 'central' && /^aruba-central$/i.test(node.id) && /^disable$/i.test(child.id)) {
      const after = table.statementAt(at + 2);
      if (after && !after.indent && after.type === 'section' && after.blockDepth === 0 && source(after)) confirmed.add(node);
    }
  }
}

// AOS-Switch lifts both exits out of the key chain. Match each exit to
// its own indentation and source line without promoting either exit.
export function switchKeyChains(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const roots = doc.topLevel();
  const lines = doc.lines();
  for (const [i, chain] of roots.entries()) {
    if (chain.indent || !/^key-chain "[a-z0-9_.-]+"$/i.test(chain.id)) continue;
    const aaa = roots[i - 1];
    const key = chain.children[0];
    const value = key?.children[0];
    const inner = roots[i + 1];
    const outer = roots[i + 2];
    if (!aaa || aaa.indent || aaa.type !== 'section' || aaa.blockDepth !== 0 || aaa.children.length ||
        !/^aaa port-access supplicant [1-9]\d? identity "[a-z0-9_.-]+" (?:encrypted-)?secret "[a-z0-9_./+=-]+"$/i.test(aaa.id) ||
        chain.children.length !== 1 || !key?.indent || !/^key [1-9]\d?$/i.test(key.id) ||
        key.children.length !== 1 || !value || value.indent <= key.indent || value.children.length ||
        !/^(?:key-string|encrypted-key) "[a-z0-9_./+=-]+"$/i.test(value.id) ||
        !inner || !outer || inner.indent !== value.indent || outer.indent !== key.indent ||
        ![inner, outer].every(exit => /^exit$/i.test(exit.id) && !exit.children.length)) continue;
    if ([aaa, chain, key, value, inner, outer].every((node, offset) => {
      return (offset === 0 || node.type === 'command') && !node.placedBy &&
        matchesSource(node, aaa.loc.startLine + offset, lines, table);
    }) && !hasIndentedFollower(lines, table, outer.loc.startLine)) confirmed.add(chain);
  }
}
