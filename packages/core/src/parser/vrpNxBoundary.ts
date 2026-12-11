import type { ConfigDocument } from '../engine/document';
import { isValidIPv4, isValidSubnet } from '../ip/extractor';
import type { ConfigNode } from '../types/ConfigNode';
import { hasIndentedFollower, matchesSource, type LineTable } from './lines';

/** The bare VRP SNMP switch occupies a single line. Children still disqualify it. */
export function vrpNxBoundary(vendor: string, id: string): boolean {
  return vendor === 'huawei-vrp' && /^snmp-agent$/i.test(id);
}

// Recognize only complete global forms. An ACL can still own unrelated
// commands, so the caller checks each line without changing parser placement.
const nxNtp = {
  test(id: string): boolean {
    if (/^ntp (?:authenticate|commit|distribute|source-interface mgmt0|access-group (?:match-all|(?:peer|query-only|serve|serve-only) [a-z0-9][a-z0-9_.-]*))$/i.test(id)) return true;
    const key = /^ntp (?:authentication-key ([1-9]\d{0,4}) md5 [a-z0-9_.-]{1,32}(?: [07])?|trusted-key ([1-9]\d{0,4}))$/i.exec(id);
    if (key) return Number(key[1] ?? key[2]) <= 65535;
    const peer = /^ntp (?:peer|server) ([\d.]+)(?: use-vrf [a-z0-9][a-z0-9_.-]*)?(?: key ([1-9]\d{0,4}))?(?: minpoll ([4-9]|1[0-7]))?(?: maxpoll ([4-9]|1[0-7]))?(?: prefer)?$/i.exec(id);
    return !!peer?.[1] && isValidIPv4(peer[1]) && Number(peer[2] ?? 1) <= 65535 &&
      Number(peer[3] ?? 4) <= Number(peer[4] ?? 17);
  },
};

// BGP filters are global peers of IPv6 ACLs. Accept a narrow subset of
// quoted patterns as data, never compiling configuration text as a regex.
const nxBgpFilter = {
  test(id: string): boolean {
    const entry = /^ip (as-path access-list|community-list (?:standard|expanded)) [a-z0-9][a-z0-9_.-]{0,62} seq [1-9]\d{0,7} permit (.+)$/i.exec(id);
    const value = entry?.[2];
    if (!value) return false;
    switch (entry?.[1]?.toLowerCase()) {
      case 'as-path access-list': return /^"_[1-9]\d{0,8}_"$/.test(value);
      case 'community-list expanded': return /^"_\d{1,5}:\d(?:\[0-9\]){4}_"$/.test(value);
      default: return /^\d{1,5}:\d{1,5}(?: \d{1,5}:\d{1,5})?$/.test(value) &&
        value.split(/[ :]/).every(part => Number(part) <= 65535);
    }
  },
};

/** These headers can own commands. Require independent evidence on every following line. */
export function vrpNxRequired(vendor: string, id: string): Pick<RegExp, 'test'> | undefined {
  if (vendor === 'huawei-vrp' && /^diffserv domain [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return /^drop-profile [a-z0-9][a-z0-9_.-]*$/i;
  }
  if (vendor !== 'cisco-nxos') return undefined;
  const map = /^route-map [a-z0-9][a-z0-9_.-]* permit ([1-9]\d{0,4})$/i.exec(id);
  if (map && Number(map[1]) <= 65535) return {
    test(value) {
      const route = /^ip route ([\d.]+\/\d{1,2}) null0$/i.exec(value);
      return !!route?.[1] && isValidSubnet(route[1]);
    },
  };
  if (/^ipv6 access-list [a-z0-9][a-z0-9_.-]*$/i.test(id)) return nxBgpFilter;
  if (/^ip access-list [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return nxNtp;
  }
  if (/^line vty$/i.test(id)) {
    return /^boot (?:nxos|kickstart|system) bootflash:\/(?:\/sup-[12]\/)?[a-z0-9][a-z0-9_.-]*\.bin$/i;
  }
  if (/^vrf context [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    const hardware = /^hardware access-list tcam region (?:arp-ether|copp|racl) (?:256|512|1024|2048|4096)(?: double-wide)?$/i;
    if (!/^vrf context management$/i.test(id)) return hardware;
    const management = /^(?:logging level sysmgr [0-7]|nxapi ssl (?:ciphers weak|protocols TLSv1))$/i;
    return { test: value => hardware.test(value) || management.test(value) };
  }
  return undefined;
}

// A filtered copy may retain the header and omit every policy setting.
export const vrpSslPolicy = /^ssl policy [a-z0-9][a-z0-9_.-]*$/i;

/** Resume after a complete, contiguous indented policy and its physical VRP separator. */
export function vrpSslEnd(node: ConfigNode, lines: readonly string[], table: LineTable): number | undefined {
  if (node.type !== 'command' || node.placedBy || !node.children.length) return undefined;
  let line = node.loc.startLine + 1;
  for (const child of node.children) {
    const raw = lines[line - table.first];
    if (raw === undefined || child.type !== 'command' || !child.indent || child.children.length ||
        child.block || child.lexicalScope !== undefined || child.placedBy || child.loc.startLine !== line ||
        table.statementAt(line) !== child || (raw !== child.rawText && raw + '\r' !== child.rawText)) return undefined;
    line++;
  }
  return lines[line - table.first] === '#' && table.kind(line) === 'comment' ? line + 1 : undefined;
}

// The parser attaches pathcost to the empty MST section and splits IP SLA at
// its nested VRF. Recover only contiguous, source-backed global peers.
export function nxResidualGlobals(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const roots = doc.topLevel();
  const lines = doc.lines();
  const intact = (node: ConfigNode, line: number) => matchesSource(node, line, lines, table);
  for (const [index, header] of roots.entries()) {
    let line = header.loc.startLine;
    if (header.indent || header.placedBy || !intact(header, line)) continue;
    const first = header.children[0];
    if (!first) continue;
    if (header.type === 'section' && header.blockDepth === 0 && /^spanning-tree mst configuration$/i.test(header.id) &&
        header.children.length === 1 && !first.indent && first.placedBy === 'schema' && !first.children.length &&
        /^spanning-tree pathcost method long$/i.test(first.id) && intact(first, line + 1)) {
      const guard = roots[index + 1];
      if (!guard || guard.indent || guard.placedBy !== 'schema' || guard.children.length ||
          !/^spanning-tree port type edge bpduguard default$/i.test(guard.id) || !intact(guard, line + 2) || hasIndentedFollower(lines, table, line + 2)) continue;
      confirmed.add(guard);
      const edge = roots[index + 2];
      if (edge && !edge.indent && !edge.placedBy && !edge.children.length && intact(edge, line + 3) && !hasIndentedFollower(lines, table, line + 3) &&
          /^spanning-tree port type edge default$/i.test(edge.id)) confirmed.add(edge);
      continue;
    }
    // An operation with missing or competing probe definitions cannot
    // establish the scope of a following schedule.
    if (header.type !== 'command' || !/^ip sla [1-9]\d{0,7}$/i.test(header.id) || header.children.length !== 1 ||
        !first.indent || first.placedBy || first.children.length || first.type !== 'command' || !intact(first, ++line)) continue;
    const echo = /^icmp-echo ([\d.]+) source-interface (?:Ethernet[1-9]\d*\/[1-9]\d*|loopback\d+)$/i.exec(first.id);
    if (!echo?.[1] || !isValidIPv4(echo[1])) continue;
    const vrf = roots[index + 1];
    if (!vrf || vrf.blockDepth !== 1 || vrf.indent !== first.indent || vrf.children.length || vrf.placedBy ||
        !/^vrf [a-z0-9][a-z0-9_.-]*$/i.test(vrf.id) || !intact(vrf, ++line)) continue;
    // A full dedent after sibling timers establishes the end of this operation.
    // Timers themselves remain nested. Never bridge an incomplete reaction.
    const run = [
      /^threshold [1-9]\d{0,6}$/i, /^timeout [1-9]\d{0,6}$/i, /^frequency [1-9]\d{0,4}$/i,
      /^ip sla schedule [1-9]\d{0,7} life forever start-time now$/i,
      /^ip sla reaction-trigger [1-9]\d{0,7} [1-9]\d{0,7}$/i,
      /^ip sla reaction-configuration [1-9]\d{0,7} react connectionLoss threshold-type consecutive [1-9]\d? action-type triggerOnly$/i,
    ];
    for (const [offset, pattern] of run.entries()) {
      const node = roots[index + 2 + offset];
      if (!node || node.type !== 'command' || node.indent !== (offset < 3 ? first.indent : 0) ||
          node.placedBy || node.children.length || !intact(node, ++line) || !pattern.test(node.id)) break;
      if (offset >= 3) {
        if (hasIndentedFollower(lines, table, line)) break;
        confirmed.add(node);
      }
    }
  }
}
