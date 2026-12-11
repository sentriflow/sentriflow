import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';

/** The bare VRP SNMP switch occupies a single line. Children still disqualify it. */
export function vrpNxBoundary(vendor: string, id: string): boolean {
  return vendor === 'huawei-vrp' && /^snmp-agent$/i.test(id);
}

/** These headers can own commands. Require independent evidence on every following line. */
export function vrpNxRequired(vendor: string, id: string): RegExp | undefined {
  if (vendor === 'huawei-vrp' && /^diffserv domain [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return /^drop-profile [a-z0-9][a-z0-9_.-]*$/i;
  }
  if (vendor !== 'cisco-nxos') return undefined;
  if (/^ip access-list [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return /^ntp (?:authenticate|access-group (?:match-all|(?:peer|query-only|serve|serve-only) [a-z0-9][a-z0-9_.-]*))$/i;
  }
  if (/^line vty$/i.test(id)) {
    return /^boot (?:nxos|kickstart|system) bootflash:\/(?:\/sup-[12]\/)?[a-z0-9][a-z0-9_.-]*\.bin$/i;
  }
  if (/^vrf context [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return /^hardware access-list tcam region (?:arp-ether|copp|racl) (?:256|512|1024|2048|4096)(?: double-wide)?$/i;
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
