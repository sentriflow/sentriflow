import { isValidIPv4 } from '../ip/extractor';
import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';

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
