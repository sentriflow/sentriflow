import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';
import { isValidIPv4, isValidSubnet } from '../ip/extractor';

/** Only complete global routing commands can follow an empty interface. */
const eosInterface = {
  test(id: string): boolean {
    if (/^(?:no )?ip routing$/i.test(id)) return true;
    const route = /^ip route ([\d.]+\/\d{1,2}) (Ethernet[1-9]\d*|[\d.]+)(?: ([1-9]\d{0,2})| tag ([1-9]\d{0,9}))?$/i.exec(id);
    if (!route?.[1] || !route[2] || !isValidSubnet(route[1])) return false;
    if (route[4]) return isValidIPv4(route[2]) && Number(route[4]) <= 0xffffffff;
    return (/^Ethernet/i.test(route[2]) || isValidIPv4(route[2])) && (!route[3] || Number(route[3]) <= 255);
  },
};

const eosHosts = {
  test(id: string): boolean {
    const host = /^ip route vrf [a-z0-9][\w.-]* ([\d.]+) 255\.255\.255\.255 Null0$/i.exec(id);
    return !!host?.[1] && isValidIPv4(host[1]);
  },
};

const eosNames = {
  test(id: string): boolean {
    return /^hostname [a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(id) ||
      /^ip domain-name (?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(id);
  },
};

const eosCommunities = {
  test(id: string): boolean {
    const list = /^ip community-list [a-z][\w.-]* permit (\d{1,5}:\d{1,5}(?: \d{1,5}:\d{1,5})*)$/i.exec(id);
    return !!list?.[1] && list[1].split(/[ :]/).every(part => Number(part) <= 65535);
  },
};

// Keep each run restricted to independently global peers. A route names
// its own VRF, which need not be the last empty definition in the file.
export function eosRequired(id: string): Pick<RegExp, 'test'> | undefined {
  if (/^interface (?:Management\d+|Ethernet[1-9]\d*(?:\/\d+){0,2})$/i.test(id)) return eosInterface;
  if (/^vrf definition [a-z0-9][\w.-]*$/i.test(id)) return eosHosts;
  if (/^logging level ZTP informational$/i.test(id)) return eosNames;
  const prefix = /^ip prefix-list [a-z][\w.-]* seq [1-9]\d{0,4} permit ([\d.]+\/\d{1,2})$/i.exec(id);
  return prefix?.[1] && isValidSubnet(prefix[1]) ? eosCommunities : undefined;
}

const ssl = /^ssl profile [a-z0-9][\w.-]*$/i;

function stunBody(mode: ConfigNode): boolean {
  const items = mode.children;
  if (/^server$/i.test(mode.id)) {
    return items.length >= 2 && items.every((item, i) => !item.children.length &&
      (i === items.length - 1 ? ssl.test(item.id) : /^local-interface Ethernet[1-9]\d*(?:\/\d+){0,2}$/i.test(item.id)));
  }
  return /^client$/i.test(mode.id) && items.length > 0 && items.every(profile => {
    const [ip, tls] = profile.children;
    if (!/^server-profile [a-z0-9][\w.-]*$/i.test(profile.id) || profile.children.length !== 2 ||
        !ip || !tls || ip.children.length || tls.children.length || !ssl.test(tls.id)) return false;
    const address = /^ip address ([\d.]+)$/i.exec(ip.id)?.[1];
    return !!address && isValidIPv4(address);
  });
}

// STUN has its own global mode. Require both separators and every physical
// line of the indented block. Neither separator establishes a following peer.
export function eosRouterGlobals(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const lines = doc.lines();
  const roots = doc.topLevel();
  for (const [i, stun] of roots.entries()) {
    if (!/^stun$/i.test(stun.id) || stun.indent || stun.children.length !== 1) continue;
    const router = roots[i - 1];
    const mode = stun.children[0];
    if (!router || router.type !== 'section' || router.blockDepth !== 0 || router.indent || router.children.length ||
        !/^router traffic-engineering$/i.test(router.id) || !mode || !mode.indent || !stunBody(mode)) continue;
    let at = router.loc.startLine;
    const present = (node: ConfigNode): boolean => {
      const line = at++;
      const raw = lines[line - table.first];
      return raw !== undefined && node.loc.startLine === line && table.statementAt(line) === node && !node.block && !node.placedBy &&
        !node.lexicalScope && (raw === node.rawText || raw + '\r' === node.rawText);
    };
    const complete = (node: ConfigNode): boolean => node.type === 'command' && present(node) &&
      node.children.every(child => child.indent === node.indent + mode.indent && complete(child));
    const separator = (line: number): boolean => lines[line - table.first] === '!' && table.kind(line) === 'comment';
    if (!present(router) || !separator(at)) continue;
    at++;
    if (complete(stun) && separator(at)) confirmed.add(stun);
  }
}
