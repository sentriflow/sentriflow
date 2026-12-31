import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';
import { isValidIPv4 } from '../ip/extractor';

/** A standard numbered ACL is one command, including implicit host masks and logging. */
export function iosBoundary(id: string): boolean {
  const entry = /^access-list (?:[1-9]\d?|1[3-9]\d\d) (?:permit|deny) (?:any|host ([\d.]+)|([\d.]+)(?: ([\d.]+))?)(?: log)?$/i.exec(id);
  if (!entry) return false;
  return entry.slice(1).every(address => address === undefined || isValidIPv4(address));
}

/** An IPv4-mapped prefix includes the 96 fixed bits before its dotted address. */
export function iosInlineAcl(id: string): boolean {
  const mapped = /^ipv6 access-list standard [a-z][\w.-]* (?:permit|deny) ::ffff:([\d.]+)\/(?:9[6-9]|1[01]\d|12[0-8])$/i.exec(id);
  return !!mapped?.[1] && isValidIPv4(mapped[1]);
}

// These settings cannot be VRF subcommands. Test every statement in the
// run separately, including the credential form, without changing its scope.
const vrfGlobals = [
  /^ip domain name (?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i,
  /^(?:subscriber templating|multilink bundle-name authenticated|spanning-tree extend system-id)$/i,
  /^license udi pid [a-z0-9][a-z0-9-]*(?:\/[a-z0-9-]+)? sn [a-z0-9]{11}$/i,
  /^username [a-z0-9][a-z0-9_.-]* privilege (?:[0-9]|1[0-5]) password 0 [a-z0-9]{1,25}$/i,
];
const vrfCommands = { test: (id: string) => vrfGlobals.some(pattern => pattern.test(id)) };

const redundancyCommands = /^(?:(?:cdp|lldp) run|no cdp log mismatch duplex|ip tcp synwait-time (?:[5-9]|[1-9]\d|[12]\d\d|300))$/i;

// A physical separator after an empty line or control-plane mode is not an exit.
// Only certify consecutive global declarations that cannot be subcommands there.
const modeEndpoints = {
  test(id: string): boolean {
    const source = /^ntp source (vlan|loopback)(\d{1,10})$/i.exec(id);
    if (source) {
      const n = Number(source[2]);
      return source[1]!.toLowerCase() === 'vlan' ? n >= 1 && n <= 4094 : n <= 2147483647;
    }
    const ntp = /^ntp server (?:vrf \w[\w.-]{0,127} )?([\d.]+)(?: key ([1-9]\d{0,4}))?(?: prefer)?$/i.exec(id);
    if (ntp?.[2] && Number(ntp[2]) > 65535) return false;
    const log = /^logging host ([\d.]+)(?: vrf \w[\w.-]{0,127})?$/i.exec(id);
    const dns = /^ip name-server (?:vrf \w[\w.-]{0,127} )?([\d.]+(?: [\d.]+)*)$/i.exec(id);
    const aaa = /^(?:tacacs|radius)-server host ([\d.]+)(?: key 7 [0-9a-f]+)?$/i.exec(id);
    const addresses = ntp?.[1] ?? log?.[1] ?? dns?.[1] ?? aaa?.[1];
    return !!addresses && addresses.split(' ').every(isValidIPv4);
  },
};

function contiguousMask(mask: string): boolean {
  if (!isValidIPv4(mask)) return false;
  // The inverse of a contiguous mask is a run of low bits set.
  const inverse = ~mask.split('.').reduce((bits, octet) => (bits << 8) | Number(octet), 0);
  return (inverse & (inverse + 1)) === 0;
}

const trackedRoutes = {
  test(id: string): boolean {
    const route = /^ip route (?:vrf [a-z0-9][\w.-]* )?([\d.]+) ([\d.]+) ([\d.]+)(?: tag ([1-9]\d{0,9}))? track (?:[1-9]\d{0,2}|1000)$/i.exec(id);
    return !!route?.[1] && !!route[2] && !!route[3] && isValidIPv4(route[1]) && contiguousMask(route[2]) &&
      isValidIPv4(route[3]) && (!route[4] || Number(route[4]) <= 4294967295);
  },
};

const iosZonePeers = { test: () => false };
export const iosAclPeers = { test: () => false };
const zonePair = /^zone-pair security [a-z][\w.-]* source [a-z][\w.-]* destination [a-z][\w.-]*$/i;
const ipv6Acl = /^ipv6 access-list (standard|extended) [a-z][\w.-]*$/i;

/** Restrict the entire run, since these headers can also own flat commands. */
export function iosRequired(id: string, nextLine?: string): Pick<RegExp, 'test'> | undefined {
  if (iosBoundary(id)) return iosAclPeers;
  if (nextLine === '!') {
    const vty = /^line vty (\d{1,2})(?: (\d{1,2}))?$/i.exec(id);
    if (/^(?:control-plane|line (?:aux|con(?:sole)?) 0)$/i.test(id) ||
        vty && (!vty[2] || Number(vty[1]) <= Number(vty[2]))) return modeEndpoints;
  }
  if (/^class-map type inspect [a-z][\w.-]*$/i.test(id)) return iosZonePeers;
  const track = /^track ([1-9]\d{0,2}) ip sla ([1-9]\d{0,9}) reachability$/i.exec(id);
  if (track && Number(track[1]) <= 500 && Number(track[2]) <= 2147483647) return trackedRoutes;
  if (/^crypto pki certificate chain [a-z0-9][a-z0-9_.-]*$/i.test(id)) return certificateCommands;
  const map = /^crypto map [a-z0-9][\w.-]* ([1-9]\d{0,4}) ipsec-isakmp dynamic [a-z0-9][\w.-]*$/i.exec(id);
  if (map?.[1] && Number(map[1]) <= 65535) return iosCryptoPeers;
  const key = /^crypto isakmp key [a-z0-9_.-]+ address ([\d.]+) ([\d.]+)$/i.exec(id);
  if (key?.[1] && key[2] && isValidIPv4(key[1]) && contiguousMask(key[2])) return iosCryptoPeers;
  if (/^redundancy$/i.test(id)) {
    return redundancyCommands;
  }
  if (/^ip vrf [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return vrfCommands;
  }
  if (/^interface GigabitEthernet\d+(?:\/\d+){1,3}$/i.test(id)) {
    return /^ip nat inside source route-map [\w.-]+ (?:interface GigabitEthernet\d+(?:\/\d+){1,3}|pool [\w.-]+)(?: vrf [\w.-]+)?(?: overload)?$/i;
  }
  return undefined;
}

const certificateCommands = {
  test: (id: string) => vrfCommands.test(id) || /^diagnostic bootup level minimal$/i.test(id),
};

// Only a verified block can continue this run. No flat command qualifies.
const iosCryptoPeers = { test: () => false };
const keyring = /^crypto keyring [a-z0-9][a-z0-9_.-]*$/i;

/** An IOS peer must have a complete body and a visible end. Never confirm a key operand. */
export function iosPeerEnd(node: ConfigNode, lines: readonly string[], table: LineTable, required: Pick<RegExp, 'test'>): number | undefined {
  if (node.type !== 'command' || node.placedBy) return;
  const [first, second] = node.children;
  if (!first) return;
  if (required === iosZonePeers) {
    if (second || !zonePair.test(node.id) || !/^service-policy type inspect [a-z][\w.-]*$/i.test(first.id)) return;
  } else if (required === iosAclPeers) {
    const kind = ipv6Acl.exec(node.id)?.[1]?.toLowerCase();
    if (!kind || second || !(kind === 'standard' ? /^deny any$/i : /^deny ipv6 any any$/i).test(first.id)) return;
  } else if (required === iosCryptoPeers) {
    if (!second || lines[node.loc.startLine - table.first - 1] !== '!') return;
    if (keyring.test(node.id)) {
      const peer = /^pre-shared-key address ([\d.]+) key [a-z0-9_.-]+$/i.exec(first.id);
      const local = /^local-address ([\d.]+)$/i.exec(second.id);
      if (node.children.length !== 2 || !peer?.[1] || !isValidIPv4(peer[1]) ||
          (!(local?.[1] && isValidIPv4(local[1])) && !/^local-address TenGigabitEthernet\d+\/\d+$/i.test(second.id))) return;
    } else {
      const map = /^crypto dynamic-map [a-z0-9][\w.-]* ([1-9]\d{0,4})$/i.exec(node.id);
      const third = node.children[2];
      if (!map?.[1] || Number(map[1]) > 65535 || node.children.length > 3 ||
          !/^match address [a-z][\w.-]*$/i.test(first.id) || !/^set transform-set [a-z0-9][\w.-]*$/i.test(second.id) ||
          (third && !/^set pfs group(?:1|2|5|14|15|16|19|20|21|24)$/i.test(third.id))) return;
    }
  } else if (required !== redundancyCommands || node.children.length > 2) {
    return;
  } else if (/^transceiver type all$/i.test(node.id)) {
    if (second || !/^monitoring$/i.test(first.id)) return;
  } else {
    if (!keyring.test(node.id)) return;
    const local = /^local-address ([\d.]+)$/i.exec(first.id);
    if (!local?.[1] || !isValidIPv4(local[1])) return;
    if (second) {
      const peer = /^pre-shared-key address ([\d.]+) key [a-z0-9_.-]+$/i.exec(second.id);
      if (!peer?.[1] || !isValidIPv4(peer[1])) return;
    }
  }
  let at = node.loc.startLine + 1;
  for (const child of node.children) {
    const raw = lines[at - table.first];
    if (!child.indent || child.indent !== first.indent || child.type !== 'command' || child.children.length ||
        child.placedBy || child.lexicalScope || child.block || child.loc.startLine !== at || table.statementAt(at) !== child ||
        raw === undefined || (raw !== child.rawText && raw + '\r' !== child.rawText)) return;
    at++;
  }
  const end = lines[at - table.first];
  if (end === '!' && table.kind(at) === 'comment') return at + 1;
  if (required === iosCryptoPeers) return;
  const next = table.statementAt(at);
  if (required === iosZonePeers || required === iosAclPeers) {
    // A single indented policy can finish at physical EOF. Otherwise
    // require another visible, same-family peer or the separator above.
    if (required === iosZonePeers && !next) {
      for (let i = at - table.first; i < lines.length; i++) {
        if (lines[i]?.trim()) return;
      }
      return at;
    }
    const peer = required === iosZonePeers ? zonePair : ipv6Acl;
    if (next && !next.indent && next.type === 'command' && !next.placedBy && !next.block && !next.lexicalScope &&
        peer.test(next.id) && end === next.id && (end === next.rawText || end + '\r' === next.rawText)) return at;
    return;
  }
  if (next && !next.indent && keyring.test(next.id) && end?.trimEnd() === next.id && (end === next.rawText || end + '\r' === next.rawText)) return at;
  return;
}
