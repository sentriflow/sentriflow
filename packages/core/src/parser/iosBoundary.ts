import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';
import { isValidIPv4 } from '../ip/extractor';

/** Complete standard numbered ACL entries with an explicit source selector. */
export function iosBoundary(id: string): boolean {
  const entry = /^access-list (?:[1-9]\d?|1[3-9]\d\d) (?:permit|deny) (?:any|([\d.]+) ([\d.]+))$/i.exec(id);
  if (!entry) return false;
  return !entry[1] || (isValidIPv4(entry[1]) && !!entry[2] && isValidIPv4(entry[2]));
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

export const redundancyCommands = /^(?:(?:cdp|lldp) run|no cdp log mismatch duplex|ip tcp synwait-time (?:[5-9]|[1-9]\d|[12]\d\d|300))$/i;

function contiguousMask(mask: string): boolean {
  if (!isValidIPv4(mask)) return false;
  // The inverse of a contiguous mask is a run of low bits set.
  const inverse = ~mask.split('.').reduce((bits, octet) => (bits << 8) | Number(octet), 0);
  return (inverse & (inverse + 1)) === 0;
}

/** Restrict the entire run, since these headers can also own flat commands. */
export function iosRequired(id: string): Pick<RegExp, 'test'> | undefined {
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
export const iosCryptoPeers = { test: () => false };
const keyring = /^crypto keyring [a-z0-9][a-z0-9_.-]*$/i;

/** An IOS peer must have a complete body and a visible end. Never confirm a key operand. */
export function iosPeerEnd(node: ConfigNode, lines: readonly string[], table: LineTable, required: Pick<RegExp, 'test'>): number | undefined {
  if (node.type !== 'command' || node.placedBy) return;
  const [first, second] = node.children;
  if (!first) return;
  if (required === iosCryptoPeers) {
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
  } else if (node.children.length > 2) {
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
  if (next && !next.indent && keyring.test(next.id) && end?.trimEnd() === next.id && (end === next.rawText || end + '\r' === next.rawText)) return at;
  return;
}
