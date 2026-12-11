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

/** Restrict the entire run, since all three headers can also own flat commands. */
export function iosRequired(id: string): Pick<RegExp, 'test'> | undefined {
  if (/^redundancy$/i.test(id)) {
    return /^(?:(?:cdp|lldp) run|no cdp log mismatch duplex|ip tcp synwait-time (?:[5-9]|[1-9]\d|[12]\d\d|300))$/i;
  }
  if (/^ip vrf [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return vrfCommands;
  }
  if (/^interface GigabitEthernet\d+(?:\/\d+){1,3}$/i.test(id)) {
    return /^ip nat inside source route-map [\w.-]+ (?:interface GigabitEthernet\d+(?:\/\d+){1,3}|pool [\w.-]+)(?: vrf [\w.-]+)?(?: overload)?$/i;
  }
  return undefined;
}
