import { isValidIPv4 } from '../ip/extractor';

/** Complete standard numbered ACL entries with an explicit source selector. */
export function iosBoundary(id: string): boolean {
  const entry = /^access-list (?:[1-9]\d?|1[3-9]\d\d) (?:permit|deny) (?:any|([\d.]+) ([\d.]+))$/i.exec(id);
  if (!entry) return false;
  return !entry[1] || (isValidIPv4(entry[1]) && !!entry[2] && isValidIPv4(entry[2]));
}

/** Restrict the entire run, since all three headers can also own flat commands. */
export function iosRequired(id: string): RegExp | undefined {
  if (/^redundancy$/i.test(id)) {
    return /^(?:(?:cdp|lldp) run|no cdp log mismatch duplex|ip tcp synwait-time (?:[5-9]|[1-9]\d|[12]\d\d|300))$/i;
  }
  if (/^ip vrf [a-z0-9][a-z0-9_.-]*$/i.test(id)) {
    return /^ip domain name (?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
  }
  if (/^interface GigabitEthernet\d+(?:\/\d+){1,3}$/i.test(id)) {
    return /^ip nat inside source route-map [\w.-]+ (?:interface GigabitEthernet\d+(?:\/\d+){1,3}|pool [\w.-]+)(?: vrf [\w.-]+)?(?: overload)?$/i;
  }
  return undefined;
}
