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
