import { isValidIPv4 } from '../ip/extractor';

/** Complete ArubaOS global settings for rule placement only. */
export function wlcBoundary(id: string): boolean {
  if (/^snmp-server (?:enable trap|trap (?:wlsxAPDeauthContainment|coldStart|authenticationFailure))$/i.test(id)) return true;
  if (/^vlan-name [a-z0-9][a-z0-9_.-]*$/i.test(id)) return true;
  if (/^snmp-server community "[a-z0-9]+"$/i.test(id)) return true;
  const host = /^snmp-server host ([0-9.]+) version (?:1|2c) [a-z0-9]+ udp-port 162$/i.exec(id);
  if (host?.[1]) return isValidIPv4(host[1]);
  const vlan = /^controller-ip vlan ([1-9]\d{0,3})$/i.exec(id);
  return !!vlan?.[1] && Number(vlan[1]) <= 4094;
}
