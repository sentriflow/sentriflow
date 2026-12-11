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

/** A global rate declaration includes the unit. Firewall references omit it. */
export const wlcContract = {
  test(id: string): boolean {
    const rate = /^cp-bandwidth-contract [a-z0-9][a-z0-9_-]* pps ([1-9]\d{0,5})$/i.exec(id);
    return !!rate && Number(rate[1]) <= 256000;
  },
};

/** Only complete, single-line Aruba settings can establish rule placement. */
export function arubaBoundary(vendor: string, id: string): boolean {
  if (vendor === 'aruba-aoscx') {
    const guard = /^spanning-tree bpdu-guard timeout ([1-9]\d{0,4})$/i.exec(id);
    return guard ? Number(guard[1]) <= 65535 :
      /^(?:(?:ssh server|snmp-server) vrf [a-z0-9][a-z0-9_.-]*|spanning-tree mode rpvst)$/i.test(id);
  }
  if (vendor !== 'aruba-aosswitch') return false;
  const idle = /^console idle-timeout serial-usb (0|[1-9]\d{0,3})$/i.exec(id);
  return idle ? Number(idle[1]) <= 7200 : /^logging command$/i.test(id);
}
