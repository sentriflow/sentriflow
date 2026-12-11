/** Complete ArubaOS global settings. Leave SNMP credentials and profile bodies in their original scope. */
export function wlcBoundary(id: string): boolean {
  if (/^snmp-server (?:enable trap|trap (?:wlsxAPDeauthContainment|coldStart|authenticationFailure))$/i.test(id)) return true;
  if (/^vlan-name [a-z0-9][a-z0-9_.-]*$/i.test(id)) return true;
  const vlan = /^controller-ip vlan ([1-9]\d{0,3})$/i.exec(id);
  return !!vlan?.[1] && Number(vlan[1]) <= 4094;
}
