import { isValidIPv4 } from '../ip/extractor';

// A complete local account setting has no body. Still require a global
// command on each following line, including after a redacted ciphertext.
const globals = [
  /^clock timezone (?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)\/[a-z]+(?:[_-][a-z]+)*$/i,
  /^module [1-9]\/(?:[1-9]|1[0-2]) product-number [a-z0-9]{6}$/i,
  /^(?:no ip icmp redirect|profile leaf)$/i,
];
const cxCommands = { test: (id: string) => globals.some(pattern => pattern.test(id)) };

export function cxRequired(id: string): Pick<RegExp, 'test'> | undefined {
  if (/^user [a-z0-9_.-]+ group (?:administrators|operators) password ciphertext (?:[a-z0-9+/]+={0,2}|\*+|<[a-z]+>)$/i.test(id)) {
    return cxCommands;
  }
  const host = /^snmp-server host ([\d.]+) trap version v2c community [a-z0-9_.-]+$/i.exec(id);
  if ((host?.[1] && isValidIPv4(host[1])) || /^snmp-server community (?:[a-z0-9_.-]+|<[a-z]+>)$/i.test(id)) {
    return cxSnmpCommands;
  }
  return undefined;
}

const cxSnmpCommands = {
  test(id: string): boolean {
    const route = /^ip route 0\.0\.0\.0\/0 ([\d.]+)$/i.exec(id);
    return route?.[1] ? isValidIPv4(route[1]) : /^https-server vrf default$/i.test(id);
  },
};

// AOS-Switch emits complete SNMPv3 settings at global scope. Do not
// generalise this evidence to other commands or to CX's different syntax.
const switchSnmpCommands = /^snmpv3 (?:user "[a-z0-9_.-]+" auth sha "[a-z0-9_.-]{8,}" priv aes "[a-z0-9_.-]{8,}"|engineid "(?:[a-f0-9]{2}:){11}[a-f0-9]{2}")$/i;

export function switchSnmpRequired(id: string): RegExp | undefined {
  const host = /^snmp-server host ([\d.]+) community "[a-z0-9_.-]+" trap-level critical$/i.exec(id);
  if ((host?.[1] && isValidIPv4(host[1])) || /^snmp-server community "[a-z0-9_.-]+" operator$/i.test(id)) {
    return switchSnmpCommands;
  }
  return undefined;
}
