import { sshCipherName, sshMacName } from './access-values';
import { identifier } from './endpoints';
import { junosPermissionNames } from './junos-access';
import { validSwitchAccessValue } from './switch-access';
import type { ConsistencyDimension, ConsistencyVendor } from './types';

/** Accept only normalized descriptions from the appropriate platform's extractor. */
export function validAccessValue(vendor: ConsistencyVendor, dimension: ConsistencyDimension, value: string): boolean {
  if (value.trim() !== value || value.includes('  ')) return false;
  if (vendor === 'cisco-ios' || vendor === 'cisco-nxos' || vendor === 'arista-eos') {
    return validSwitchAccessValue(vendor, dimension, value);
  }
  if (vendor === 'mikrotik-routeros') {
    switch (dimension) {
      case 'bannerDisplay': return /^show-at-login (?:enabled|disabled)$/.test(value);
      case 'sshCrypto': return /^strong-crypto (?:enabled|disabled)$/.test(value);
      case 'aaaAuthentication': return /^local(?: then radius)?$/.test(value);
      case 'aaaAuthorization': return /^(?:local group|radius group|radius default group (?:read|write|full))$/.test(value);
      case 'snmpSecurity': return /^(?:agent (?:enabled|disabled)|traps (?:v1|v2c|v3)|community (?:v1\/v2c noAuthNoPriv|v3 (?:authNoPriv|authPriv)))$/.test(value);
      default: return false;
    }
  }
  const fortios = vendor === 'fortinet-fortigate';
  switch (dimension) {
    case 'bannerDisplay':
      return fortios && /^(?:pre-login|post-login) (?:enabled|disabled)$/.test(value);
    case 'sshVersion':
      return value === 'server 2' || value === 'server 1 2' || !fortios && value === 'server 1';
    case 'sshCiphers':
    case 'sshMacs': {
      const cipher = dimension === 'sshCiphers';
      if (fortios && (cipher ? /^server cbc (?:enabled|disabled)$/ : /^server hmac-md5 (?:enabled|disabled)$/).test(value)) return true;
      const [scope, ...names] = value.split(' ');
      return scope === 'server' && !!names.length && new Set(names).size === names.length &&
        names.every(cipher ? sshCipherName : sshMacName);
    }
    case 'aaaAuthentication': {
      if (fortios) return /^login (?:local|remote)$/.test(value);
      const order = value.split(' ').slice(1);
      return /^login(?: (?:local|radius|tacacs\+)){1,3}$/.test(value) && new Set(order).size === order.length;
    }
    case 'aaaAuthorization': {
      if (fortios) return /^exec (?:local|remote)$/.test(value);
      if (value === 'commands tacacs+ disabled') return true;
      const [, name, list] = /^login-class (\S+) permissions (.+)$/.exec(value) ?? [];
      const permissions = list?.split(' ');
      return !!name && identifier.test(name) && !!permissions &&
        permissions.every((permission, i) => junosPermissionNames.includes(permission) && (!i || permissions[i - 1]! < permission));
    }
    case 'sessionTimeout': {
      const [, scope, name, seconds] = /^(admin|admin-profile|login-class)(?: (\S+))? (0|[1-9]\d{0,4})s$/.exec(value) ?? [];
      if (!scope || (scope === 'login-class') === fortios || Number(seconds) % 60 !== 0 ||
          Number(seconds) > (fortios ? 480 : 1440) * 60) return false;
      return scope === 'admin' ? !name : !!name && identifier.test(name);
    }
    case 'snmpSecurity':
      return fortios && /^agent (?:enabled|disabled)$/.test(value) ||
        /^(?:v1|v2c|v3(?: (?:auth-priv|auth-no-priv|no-auth-no-priv))?)$/.test(value);
    default: return false;
  }
}
