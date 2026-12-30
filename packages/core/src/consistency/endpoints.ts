import { isValidIPv4, isValidIPv6, normalizeIPv6 } from '../ip/extractor';

export const identifier = /^[a-z\d_][a-z\d_.-]{0,127}$/i;
export const unspecifiedAddress = (address: string | undefined) => address === '0.0.0.0' || address === '0:0:0:0:0:0:0:0';
export const junosInternalSyslog = /^(?:other-routing-engine|scc-master)$/;
const hostLabel = /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i;
export function ipAddress(value: string): string | undefined {
  if (isValidIPv4(value)) return value;
  if (/^[a-f\d:]+$/i.test(value) && isValidIPv6(value)) return normalizeIPv6(value);
  return undefined;
}

export function host(value: string): string | undefined {
  const address = ipAddress(value);
  if (address) return address;
  const name = value.toLowerCase().replace(/\.$/, '');
  if (name.length > 253 || !/[a-z]/.test(name) || !name.split('.').every((part) => hostLabel.test(part))) return undefined;
  return name;
}

export function numberIn(value: string | undefined, minimum: number, maximum: number): boolean {
  return value !== undefined && /^\d{1,10}$/.test(value) && +value >= minimum && +value <= maximum;
}

/** Only port values enter evidence. Inline key suffixes are handled before this step. */
export function aaaEndpoint(protocol: string, endpoint: string, options: string[], inline: boolean): string[] | undefined {
  const numeric = new Map<string, number>();
  let singleConnection = false;
  for (let i = 0; i < options.length; i++) {
    const option = options[i]!.toLowerCase();
    if (inline && protocol === 'tacacs+' && option === 'single-connection' && !singleConnection) {
      singleConnection = true;
      continue;
    }
    const value = options[++i];
    const port = protocol === 'radius' ? option === 'auth-port' || option === 'acct-port' : option === 'port';
    const tuning = inline && (option === 'timeout' || (protocol === 'radius' && option === 'retransmit'));
    if ((!port && !tuning) || numeric.has(option) || !numberIn(value, port ? 1 : 0, 65535)) return undefined;
    numeric.set(option, Number(value));
  }
  const suffix = ['port', 'auth-port', 'acct-port'].flatMap((name) => {
    const value = numeric.get(name);
    return value === undefined ? [] : [name, String(value)];
  });
  return [[protocol, endpoint, ...suffix].join(' ')];
}

export function canonicalEndpoint(dimension: 'ntp' | 'dns' | 'syslog', value: string): string | undefined {
  const [endpoint, ...args] = value.split(' ');
  const address = (dimension === 'dns' ? ipAddress : host)(endpoint!);
  if (!address) return undefined;
  if (dimension === 'syslog' && unspecifiedAddress(address)) return undefined;
  const normalized = [address];
  if (dimension === 'syslog' && (args[0] === 'tcp' || args[0] === 'udp')) {
    const transport = args.shift()!;
    if (transport === 'tcp' || numberIn(args[0], 1, 65535) && Number(args[0]) !== 514) {
      normalized.push(transport);
    }
    if (numberIn(args[0], 1, 65535)) {
      const port = Number(args.shift());
      if (transport === 'tcp' || port !== 514) normalized.push(String(port));
    }
  }
  if (args.length === 2 && args[0] === 'vrf' && identifier.test(args[1]!)) normalized.push(...args.splice(0, 2));
  return args.length ? undefined : normalized.join(' ');
}

export function canonicalAaa(value: string, allowVrf: boolean): string | undefined {
  const [protocol, endpoint, ...options] = value.split(' ');
  const address = endpoint && host(endpoint);
  if (!address || (protocol !== 'radius' && protocol !== 'tacacs+')) return undefined;
  const vrf = allowVrf && options.at(-2) === 'vrf' ? options.splice(-2)[1] : undefined;
  if (vrf !== undefined && !identifier.test(vrf)) return undefined;
  const server = aaaEndpoint(protocol, address, options, false)?.[0];
  return server && vrf ? server + ' vrf ' + vrf : server;
}
