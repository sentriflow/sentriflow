/** Each platform votes independently, including within a named inventory group. */
export const consistencyVendors = {
  'cisco-ios': 'Cisco IOS / IOS XE',
  'cisco-nxos': 'Cisco NX-OS',
  'arista-eos': 'Arista EOS',
  'juniper-junos': 'Juniper Junos',
  'fortinet-fortigate': 'Fortinet FortiOS',
  'mikrotik-routeros': 'MikroTik RouterOS',
} as const;

export type ConsistencyVendor = keyof typeof consistencyVendors;

export function isConsistencyVendor(id: string | undefined): id is ConsistencyVendor {
  return !!id && Object.hasOwn(consistencyVendors, id);
}

export const consistencyLabels = {
  ntp: 'NTP servers',
  dns: 'DNS servers',
  syslog: 'Syslog destinations',
  aaa: 'AAA servers',
  managementAcl: 'Inbound VTY ACLs',
  loginBanner: 'Login banner',
  motdBanner: 'Message of the day',
  execBanner: 'Post-login banner',
  bannerDisplay: 'Banner display',
  sshVersion: 'SSH versions',
  sshCiphers: 'SSH ciphers',
  sshMacs: 'SSH MAC algorithms',
  sshCrypto: 'SSH cryptography mode',
  aaaAuthentication: 'AAA authentication',
  aaaAuthorization: 'AAA authorization',
  sessionTimeout: 'Management session timeouts',
  snmpSecurity: 'SNMP versions and security',
} as const;

export type ConsistencyDimension = keyof typeof consistencyLabels;

export type EndpointDimension = 'ntp' | 'dns' | 'syslog' | 'aaa';
export type LegacyDimension = EndpointDimension | 'managementAcl';
export type NoticeDimension = 'loginBanner' | 'motdBanner' | 'execBanner';
export const noticeModes = ['exact', 'hostname', 'fields', 'hostname+fields'] as const;
export type NoticeMode = typeof noticeModes[number];
export type NoticeModes = Partial<Record<NoticeDimension, NoticeMode>>;
export type NoticePreferences = Partial<Record<ConsistencyVendor, NoticeModes>>;

export function isNoticeDimension(key: string): key is NoticeDimension {
  return key === 'loginBanner' || key === 'motdBanner' || key === 'execBanner';
}

export function isEndpointDimension(key: string): key is EndpointDimension {
  return key === 'ntp' || key === 'dns' || key === 'syslog' || key === 'aaa';
}

const shared = ['aaaAuthentication', 'aaaAuthorization', 'sessionTimeout', 'snmpSecurity'] as const;
const algorithms = ['sshCiphers', 'sshMacs'] as const;
const ssh = ['sshVersion', ...algorithms] as const;
const capabilities: Record<ConsistencyVendor, readonly ConsistencyDimension[]> = {
  'cisco-ios': ['managementAcl', 'loginBanner', 'motdBanner', 'execBanner', ...ssh, ...shared],
  'cisco-nxos': ['motdBanner', ...algorithms, ...shared],
  'arista-eos': ['loginBanner', 'motdBanner', ...algorithms, ...shared],
  'juniper-junos': ['loginBanner', 'execBanner', ...ssh, ...shared],
  'fortinet-fortigate': ['loginBanner', 'execBanner', 'bannerDisplay', ...ssh, ...shared],
  'mikrotik-routeros': ['loginBanner', 'bannerDisplay', 'sshCrypto', 'aaaAuthentication', 'aaaAuthorization', 'snmpSecurity'],
};

/** Omit unsupported controls rather than counting them as empty declarations. */
export function consistencyDimensions(vendor: string): ConsistencyDimension[] {
  return ['ntp', 'dns', 'syslog', 'aaa', ...(isConsistencyVendor(vendor) ? capabilities[vendor] : [])];
}

export interface ConsistencyObservation {
  /** Normalised settings only. An empty set means no explicit setting in the capture. */
  values: string[];
  /** Optional local fingerprints for explicitly selected comparison modes. */
  noticeKeys?: Partial<Record<NoticeMode, string>>;
  /** One-based source line numbers, empty for an absent setting. */
  lines: number[];
}

export interface ConsistencyIssue {
  reason: string;
  /** One-based source line numbers, when available. */
  lines: number[];
}

export interface ConsistencyVtyIssue extends ConsistencyIssue {
  kind: 'missing' | 'undefined';
  range: string;
  family?: 'ipv4' | 'ipv6';
  acl?: string;
}

/** null means that this setting could not be interpreted reliably. */
export type ConsistencyProfile = Record<LegacyDimension, ConsistencyObservation | null> &
  Partial<Record<ConsistencyDimension, ConsistencyObservation | null>> & {
  /** Configured device hostname for display purposes. */
  hostname?: string;
  /** Evidence for observed VTY ranges, independent of the peer comparison. */
  vtyIssues?: ConsistencyVtyIssue[];
  issues?: Partial<Record<ConsistencyDimension, ConsistencyIssue>>;
};

export interface ConsistencyDevice {
  /** A confident detection that conflicts with a manual override. Hierarchies require platform agreement. */
  conflictingVendor?: string;
  deviceId: string;
  group?: string;
  /** Root-relative path, independent of the display device ID. */
  path?: string;
  site?: string;
  role?: string;
  vendor?: string;
  profile?: ConsistencyProfile;
  /** Exclude the whole device, for example if its capture was stale or partial. */
  excluded?: string;
}

export interface ConsistencyOutlier extends ConsistencyObservation {
  deviceId: string;
}

export type AgreementLevel = 'Unanimous' | 'Strong' | 'High' | 'Weak';

/** Classify a strict majority among at least three comparable observations. */
export function agreementLevel(count: number, compared: number): AgreementLevel | undefined {
  if (!Number.isInteger(count) || !Number.isInteger(compared) ||
      compared < 3 || count > compared || count * 2 <= compared) return undefined;
  if (count === compared) return 'Unanimous';
  if (count * 100 >= compared * 95) return 'Strong';
  if (count * 100 >= compared * 80) return 'High';
  return 'Weak';
}

export interface ConsistencyCheck {
  dimension: ConsistencyDimension;
  noticeMode?: NoticeMode;
  status: 'consistent' | 'outliers' | 'no-majority' | 'insufficient';
  compared: number;
  /** IDs without a reliable observation for this dimension. */
  unknown: string[];
  /** All observed sets ordered by descending device count. */
  variants: { values: string[]; devices: { deviceId: string; lines: number[] }[] }[];
  /** Each setting counts at most once per comparable device. */
  frequencies: { value: string; count: number }[];
  unassessed: (ConsistencyIssue & { deviceId: string })[];
  vtyIssues?: (ConsistencyVtyIssue & { deviceId: string })[];
  agreement?: AgreementLevel;
  majority?: { count: number; values: string[] };
  outliers: ConsistencyOutlier[];
}

export interface ConsistencyGroup {
  group: string;
  vendor: string;
  devices: number;
  checks: ConsistencyCheck[];
}

export interface ConsistencyReport {
  groups: ConsistencyGroup[];
  excluded: { deviceId: string; reason: string; group?: string; vendor?: string }[];
}

/** All-absent access settings are informational unless the engineer sets an expectation. */
export function implicitAccessSetting(check: ConsistencyCheck): boolean {
  return !isEndpointDimension(check.dimension) && check.dimension !== 'managementAcl' &&
    !check.variants.some(variant => variant.values.length);
}
