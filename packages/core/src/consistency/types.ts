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
} as const;

export type ConsistencyDimension = keyof typeof consistencyLabels;

export type EndpointDimension = Exclude<ConsistencyDimension, 'managementAcl'>;

/** A missing platform capability must never count as an explicit empty configuration. */
export function consistencyDimensions(vendor: string): ConsistencyDimension[] {
  const keys = Object.keys(consistencyLabels) as ConsistencyDimension[];
  return vendor === 'cisco-ios' ? keys : keys.filter(key => key !== 'managementAcl');
}

export interface ConsistencyObservation {
  /** Normalised settings only. An empty set means no explicit setting in the capture. */
  values: string[];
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
export type ConsistencyProfile = Record<ConsistencyDimension, ConsistencyObservation | null> & {
  /** Configured device hostname for display purposes. */
  hostname?: string;
  /** Evidence for observed VTY ranges, independent of the peer comparison. */
  vtyIssues?: ConsistencyVtyIssue[];
  issues?: Partial<Record<ConsistencyDimension, ConsistencyIssue>>;
};

export interface ConsistencyDevice {
  deviceId: string;
  group?: string;
  vendor?: string;
  profile?: ConsistencyProfile;
  /** Exclude the whole device, for example if its capture was stale or partial. */
  excluded?: string;
}

export interface ConsistencyOutlier extends ConsistencyObservation {
  deviceId: string;
}

export interface ConsistencyCheck {
  dimension: ConsistencyDimension;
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
  excluded: { deviceId: string; reason: string }[];
}
