import {
  analyzePeerPolicy, consistencyDimensions, effectivePeerExpected, groupPeers, implicitAccessSetting, isConsistencyVendor,
  parsePeerGrouping, parsePeerPolicy, suggestPeerGrouping, type ConsistencyDevice, type ConsistencyDimension,
  type ConsistencyPolicy, type ConsistencyReport, type ConsistencyVendor, type NoticeModes, type PeerGrouping,
  type PeerMember, type PeerPolicy,
} from '@sentriflow/core';
import type { AttachedPeerPolicy } from './policyImport';

type Expected = ConsistencyPolicy['expected'];
type Platforms = PeerPolicy['platforms'];
export type Defaults = Partial<Record<ConsistencyVendor, Expected>>;
export type ExportMode = 'selected' | 'merged';
type PreviewRow = {
  vendor: ConsistencyVendor;
  group?: string;
  dimension: ConsistencyDimension;
  values: string[];
  source: 'platform' | 'group' | 'majority';
};

function targets(document: PeerPolicy) {
  return Object.entries(document.platforms) as [ConsistencyVendor, NonNullable<Platforms[ConsistencyVendor]>][];
}

function sameGrouping(a: PeerGrouping, b: PeerGrouping): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Changes are local to one exact Explorer selection. Group names are never device identifiers. */
export class PeerReview {
  grouping: PeerGrouping = { by: 'platform' };
  scope: 'platform' | 'group' = 'group';
  active = 'selection';
  file?: AttachedPeerPolicy;
  private overrides = new Map<ConsistencyVendor, Map<string, Expected>>();
  private modes = new Map<string, NoticeModes>();
  private draft?: { grouping: PeerGrouping; requestId: unknown };
  private members?: PeerMember[] | null;

  get enabled(): boolean { return this.grouping.by !== 'platform' || !!this.file || !!this.grouping.members; }
  get hasOverrides(): boolean { return this.overrides.size > 0; }

  import(file: AttachedPeerPolicy): Defaults {
    this.file = file;
    this.grouping = file.document.grouping;
    const defaults: Defaults = {};
    for (const [vendor, platform] of targets(file.document)) {
      if (Object.keys(platform.expected).length) defaults[vendor] = { ...platform.expected };
      for (const [group, settings] of Object.entries(platform.groups)) this.setGroup(vendor, group, { ...settings });
    }
    return defaults;
  }

  private setGroup(vendor: ConsistencyVendor, group: string, settings: Expected) {
    const current = this.overrides.get(vendor) ?? new Map<string, Expected>();
    if (Object.keys(settings).length) current.set(group, settings);
    else current.delete(group);
    if (current.size) this.overrides.set(vendor, current);
    else this.overrides.delete(vendor);
  }

  current(vendor: ConsistencyVendor | undefined): Expected {
    return vendor ? this.overrides.get(vendor)?.get(this.active) ?? {} : {};
  }

  set(vendor: ConsistencyVendor, dimension: ConsistencyDimension, values?: string[]): void {
    const next = { ...this.current(vendor) };
    if (values === undefined) delete next[dimension];
    else next[dimension] = [...values];
    this.setGroup(vendor, this.active, next);
  }

  document(defaults: Defaults): PeerPolicy {
    const platforms: Platforms = {};
    const vendors = new Set([...Object.keys(defaults).filter(isConsistencyVendor), ...this.overrides.keys()]);
    for (const vendor of vendors) {
      const expected = defaults[vendor] ?? {};
      const groups = Object.fromEntries(this.overrides.get(vendor) ?? []);
      if (Object.keys(expected).length || Object.keys(groups).length) platforms[vendor] = { expected, groups };
    }
    return { version: 2, grouping: this.grouping, platforms };
  }

  modified(defaults: Defaults): boolean {
    if (!this.file) return this.enabled;
    const original = this.file.document;
    if (!sameGrouping(original.grouping, this.grouping)) return true;
    const current = this.document(defaults);
    const ordered = (document: PeerPolicy) => targets(document).flatMap(([vendor, platform]) =>
      [[vendor, '', platform.expected] as const, ...Object.entries(platform.groups).map(([group, settings]) =>
        [vendor, group, settings] as const)].map(([id, group, settings]) =>
        JSON.stringify([id, group, Object.entries(settings).sort(([a], [b]) => a.localeCompare(b))]))).sort();
    return JSON.stringify(ordered(current)) !== JSON.stringify(ordered(original));
  }

  noticeModes(vendor: ConsistencyVendor, group: string): NoticeModes {
    const key = JSON.stringify([vendor, group]);
    let entry = this.modes.get(key);
    if (!entry) this.modes.set(key, entry = {});
    return entry;
  }

  analyze(devices: readonly ConsistencyDevice[], defaults: Defaults) {
    return analyzePeerPolicy(devices, this.document(defaults), (vendor, group) => this.noticeModes(vendor, group));
  }

  picker(report: ConsistencyReport) {
    const options = report.groups.map(({ vendor, group, devices }) => ({ vendor, group, count: devices }));
    const known = new Set(options.map(({ vendor, group }) => JSON.stringify([vendor, group])));
    for (const [vendor, groups] of this.overrides) {
      for (const group of groups.keys()) {
        if (!known.has(JSON.stringify([vendor, group]))) options.push({ vendor, group, count: 0 });
      }
    }
    return options;
  }

  select(report: ConsistencyReport, vendor: ConsistencyVendor | undefined, preserve = false): void {
    const options = this.picker(report).filter(item => item.vendor === vendor);
    if (!preserve || !options.some(item => item.group === this.active)) this.active = options[0]?.group ?? 'selection';
    if (!preserve) this.scope = 'group';
  }

  get hasInventory(): boolean {
    return this.members !== null && !!(this.members ?? this.grouping.members);
  }

  invalidatePreview(): void {
    this.draft = undefined;
  }

  cancel(): void {
    this.invalidatePreview();
    this.members = undefined;
  }

  preview(devices: readonly ConsistencyDevice[], request: Record<string, unknown>, inventory?: PeerMember[]) {
    this.invalidatePreview();
    if (inventory) this.members = inventory;
    if (request.clearInventory === true && !inventory) this.members = null;
    const members = this.members === null ? undefined : this.members ?? this.grouping.members;
    const useMembers = typeof request.by === 'string' && ['site', 'role', 'site-role', 'inventory'].includes(request.by);
    const by = inventory && !useMembers ? 'inventory' : request.by;
    const patterns = request.patterns ?? (by === 'hostname' ? this.grouping.patterns : undefined);
    const grouping = parsePeerGrouping({
      by, ...(members ? { members } : {}),
      ...(by === 'hostname' && patterns && !(Array.isArray(patterns) && !patterns.length) ? { patterns } : {}),
    });
    const eligible = new Set(devices.filter(device => !device.excluded && device.profile && isConsistencyVendor(device.vendor))
      .map(device => device.deviceId));
    const rows = groupPeers(devices, grouping).map(({ deviceId, vendor, group, excluded, profile }) => ({
      deviceId, vendor, hostname: profile?.hostname, group: excluded ? undefined : group, reason: excluded,
      status: !excluded ? 'assigned' : eligible.has(deviceId) ? 'unassigned' : 'excluded',
    }));
    const canApply = rows.some(row => row.group !== undefined);
    const hasOverrides = this.hasOverrides && !sameGrouping(this.grouping, grouping);
    if (canApply) this.draft = { grouping, requestId: request.requestId };
    return {
      by, patterns: grouping.patterns, rows, suggestion: suggestPeerGrouping(devices, members).by, canApply, hasOverrides,
      hasInventory: !!members, warning: !canApply
        ? by === 'inventory' && !members ? 'Load an inventory with a peerGroup for each capture.'
          : 'No captures match. Check the selected method, names and inventory paths.'
        : this.grouping.members && !members ? 'Inventory removed. Check the newly included captures before applying.' : undefined,
    };
  }

  pending(requestId: unknown): PeerGrouping | undefined {
    return this.draft && this.draft.requestId === requestId ? this.draft.grouping : undefined;
  }

  changes(grouping: PeerGrouping): boolean { return !sameGrouping(this.grouping, grouping); }

  apply(grouping: PeerGrouping): void {
    this.cancel();
    if (!this.changes(grouping)) return;
    this.overrides.clear();
    this.modes.clear();
    this.grouping = grouping;
    this.scope = 'group';
  }

  export(report: ConsistencyReport, defaults: Defaults, mode: ExportMode) {
    const document = this.document(defaults);
    const rows: PreviewRow[] = [];
    for (const [vendor, { expected, groups }] of targets(document)) {
      for (const dimension of consistencyDimensions(vendor)) {
        const values = expected[dimension];
        if (values) rows.push({ vendor, dimension, values, source: 'platform' });
      }
      for (const [group, settings] of Object.entries(groups)) {
        for (const dimension of consistencyDimensions(vendor)) {
          const values = settings[dimension];
          if (values) rows.push({ vendor, group, dimension, values, source: 'group' });
        }
      }
    }
    if (mode === 'merged') {
      for (const { vendor, group, checks } of report.groups) {
        if (!isConsistencyVendor(vendor)) continue;
        const required = effectivePeerExpected(document, vendor, group);
        for (const check of checks) {
          const { dimension, majority } = check;
          if (!majority || required[dimension] || implicitAccessSetting(check)) continue;
          const platform = document.platforms[vendor] ??= { expected: {}, groups: {} };
          const existing = Object.hasOwn(platform.groups, group) ? platform.groups[group] : undefined;
          platform.groups[group] = { ...existing, [dimension]: majority.values };
          rows.push({ vendor, group, dimension, values: majority.values, source: 'majority' });
        }
      }
    }
    const policy = parsePeerPolicy(JSON.stringify(document));
    const { by, members, patterns } = policy.grouping;
    const preview = {
      mode, rows, by, groupCount: report.groups.length, memberCount: members?.length ?? 0, patternCount: patterns?.length ?? 0,
    };
    return { policy, preview };
  }
}
