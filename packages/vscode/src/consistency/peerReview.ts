import {
  analyzePeerPolicy, comparePeerGroupings, groupPeers, hierarchyLayers, hierarchyOrder, resolveHierarchySettings, isConsistencyVendor, serializePolicyDocument,
  parsePeerGrouping, type ConsistencyDevice, type ConsistencyDimension,
  type NoticeTemplate, type ConsistencyPolicy, type ConsistencyReport, type ConsistencyVendor, type NoticeModes, type PeerGrouping,
  type PeerMember, type PeerPolicy,
} from '@sentriflow/core';
import { retainTemplates, templateChanges } from './policyTemplates';
import type { AttachedPeerPolicy } from './policyImport';

type Expected = ConsistencyPolicy['expected'];
type Platforms = PeerPolicy['platforms'];
export type Defaults = Partial<Record<ConsistencyVendor, Expected>>;

function targets(document: PeerPolicy) {
  return Object.entries(document.platforms) as [ConsistencyVendor, NonNullable<Platforms[ConsistencyVendor]>][];
}

function sameGrouping(a: PeerGrouping, b: PeerGrouping): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Changes are local to one exact Explorer selection. Group names are never device identifiers. */
export class PeerReview {
  grouping: PeerGrouping = { by: 'platform' };
  /** Automatic repository grouping can follow discovery. Explicit or imported groups stay fixed. */
  origin: 'default' | 'layout' | 'manual' = 'default';
  scope: 'platform' | 'group' = 'group';
  active = 'selection';
  file?: AttachedPeerPolicy;
  private hierarchy?: Extract<PeerPolicy, {version:3}>;
  private overrides = new Map<ConsistencyVendor, Map<string, Expected>>();
  // Separate v1 policies can approve different sample text for the same normalized key.
  private platformTemplates = new Map<ConsistencyVendor, NoticeTemplate[]>();
  private shared: NoticeTemplate[] = [];
  private modes = new Map<string, NoticeModes>();
  private draft?: { grouping: PeerGrouping; requestId: unknown };
  private members?: PeerMember[] | null;

  /** Keep an independent review for one-step undo. Documents and captures are immutable. */
  copy(defaults: Defaults): PeerReview {
    const result = new PeerReview();
    result.grouping = this.grouping;
    result.origin = this.origin;
    result.active = this.active;
    result.scope = this.scope;
    result.file = this.file;
    result.replaceExpectations(this.document(defaults));
    result.platformTemplates = new Map(this.platformTemplates);
    result.shared = this.shared;
    result.modes = structuredClone(this.modes);
    return result;
  }

  get hierarchical(): boolean { return !!this.hierarchy; }

  hierarchyContext(vendor?: ConsistencyVendor) {
    if (!this.hierarchy) return;
    const member = this.hierarchy.members.find(entry => entry.vendor === vendor && entry.path === this.active);
    const effective = member ? Object.entries(resolveHierarchySettings(hierarchyLayers(this.hierarchy, member))) : [];
    const origins = Object.fromEntries(effective.map(([key, setting]) => [key, setting.scope]));
    const enforced = effective.filter(([, setting]) => setting.enforced).map(([key]) => key);
    return { site: member?.site, role: member?.role, origins, enforced, order:hierarchyOrder(this.hierarchy) };
  }

  get enabled(): boolean { return this.grouping.by !== 'platform' || !!this.file || !!this.grouping.members; }
  get hasOverrides(): boolean { return this.overrides.size > 0; }

  import(file: AttachedPeerPolicy): Defaults {
    this.file = file;
    this.origin = 'manual';
    this.grouping = file.document.grouping;
    return this.replaceExpectations(file.document);
  }

  /** Replace only the choices. Preserve the original attachment for diff and refresh. */
  replaceExpectations(document: PeerPolicy): Defaults {
    this.overrides.clear();
    this.platformTemplates.clear();
    this.shared = document.noticeTemplates ?? [];
    this.hierarchy = document.version === 3 ? document : undefined;
    if (this.hierarchy) {
      this.grouping = this.hierarchy.grouping;
      return {};
    }
    const defaults: Defaults = {};
    for (const [vendor, platform] of targets(document)) {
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
    if (this.hierarchy && vendor) return this.hierarchy.platforms[vendor]?.groups[this.active] ?? {};
    return vendor ? this.overrides.get(vendor)?.get(this.active) ?? {} : {};
  }

  set(vendor: ConsistencyVendor, dimension: ConsistencyDimension, values?: string[]): void {
    const next = { ...this.current(vendor) };
    if (values === undefined) delete next[dimension];
    else next[dimension] = [...values];
    this.setGroup(vendor, this.active, next);
  }

  platform(vendor: ConsistencyVendor, expected: Expected): ConsistencyPolicy {
    return retainTemplates({version:1, vendor, expected}, this.platformTemplates.get(vendor) ?? this.shared);
  }

  setTemplates(vendor: ConsistencyVendor, entries?: NoticeTemplate[]) {
    this.platformTemplates.set(vendor, entries ?? []);
  }

  // After removing requirements, a later majority choice must not reintroduce saved text.
  pruneTemplates(defaults: Defaults) {
    if (this.hierarchy) return;
    if (this.enabled) {
      this.shared = this.document(defaults).noticeTemplates ?? [];
      this.platformTemplates.clear();
    } else {
      for (const vendor of Object.keys(defaults).filter(isConsistencyVendor)) {
        this.setTemplates(vendor, this.platform(vendor, defaults[vendor]!).noticeTemplates);
      }
      for (const vendor of this.platformTemplates.keys()) if (!defaults[vendor]) this.platformTemplates.delete(vendor);
      this.shared = [];
    }
  }

  document(defaults: Defaults): PeerPolicy {
    if (this.hierarchy) return this.hierarchy;
    const platforms: Platforms = {};
    const vendors = new Set([...Object.keys(defaults).filter(isConsistencyVendor), ...this.overrides.keys()]);
    for (const vendor of vendors) {
      const expected = defaults[vendor] ?? {};
      const groups = Object.fromEntries(this.overrides.get(vendor) ?? []);
      if (Object.keys(expected).length || Object.keys(groups).length) platforms[vendor] = { expected, groups };
    }
    const document = {version:2 as const, grouping:this.grouping, platforms};
    if (!this.platformTemplates.size) return retainTemplates(document, this.shared);
    const entries = this.mergedTemplates(defaults);
    return retainTemplates(document, [...entries.values()].filter(entry => entry !== undefined));
  }

  templateConflicts(defaults: Defaults): number {
    return [...this.mergedTemplates(defaults).values()].filter(entry => !entry).length;
  }

  private mergedTemplates(defaults: Defaults) {
    const byKey = new Map<string, NoticeTemplate | undefined>();
    for (const vendor of this.platformTemplates.keys()) {
      for (const template of this.platform(vendor, defaults[vendor] ?? {}).noticeTemplates ?? []) {
        const key = template.fingerprint;
        if (!byKey.has(key)) byKey.set(key, template);
        else if (JSON.stringify(byKey.get(key)) !== JSON.stringify(template)) byKey.set(key, undefined);
      }
    }
    return byKey;
  }

  modified(defaults: Defaults): boolean {
    if (!this.file) return this.origin === 'layout'
      ? this.hasOverrides || Object.values(defaults).some(values => Object.keys(values).length > 0)
      : this.enabled;
    const original = this.file.document;
    if (this.hierarchy) return original !== this.hierarchy &&
      serializePolicyDocument(original) !== serializePolicyDocument(this.hierarchy);
    if (!sameGrouping(original.grouping, this.grouping)) return true;
    const current = this.document(defaults);
    const ordered = (document: PeerPolicy) => targets(document).flatMap(([vendor, platform]) =>
      [[vendor, '', platform.expected] as const, ...Object.entries(platform.groups).map(([group, settings]) =>
        [vendor, group, settings] as const)].map(([id, group, settings]) =>
        JSON.stringify([id, group, Object.entries(settings).sort(([a], [b]) => a.localeCompare(b))]))).sort();
    return templateChanges(original, current).length > 0 || JSON.stringify(ordered(current)) !== JSON.stringify(ordered(original));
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
    for (const {vendor, path} of this.hierarchy?.members ?? []) {
      if (!known.has(JSON.stringify([vendor, path]))) options.push({vendor, group: path, count: 0});
    }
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

  preview(devices: readonly ConsistencyDevice[], request: Record<string, unknown>, inventory?: PeerMember[], mapped?: PeerMember[]) {
    this.invalidatePreview();
    if (inventory) this.members = inventory;
    if (request.clearInventory === true && !inventory) this.members = null;
    const useMembers = typeof request.by === 'string' && ['site', 'role', 'site-role', 'inventory'].includes(request.by);
    const members = this.members === null ? undefined : this.members ?? this.grouping.members ?? (useMembers ? mapped : undefined);
    const by = inventory && !useMembers ? 'inventory' : request.by;
    const patterns = request.patterns ?? this.grouping.patterns;
    const custom = patterns && !(Array.isArray(patterns) && !patterns.length);
    const grouping = parsePeerGrouping({
      by, ...(members ? { members } : {}),
      ...(by === 'hostname' && custom ? { patterns } : {}),
    });
    // A draft glob belongs to the hostname comparison even while another method is selected.
    // An unfinished pattern must neither block other methods nor suggest inferred hostnames.
    let comparisonPatterns = grouping.patterns;
    if (by !== 'hostname' && custom) {
      try {
        comparisonPatterns = parsePeerGrouping({ by: 'hostname', patterns }).patterns;
      } catch {
        comparisonPatterns = [];
      }
    }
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
      by, patterns: grouping.patterns, rows, ...comparePeerGroupings(devices, members, comparisonPatterns), canApply, hasOverrides,
      layoutInventory: !!members && members === mapped, hasInventory: !!members, warning: !canApply
        ? by === 'inventory' && !members ? 'Load an inventory with a peerGroup for each capture.'
          : 'No captures match. Check the selected method, names and inventory paths.'
        : this.grouping.members && !members ? 'Inventory removed. Check the newly included captures before applying.' : undefined,
    };
  }

  pending(requestId: unknown): PeerGrouping | undefined {
    return this.draft && this.draft.requestId === requestId ? this.draft.grouping : undefined;
  }

  changes(grouping: PeerGrouping): boolean { return !sameGrouping(this.grouping, grouping); }

  apply(grouping: PeerGrouping, origin: PeerReview['origin'] = 'manual'): void {
    this.cancel();
    if (!this.changes(grouping)) {
      if (origin === 'layout') {
        this.origin = origin;
        this.grouping = grouping;
      }
      return;
    }
    this.origin = origin;
    this.overrides.clear();
    this.modes.clear();
    this.grouping = grouping;
    this.scope = 'group';
  }
}
