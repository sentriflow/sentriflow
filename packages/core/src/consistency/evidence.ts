import type { ConfigNode } from '../types/ConfigNode';
import { canonicalAaa, canonicalEndpoint } from './endpoints';
import { consistencyDimensions, type ConsistencyDimension, type ConsistencyProfile, type ConsistencyVendor } from './types';

interface Evidence {
  lines: Set<number>;
  values: Set<string>;
  reasons: Set<string>;
  uncertainLines: Set<number>;
}

function sorted(lines: Set<number>): number[] {
  return [...lines].sort((a, b) => a - b);
}

/** Store normalised endpoints and line numbers only. Uncertainty invalidates the whole set. */
export class FleetEvidence {
  private readonly settings = new Map<ConsistencyDimension, Evidence>();
  private label?: string | null;

  constructor(readonly vendor: ConsistencyVendor) {
    for (const dimension of consistencyDimensions(vendor)) {
      this.settings.set(dimension, { lines: new Set(), values: new Set(), reasons: new Set(), uncertainLines: new Set() });
    }
  }

  hostname(value: string): void {
    if (!/^[a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?$/i.test(value) || value.includes('..') ||
        (this.label !== undefined && this.label !== value)) {
      this.label = null;
    } else {
      this.label = value;
    }
  }

  add(dimension: ConsistencyDimension, node: ConfigNode, ...values: string[]): void {
    const setting = this.settings.get(dimension);
    if (!setting) return;
    setting.lines.add(node.loc.startLine + 1);
    for (const value of values) {
      if (this.vendor !== 'cisco-ios' && dimension !== 'managementAcl') {
        const canonical = dimension === 'aaa' ? canonicalAaa(value, true) : canonicalEndpoint(dimension, value);
        if (canonical !== value) {
          this.issue(dimension, 'Unsupported endpoint or options.', node);
          continue;
        }
      }
      setting.values.add(value);
    }
  }

  record(dimension: ConsistencyDimension, reason: string, lines: number[]): void {
    const setting = this.settings.get(dimension);
    if (!setting) return;
    setting.reasons.add(reason);
    for (const line of lines) setting.uncertainLines.add(line);
  }

  issue(dimension: ConsistencyDimension, reason: string, ...nodes: ConfigNode[]): void {
    this.record(dimension, reason, nodes.map(node => node.loc.startLine + 1));
  }

  unassessed(reason: string, ...nodes: ConfigNode[]): void {
    for (const dimension of this.settings.keys()) this.issue(dimension, reason, ...nodes);
  }

  finish(): ConsistencyProfile {
    const profile: ConsistencyProfile = { ntp: null, dns: null, syslog: null, aaa: null, managementAcl: null };
    if (this.label) profile.hostname = this.label;
    for (const [dimension, { lines, values, reasons, uncertainLines }] of this.settings) {
      if (reasons.size) {
        profile.issues ??= {};
        profile.issues[dimension] = { reason: [...reasons].join(' '), lines: sorted(uncertainLines) };
      } else {
        profile[dimension] = { values: [...values].sort(), lines: sorted(lines) };
      }
    }
    return profile;
  }
}
