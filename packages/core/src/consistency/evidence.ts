import type { ConfigNode } from '../types/ConfigNode';
import { canonicalAaa, canonicalEndpoint } from './endpoints';
import { noticeKeysFor, normaliseNotice, type NoticeObserver } from './notices';
import { consistencyDimensions, isEndpointDimension, type NoticeDimension, type ConsistencyDimension, type ConsistencyProfile, type ConsistencyVendor } from './types';

interface Evidence {
  lines: Set<number>;
  values: Set<string>;
  reasons: Set<string>;
  uncertainLines: Set<number>;
}

function sorted(lines: Set<number>): number[] {
  return [...lines].sort((a, b) => a - b);
}

/** Keep raw notices out of serialized profiles. Uncertainty invalidates the whole set. */
export class FleetEvidence {
  private readonly settings = new Map<ConsistencyDimension, Evidence>();
  private label?: string | null;

  private readonly notices = new Map<NoticeDimension, string>();

  constructor(readonly vendor: ConsistencyVendor, private readonly observeNotice?: NoticeObserver) {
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
      if (this.vendor !== 'cisco-ios' && isEndpointDimension(dimension)) {
        const canonical = dimension === 'aaa' ? canonicalAaa(value, true) : canonicalEndpoint(dimension, value);
        if (canonical !== value) {
          this.issue(dimension, 'Unsupported endpoint or options.', node);
          continue;
        }
      }
      if (value.length > 512) {
        this.issue(dimension, 'The setting exceeds the supported comparison length.', node);
        continue;
      }
      setting.values.add(value);
    }
  }

  notice(dimension: NoticeDimension, node: ConfigNode, body: string): void {
    if (!this.settings.has(dimension)) return;
    const text = normaliseNotice(body);
    if (!text) {
      this.issue(dimension, 'The notice is blank, oversized or contains unsupported control characters.', node);
      return;
    }
    if (this.notices.has(dimension) && this.notices.get(dimension) !== text) {
      this.record(dimension, 'Conflicting notice declarations.', [...this.settings.get(dimension)!.lines, node.loc.startLine + 1]);
      return;
    }
    this.add(dimension, node);
    this.notices.set(dimension, text);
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
        profile[dimension] = null;
        profile.issues ??= {};
        profile.issues[dimension] = { reason: [...reasons].join(' '), lines: sorted(uncertainLines) };
      } else {
        profile[dimension] = { values: [...values].sort(), lines: sorted(lines) };
      }
    }
    for (const [dimension, text] of this.notices) {
      const observed = profile[dimension];
      if (!observed) continue;
      const keys = noticeKeysFor(text, this.label ?? undefined);
      observed.values = [keys.exact];
      observed.noticeKeys = keys;
      this.observeNotice?.(dimension, keys.exact, text);
    }
    return profile;
  }
}
