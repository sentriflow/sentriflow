// packages/rules-default/src/aruba/ported-shared.ts
// Shared helpers for the ported Aruba rules.
// Not rules: nothing here is an IRule.
//
// `show running-config` on AOS-CX and AOS-Switch lists only what differs from
// the default, so a setting that is absent is judged by its documented default
// (docs/vendor-defaults.md). Checks that judge a setting for the whole
// configuration (configWide, configWideOn) have no selector and `scope:
// 'config'`: the engine calls them once, at the first statement of the
// configuration, where they report, and only
// when the configuration is recognisably from that platform (a fragment or
// another vendor's file is not evidence of a default).

import type { ConfigNode, Context, RuleResult, RuleCheckResult } from '@sentriflow/core';
import { defineFact, documentOf, locOf } from '@sentriflow/core';
import { maskSecretLine } from '../common/secret-storage';

export type Level = RuleResult['level'];

export const generalTags = (...labels: string[]) => labels.map((label) => ({ type: 'general' as const, label }));

/** Node text with whitespace collapsed, lower-cased. */
export const textOf = (node: ConfigNode): string => node.id.trim().replace(/\s+/g, ' ').toLowerCase();

/** Words of a statement, lower-cased, quotes removed. */
export const wordsOf = (node: ConfigNode): string[] => node.params.map((p) => p.toLowerCase());

/** AOS-CX uses server groups for management and port access, with separate scopes. */
export const usesAosCxRemoteManagementGroup = (
  connectionType: string | undefined,
  [method, ...groups]: string[],
): boolean =>
  Boolean(connectionType?.trim()) && connectionType !== 'port-access' && method === 'group' &&
  groups.some((group) => group.trim() !== '' && group !== 'local');

export const isAosCxRemoteLogin = (node: ConfigNode): boolean => {
  const [aaa, authentication, login, connectionType, ...method] = wordsOf(node);
  return aaa === 'aaa' && authentication === 'authentication' && login === 'login' &&
    usesAosCxRemoteManagementGroup(connectionType, method);
};

export const passAt = (ruleId: string, node: ConfigNode, message: string, context: Context | undefined): RuleResult => ({
  passed: true,
  message,
  ruleId,
  nodeId: maskSecretLine(node, context),
  level: 'info',
  loc: locOf(node),
});

/** A failed result anchored on `at` (the offending statement, or the block that lacks it). */
export const failAt = (ruleId: string, at: ConfigNode, message: string, level: Level): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: at.id,
  level,
  loc: locOf(at),
});

/**
 * A failed result for a setting that is absent: anchored on `anchor`, marked
 * absent. The anchor is often the first statement, which can be a credential
 * line, so its nodeId is masked.
 */
export const failAbsent = (ruleId: string, anchor: ConfigNode, message: string, level: Level, context: Context | undefined): RuleResult => ({
  ...failAt(ruleId, anchor, message, level),
  nodeId: maskSecretLine(anchor, context),
  absent: true,
});

// ---------------------------------------------------------------------------
// Configuration index
// ---------------------------------------------------------------------------

export type ArubaPlatform = 'aoscx' | 'aosswitch' | 'wlc';

interface ConfigIndex {
  /** Top-level statements in order, with the parser's virtual_root groups flattened. */
  statements: ConfigNode[];
  /** Platform recognised from statements only that platform writes. */
  platform: ArubaPlatform | undefined;
}

const AOSCX_MARKERS = [/^interface \d+\/\d+\/\d+$/, /^interface mgmt$/, /^ssh server vrf \S+$/, /^https-server vrf \S+$/];
const AOSSWITCH_MARKERS = [
  /^module \d+ type /,
  /^trunk \S+ trk\d+/,
  /^oobm$/,
  /^password (manager|operator)\b/,
  /^(no )?web-management\b/,
  /^(no )?telnet-server$/,
];
// ArubaOS (WLC), as in the core vendor detection.
const WLC_MARKERS = [
  /^wlan (ssid-profile|virtual-ap) /,
  /^ap-group /,
  /^rf (arm-profile|dot11[ag]-radio-profile) /,
  /^aaa (authentication-server radius|profile) "/,
  /^netservice \S+ (tcp|udp|\d+)\b/,
];

/** The platform whose markers a statement matches, if any. */
const markerOf = (statement: ConfigNode): ArubaPlatform | undefined => {
  const text = textOf(statement);
  if (AOSCX_MARKERS.some((m) => m.test(text))) return 'aoscx';
  if (AOSSWITCH_MARKERS.some((m) => m.test(text))) return 'aosswitch';
  if (WLC_MARKERS.some((m) => m.test(text))) return 'wlc';
  // AOS-Switch VLANs list their member ports.
  if (/^vlan \d+$/.test(text) && statement.children.some((c) => /^(no )?(un)?tagged /.test(textOf(c)))) {
    return 'aosswitch';
  }
  return undefined;
};

/**
 * The platform with the most marker statements, so one line that looks like
 * another platform's does not decide. On a tie, the tied platform whose first
 * marker comes earliest (with one marker each, the platform of the first
 * marker).
 */
const platformOf = (statements: ConfigNode[]): ArubaPlatform | undefined => {
  // Map keeps insertion order: platforms in the order of their first marker,
  // and only a strictly higher count replaces the best so far.
  const counts = new Map<ArubaPlatform, number>();
  for (const statement of statements) {
    const platform = markerOf(statement);
    if (platform) counts.set(platform, (counts.get(platform) ?? 0) + 1);
  }
  let best: ArubaPlatform | undefined;
  let bestCount = 0;
  for (const [platform, count] of counts) {
    if (count > bestCount) {
      best = platform;
      bestCount = count;
    }
  }
  return best;
};

const indexFact = defineFact('aruba/index', (doc): ConfigIndex => {
  const statements = [...doc.topLevel()];
  return { statements, platform: platformOf(statements) };
});

export const indexOf = (context: Context | undefined): ConfigIndex | undefined => documentOf(context)?.memo(indexFact);

/** An NTP server statement (`ntp server <address> ...`), from its `textOf`. */
export const NTP_SERVER = /^ntp server \S+/;

/**
 * An AOS-Switch SNTP server statement (`sntp server priority <n> <address>`, or
 * `sntp server <address>` on older ProCurve software), from its `textOf`.
 */
export const SNTP_SERVER = /^sntp server (?:priority \d+ \S+|(?!priority\b)\S+)/;

/** Top-level statements whose text starts with `prefix` (whole words). */
export const statementsStarting = (statements: ConfigNode[], prefix: string): ConfigNode[] =>
  statements.filter((s) => {
    const text = textOf(s);
    return text === prefix || text.startsWith(`${prefix} `);
  });

/**
 * Check of a rule that judges a setting for the whole configuration, by the
 * platform's defaults when it is absent. The rule has `scope: 'config'`; the
 * check reports at the first statement, and only for a configuration of one of
 * `platforms`, which `judge` is told. Every other node gets no result.
 */
export const configWideOn =
  (
    platforms: readonly ArubaPlatform[],
    judge: (platform: ArubaPlatform, statements: ConfigNode[], anchor: ConfigNode, context: Context) => RuleCheckResult
  ) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const index = indexOf(context);
    const anchor = index?.statements[0];
    if (!index?.platform || anchor !== node || !platforms.includes(index.platform)) return [];
    return judge(index.platform, index.statements, anchor, context);
  };

/** `configWideOn` for a single platform. */
export const configWide = (
  platform: ArubaPlatform,
  judge: (statements: ConfigNode[], anchor: ConfigNode, context: Context) => RuleCheckResult
) => configWideOn([platform], (_platform, statements, anchor, context) => judge(statements, anchor, context));

/** All descendants of `node` (depth first), not including `node`. */
export const descendantsOf = (node: ConfigNode): ConfigNode[] => {
  const out: ConfigNode[] = [];
  const visit = (list: ConfigNode[]): void => {
    for (const child of list) {
      out.push(child);
      visit(child.children);
    }
  };
  visit(node.children);
  return out;
};
