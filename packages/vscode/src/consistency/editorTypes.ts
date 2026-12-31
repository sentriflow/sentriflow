import { consistencyDimensions, consistencyLabels, type PolicyDiagnostic, type ConsistencyDimension, type ConsistencyPolicy, type ConsistencyVendor, type ConsistencyVtyIssue, type HierarchyScope, type NoticeMode, type PeerPolicy } from '@sentriflow/core';

export type EditorPolicy = ConsistencyPolicy | PeerPolicy;
export const editableSettings = Object.keys(consistencyLabels) as ConsistencyDimension[];
export type EditorSetting = ConsistencyDimension;
export const settingsFor = consistencyDimensions;
export interface EditorTarget {
  vendor: ConsistencyVendor;
  group: string;
  dimension: EditorSetting;
  scope: 'platform' | 'group';
  hierarchyScope?: HierarchyScope;
}
export interface EditorInput {
  mode: 'exact' | 'absent' | 'clear';
  text: string;
  noticeMode?: NoticeMode;
  noticeText?: boolean;
  hostname?: string;
}
export type EditorStatus = 'matched' | 'mismatched' | 'unassessed' | 'unchecked';
export interface EditorRow {
  deviceId: string;
  hostname?: string;
  reason?: string;
  issueSetting?: string;
  vendor: string;
  group: string;
  before: EditorStatus;
  after: EditorStatus;
  prior: {
    lines: number[];
    issueSetting?: string;
    reason?: string;
    observed?: string[];
    expected?: string[];
    settingLines: number[];
    settingReason?: string;
  };
  settingBefore: EditorStatus;
  settingAfter: EditorStatus;
  settingLines: number[];
  settingReason?: string;
  vtyIssues?: ConsistencyVtyIssue[];
  lines: number[];
  observed?: string[];
  expected?: string[];
}
export interface EditorCounts {
  matched: number;
  mismatched: number;
  unassessed: number;
  untargeted: number;
  exitCode: 0 | 1 | 2;
  gaps: number;
}
export interface EditorOverview {
  dimension: ConsistencyDimension;
  source: 'platform' | 'group' | 'unchecked';
  values?: string[];
  hierarchyScope?: HierarchyScope;
  matched: number;
  mismatched: number;
  unassessed: number;
  total: number;
}
export interface EditorImpact {
  settingBefore: EditorCounts;
  settingAfter: EditorCounts;
  diagnostics: PolicyDiagnostic[];
  overview: EditorOverview[];
  before: EditorCounts;
  after: EditorCounts;
  rows: EditorRow[];
}

export interface EditorChange {
  vendor: string;
  group?: string;
  dimension: string;
  hierarchyLabel?: string;
  before?: string[];
  after?: string[];
  /** Parent requirement on the side with no local override. */
  inheritedScope?: HierarchyScope;
  inherited?: string[];
}

export interface EditorHierarchy {
  layers: {scope: HierarchyScope; label: string; values?: string[]}[];
  source?: HierarchyScope;
  settings: readonly EditorSetting[];
  affected: number;
  overridden: number;
  declared?: string[];
  inherited?: string[];
}

export interface EditorState {
  type: 'state';
  revision: number;
  version: 1 | 2 | 3;
  selection: string;
  grouping?: string;
  file?: string;
  focusDevice?: string;
  target: EditorTarget;
  groups: {vendor: string; group: string; label: string; count: number; hostname?: string; site?: string; role?: string}[];
  hierarchy?: EditorHierarchy;
  pendingHierarchy?: boolean;
  platform?: string[];
  override?: string[];
  variants: {values: string[]; count: number; majority: boolean}[];
  unassessed: number;
  affected: number;
  impact: EditorImpact;
  changes: EditorChange[];
  canUndo: boolean;
  canSave: boolean;
}
// View -> host. All except ready carry revision. Input does not change revision.
export type EditorMessage = {type:'ready'} | ({revision: number} & (
  {type:'dirty'; dirty: boolean}
  | {type:'preview' | 'stage'; input: EditorInput; requestId: number}
  | {type:'target'; target: EditorTarget}
  | {type:'notice'; index:number}
  | {type:'open'; deviceId:string; line?:number}
  | {type:'apply' | 'save' | 'undo' | 'new' | 'import' | 'hierarchy' | 'reload'}
));
// Other host responses:
// {type:'preview', revision, requestId, impact?:EditorImpact, error?:string, values?:string[], noticeTemplate?:string}
// {type:'error' | 'stale' | 'info', message:string}
