import { consistencyDimensions, consistencyLabels, type PolicyDiagnostic, type ConsistencyDimension, type ConsistencyPolicy, type ConsistencyVendor, type ConsistencyVtyIssue, type HierarchyRule, type HierarchyScope, type NoticeMode, type PeerPolicy } from '@sentriflow/core';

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
  enforced?: boolean;
  noticeMode?: NoticeMode;
  noticeText?: boolean;
  templateName?: string;
  storeText?: boolean;
  hostname?: string;
}
export type EditorStatus = 'matched' | 'mismatched' | 'unassessed' | 'unchecked';
interface PolicyEvidence {
  issueSetting?: string;
  issueObserved?: string[];
  issueExpected?: string[];
  otherIssues?: string[];
}
export interface EditorRow extends PolicyEvidence {
  deviceId: string;
  hostname?: string;
  reason?: string;
  vendor: string;
  group: string;
  before: EditorStatus;
  after: EditorStatus;
  prior: PolicyEvidence & {
    lines: number[];
    reason?: string;
    observed?: string[];
    expected?: string[];
    settingLines: number[];
    settingReason?: string;
  };
  settingBefore: EditorStatus;
  settingAfter: EditorStatus;
  /** Effective requirement changed for this setting, even if the outcome stayed the same. */
  requirementChanged?: boolean;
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

interface TemplateSummary { fingerprint: string; name: string; hasText: boolean }
export interface EditorNotice {
  mode: NoticeMode;
  expected?: string;
  variants: {fingerprint?: string; count: number; source: string; index: number; majority: boolean}[];
  unassessed: number;
}
export interface EditorChange {
  template?: { before?: TemplateSummary; after?: TemplateSummary; textChanged?: boolean; hostnameChanged?: boolean };
  vendor: string;
  group?: string;
  dimension: string;
  hierarchyLabel?: string;
  selector?: Pick<HierarchyRule, 'vendor' | 'site' | 'role' | 'path'>;
  coverage?: {effective: number; overridden: number};
  beforeEnforced?: boolean;
  afterEnforced?: boolean;
  precedence?: { before: string; after: string };
  before?: string[];
  after?: string[];
  /** Parent requirement on the side with no local override. */
  inheritedScope?: HierarchyScope;
  inherited?: string[];
}

export interface EditorHierarchy {
  layers: {scope: HierarchyScope; label: string; values?: string[]; blocked: boolean; enforced: boolean}[];
  precedence: 'site-wins' | 'role-wins';
  enforced: boolean;
  blocked: number;
  blockedBy?: HierarchyScope;
  varied: boolean;
  canInheritBelow: boolean;
  source?: HierarchyScope;
  settings: readonly EditorSetting[];
  affected: number;
  overridden: number;
  declared?: string[];
  inherited?: string[];
}

export type CommitMode = 'apply' | 'saveApply' | 'saveCopy' | 'retryApply';
export interface PolicyPersistence {
  unsaved: boolean;
  file?: string;
  remembered?: boolean;
  canRemember?: boolean;
  canSave?: boolean;
  nextScan?: string;
  message?: string;
  retry?: boolean;
  approvalNeeded?: boolean;
}

export interface EditorState {
  persistence?: PolicyPersistence;
  retryMessage?: string;
  explicitTarget?: boolean;
  waitingFor?: HierarchyScope;
  siteGroup?: string;
  inventoryRefresh?: boolean;
  targetUnavailable?: boolean;
  type: 'state';
  inspect?: boolean;
  revision: number;
  version: 1 | 2 | 3;
  selection: string;
  grouping?: string;
  file?: string;
  focusDevice?: string;
  target: EditorTarget;
  groups: {vendor: string; group: string; label: string; count: number; hostname?: string; site?: string; role?: string}[];
  hierarchy?: EditorHierarchy;
  inspector?: ReturnType<typeof import('./editorInspector').deviceInspector>;
  pendingHierarchy?: boolean;
  templates: TemplateSummary[];
  notice?: EditorNotice;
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
  {type:'dirty'; dirty: boolean; input?: EditorInput}
  | {type:'preview' | 'stage'; input: EditorInput; requestId: number}
  | {type:'target'; target: EditorTarget}
  | {type:'picker'; waitingFor?: HierarchyScope; siteGroup?: string}
  | {type:'precedence'; value: 'site-wins' | 'role-wins'}
  | {type:'noticeAction'; action:'view' | 'edit' | 'compare' | 'sample' | 'compareSamples' | 'preview';
      dimension?: EditorSetting; fingerprint?: string; index?: number; base?: number; requestId?: number}
  | {type:'open'; deviceId:string; line?:number}
  | {type:CommitMode | 'remember' | 'inheritBelow' | 'undo' | 'new' | 'import' | 'hierarchy' | 'reload'}
));
// Other host responses:
// {type:'preview', revision, requestId, impact?:EditorImpact, error?:string, values?:string[], noticeTemplate?:string}
// {type:'error' | 'stale' | 'info', message:string}
