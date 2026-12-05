import * as vscode from 'vscode';
import type { IRule, RulePack, TagType, JsonRule } from '@sentriflow/core';
import {
  COMMON_VENDOR,
  CUSTOM_RULES_PACK,
  groupStateOf,
  groupStateOfEntries,
  namesNoVendor,
  packRuleVendors,
  packStateOf,
  ruleCategories,
  ruleState,
  vendorGroupStateOf,
} from '../services/ruleState';
import type { DisableSources, PackedRule, RuleState } from '../services/ruleState';
import { NO_FRAMEWORKS, frameworkIndex } from '../frameworks/bundled';
import { FRAMEWORK_FILTER_ALL, groupByFramework } from '../frameworks/frameworkIndex';
import type { BundledControl, BundledFramework, FrameworkIndex, RelatedControl } from '../frameworks/frameworkIndex';
import {
  NO_RELATED_CONTROLS_LABEL,
  controlNodeTooltip,
  frameworkNodeTooltip,
  groupDescription,
  relatedControlsMarkdown,
} from '../frameworks/frameworkText';

// ============================================================================
// Utility Functions (DRY)
// ============================================================================

/** Severity order for sorting: errors first, then warnings, then info */
const LEVEL_ORDER: Record<string, number> = { error: 0, warning: 1, info: 2 };

/**
 * Compare function for sorting rules by severity level, then by ID.
 * DRY-001: Extracted to avoid duplication in tree building.
 */
export function compareRulesByLevel(a: IRule, b: IRule): number {
  const aLevel = LEVEL_ORDER[a.metadata.level] ?? 3;
  const bLevel = LEVEL_ORDER[b.metadata.level] ?? 3;
  if (aLevel !== bLevel) return aLevel - bLevel;
  return a.id.localeCompare(b.id);
}

/**
 * Tree grouping modes for the rules hierarchy
 */
export type TreeGrouping = 'vendor' | 'category' | 'category-vendor' | 'vendor-category' | 'framework';

/**
 * Tree item types for the rules hierarchy
 */
export type TreeItemType =
  | 'pack'
  | 'vendor'
  | 'category'
  | 'rule'
  | 'tags-section'
  | 'tag'
  | 'framework'
  | 'control'
  | 'unrelated'
  | 'note';

/**
 * Metadata about a tag for tooltip display
 */
export interface TagMeta {
  type: TagType;
  label: string;
  score?: number;
}

/** Words for a node's state in tooltips and descriptions. */
const STATE_WORDS: Record<RuleState, string> = {
  enabled: 'enabled',
  disabled: 'disabled',
  partial: 'partly disabled',
};

/** Icon colour for a node's state. */
const STATE_COLORS: Record<RuleState, string> = {
  enabled: 'testing.iconPassed',
  disabled: 'testing.iconSkipped',
  partial: 'testing.iconQueued',
};

/**
 * Extended tree item with metadata for the rules tree
 */
export class RuleTreeItem extends vscode.TreeItem {
  public tagId?: string;  // For 'tag' type items - stores the tag name for children lookup
  public tagMeta?: TagMeta;  // For 'tag' type items - stores type and score for tooltip
  /** Enabled, disabled or partly disabled, from every disable source (see ruleState.ts). */
  public state: RuleState;
  /** Framework and control nodes: the framework's slug. */
  public frameworkSlug?: string;
  /** Control nodes: the control's id. */
  public controlId?: string;
  /**
   * Framework, control and "No related controls" nodes: the ids of the
   * pack's rules under the node, which Enable and Disable act on.
   */
  public groupRuleIds?: readonly string[];
  /** Framework and control nodes: what their tooltip and description show. */
  public framework?: BundledFramework;
  public control?: BundledControl;
  /** Rule items: the rule's related controls, listed in its tooltip. */
  public relatedControls?: readonly RelatedControl[];

  constructor(
    public override readonly label: string,
    public override readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly itemType: TreeItemType,
    public readonly packName?: string,
    public readonly vendorId?: string,
    public readonly categoryId?: string,
    public readonly rule?: IRule,
    enabled: boolean = true,
  ) {
    super(label, collapsibleState);
    this.state = enabled ? 'enabled' : 'disabled';
    this.applyGroupState(this.state);
  }

  /** True only when every rule under the item runs. */
  get isEnabled(): boolean {
    return this.state === 'enabled';
  }

  /**
   * Show `state`: `contextValue` `<type>[-custom]-<state>` (the enable and
   * disable menus match it, and a partly disabled node offers both), the icon
   * colour, and for a rule a `(disabled)` or `(partly disabled)` description.
   */
  applyGroupState(state: RuleState): void {
    this.state = state;
    // Encode state and custom status in contextValue for conditional menus.
    // "No related controls" has no Enable or Disable: it would write hundreds
    // of ids, and the vendor and category groupings hold those rules. A note
    // is text, not a group.
    const customMarker = this.packName === CUSTOM_RULES_PACK ? '-custom' : '';
    this.contextValue =
      this.itemType === 'unrelated' || this.itemType === 'note'
        ? this.itemType
        : `${this.itemType}${customMarker}-${state}`;
    this.updateAppearance();
  }

  private updateAppearance(): void {
    const color = new vscode.ThemeColor(STATE_COLORS[this.state]);
    const words = STATE_WORDS[this.state];
    switch (this.itemType) {
      case 'pack': {
        this.iconPath = new vscode.ThemeIcon('package', color);
        this.tooltip = `Pack: ${this.packName} (${words})`;
        break;
      }

      case 'vendor':
        this.iconPath = new vscode.ThemeIcon('server', color);
        this.tooltip = this.vendorId === COMMON_VENDOR
          ? `Vendor: ${COMMON_VENDOR} (${words})\n\nRules that apply to every vendor. The switch turns them off for this pack.`
          : `Vendor: ${this.vendorId} (${words} for ${this.vendorId} files)\n\nThe switch applies to ${this.vendorId} files, for the rules of this pack. Rules shared with other vendors keep running for those vendors.`;
        break;

      case 'category':
        this.iconPath = new vscode.ThemeIcon('shield', color);
        this.tooltip = this.vendorId !== undefined && this.vendorId !== COMMON_VENDOR
          ? `Category: ${this.categoryId} (${words} for ${this.vendorId} files)\n\nEnable turns its ${this.vendorId} rules on for ${this.vendorId} files. Disable turns the category off for the whole pack, under every vendor.`
          : `Category: ${this.categoryId} (${words})\n\nThe switch applies to the whole pack, under every vendor.`;
        break;

      case 'rule': {
        if (!this.rule) break;
        // Severity icon in its severity colour while the rule runs anywhere;
        // state is also shown by the description and the inline toggle buttons
        const levelIcon = this.getLevelIcon(this.rule.metadata.level);
        const levelColor = this.getLevelColor(this.rule.metadata.level);
        this.iconPath = new vscode.ThemeIcon(
          levelIcon,
          new vscode.ThemeColor(this.state === 'disabled' ? STATE_COLORS.disabled : levelColor)
        );
        this.description = this.state === 'enabled' ? undefined : `(${words})`;
        this.tooltip = new vscode.MarkdownString();
        this.tooltip.appendMarkdown(`**${this.rule.id}** [${this.rule.metadata.level}]\n\n`);
        if (namesNoVendor(this.rule)) {
          this.tooltip.appendMarkdown(
            'This rule names no vendor (`"vendor": []`), so it never runs. Name its vendors in the custom rules file, or remove the empty list.\n\n'
          );
        }
        if (this.rule.metadata.description) {
          this.tooltip.appendMarkdown(`${this.rule.metadata.description}\n\n`);
        }
        if (this.rule.metadata.remediation) {
          this.tooltip.appendMarkdown(`*Remediation:* ${this.rule.metadata.remediation}`);
        }
        const related = relatedControlsMarkdown(this.relatedControls ?? []);
        if (related !== undefined) {
          this.tooltip.appendMarkdown(`\n\n${related}`);
        }
        break;
      }

      case 'framework':
        this.iconPath = new vscode.ThemeIcon('library', color);
        // The PCI DSS title note stays visible with the titles under it
        this.description = groupDescription(this.state, this.framework?.titleNote);
        if (this.framework) this.tooltip = new vscode.MarkdownString(frameworkNodeTooltip(this.framework, this.state));
        break;

      case 'control':
        this.iconPath = new vscode.ThemeIcon('list-unordered', color);
        this.description = groupDescription(this.state, this.control?.title);
        if (this.framework && this.control) {
          this.tooltip = new vscode.MarkdownString(controlNodeTooltip(this.framework, this.control, this.state));
        }
        break;

      case 'unrelated':
        this.iconPath = new vscode.ThemeIcon('circle-outline', color);
        this.description = groupDescription(this.state);
        this.tooltip = `Rules of this pack with no related controls in the frameworks listed here (${words}). Only the built-in rules have related controls. Enable and disable these rules one by one, or by vendor or category in the other groupings.`;
        break;

      case 'note':
        // The PCI DSS title note, first under its framework, where the titles show
        this.iconPath = new vscode.ThemeIcon('info');
        this.tooltip = String(this.label);
        break;

      case 'tags-section':
        this.iconPath = new vscode.ThemeIcon('symbol-keyword', new vscode.ThemeColor('testing.iconQueued'));
        this.tooltip = 'Browse rules by tag';
        break;

      case 'tag':
        this.iconPath = new vscode.ThemeIcon('tag', color);
        if (this.tagMeta) {
          const tooltip = new vscode.MarkdownString();
          tooltip.appendMarkdown(`**${this.tagMeta.label}** [${this.tagMeta.type}] (${words})\n\n`);
          if (this.tagMeta.score !== undefined) {
            tooltip.appendMarkdown(`Score: ${this.tagMeta.score}/10`);
          }
          this.tooltip = tooltip;
        } else {
          this.tooltip = `Tag: ${this.tagId ?? this.label} (${words})`;
        }
        break;
    }
  }

  private getLevelIcon(level: string): string {
    switch (level) {
      case 'error': return 'error';
      case 'warning': return 'warning';
      case 'info': return 'info';
      default: return 'circle-outline';
    }
  }

  private getLevelColor(level: string): string {
    switch (level) {
      case 'error': return 'testing.iconFailed';      // red
      case 'warning': return 'testing.iconQueued';    // yellow/orange
      case 'info': return 'testing.iconPassed';       // green/blue
      default: return 'foreground';
    }
  }
}

/**
 * TreeDataProvider for the SentriFlow rules hierarchy
 * Supports flexible grouping: Pack -> [Vendor|Category] -> [Category|Vendor] -> Rules,
 * or Pack -> Framework -> Control -> Rules (related controls, decision 0022)
 */
export class RulesTreeProvider implements vscode.TreeDataProvider<RuleTreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<RuleTreeItem | undefined>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  // These will be set by extension.ts
  private _getDefaultPack: () => RulePack = () => ({ name: 'sf-default', version: '0.0.0', publisher: '', description: '', license: '', priority: 0, rules: [] });
  private _getRegisteredPacks: () => Map<string, RulePack> = () => new Map();
  private _getAllRules: () => IRule[] = () => [];
  private _getDisableSources: () => DisableSources = () => ({
    disabledRules: new Set(),
    packOverrides: {},
    packsOff: new Set(),
    defaultRequests: { all: false, rules: new Set(), vendors: new Set() },
  });
  private _getCustomRules: () => JsonRule[] = () => [];
  private _frameworks: FrameworkIndex = frameworkIndex;

  /** Pack name used for custom rules */
  private static readonly CUSTOM_RULES_PACK = CUSTOM_RULES_PACK;

  /** PERF-001: Cache for getAllTags() results to avoid recalculation */
  private _tagsCache: Map<string, { entries: PackedRule[]; tagMeta: TagMeta }> | null = null;

  constructor() {}

  /**
   * Initialize the provider with callbacks to access extension state
   */
  initialize(
    getDefaultPack: () => RulePack,
    getRegisteredPacks: () => Map<string, RulePack>,
    getAllRules: () => IRule[],
    getDisableSources: () => DisableSources,
    getCustomRules?: () => JsonRule[],
    frameworks: FrameworkIndex = frameworkIndex,
  ): void {
    this._getDefaultPack = getDefaultPack;
    this._getRegisteredPacks = getRegisteredPacks;
    this._getAllRules = getAllRules;
    this._getDisableSources = getDisableSources;
    this._getCustomRules = getCustomRules ?? (() => []);
    this._frameworks = frameworks;
  }

  /**
   * Refresh the entire tree
   */
  refresh(): void {
    // PERF-001: Invalidate tags cache on refresh
    this._tagsCache = null;
    this._onDidChangeTreeData.fire(undefined);
  }

  /**
   * Get the current tree grouping mode from settings
   */
  private getGroupingMode(): TreeGrouping {
    const config = vscode.workspace.getConfiguration('sentriflow');
    return config.get<TreeGrouping>('treeGrouping', 'vendor');
  }

  /**
   * Every disable source, read the same way the scan reads them
   * (ruleManager.readDisableSources), so the tree shows what the scan does.
   */
  currentSources(): DisableSources {
    return this._getDisableSources();
  }

  /** Name of the built-in pack. */
  private defaultPackName(): string {
    return this._getDefaultPack().name;
  }

  /** State of a group of `packName`'s rules. */
  private stateOf(rules: readonly IRule[], packName: string, sources: DisableSources): RuleState {
    return groupStateOf(rules, packName, this.defaultPackName(), sources);
  }

  /**
   * The rules a node holds, so a command can act on exactly them: the rules
   * of `packName`, narrowed to `vendorId` and `categoryId` when given.
   */
  getNodeRules(packName: string, vendorId?: string, categoryId?: string): IRule[] {
    const sources = this.currentSources();
    return this.getPackRules(packName).filter(
      (rule) =>
        (vendorId === undefined || packRuleVendors(rule, packName, this.defaultPackName(), sources).includes(vendorId)) &&
        (categoryId === undefined || ruleCategories(rule).includes(categoryId))
    );
  }

  getTreeItem(element: RuleTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: RuleTreeItem): RuleTreeItem[] {
    if (!element) {
      // Root level: show packs + optional tags section
      const items = this.getPackNodes();

      // Only show tags section if enabled AND has tagged rules
      if (this.getTagsSectionEnabled() && this.getAllTags().size > 0) {
        items.push(this.getTagsSectionItem());
      }

      return items;
    }

    const grouping = this.getGroupingMode();

    switch (element.itemType) {
      case 'pack':
        return this.getFirstLevelNodes(element.packName!, grouping);
      case 'vendor':
        // Pass both vendorId and categoryId (categoryId may be set in three-level mode)
        return this.getNodesUnderVendor(element.packName!, element.vendorId!, element.categoryId, grouping);
      case 'category':
        // Pass both categoryId and vendorId (vendorId may be set in three-level mode)
        return this.getNodesUnderCategory(element.packName!, element.categoryId!, element.vendorId, grouping);
      case 'tags-section':
        // Return individual tag items
        return this.getTagItems();
      case 'tag':
        // Return rules for this specific tag
        return this.getRulesForTag(element.tagId!);
      case 'framework':
        return element.packName !== undefined && element.frameworkSlug !== undefined
          ? [...this.titleNoteNodes(element), ...this.controlNodes(element.packName, element.frameworkSlug)]
          : [];
      case 'control':
      case 'unrelated':
        return element.packName !== undefined ? this.ruleItemsById(element.packName, element.groupRuleIds ?? []) : [];
      default:
        return [];
    }
  }

  /**
   * Get first level nodes under a pack (vendor or category based on grouping)
   */
  private getFirstLevelNodes(packName: string, grouping: TreeGrouping): RuleTreeItem[] {
    switch (grouping) {
      case 'vendor':
      case 'vendor-category':
        return this.getVendorNodes(packName);
      case 'category':
      case 'category-vendor':
        return this.getCategoryNodes(packName);
      case 'framework':
        return this.frameworkNodes(packName);
      default:
        return this.getVendorNodes(packName);
    }
  }

  // ============================================================================
  // Grouping by framework and control
  // ============================================================================

  /** Distinct ids, in first-seen order. */
  private static distinctIds(rules: readonly IRule[]): string[] {
    return [...new Set(rules.map((rule) => rule.id))];
  }

  /**
   * The frameworks `packName`'s rules are related to: the bundled ones for the
   * built-in pack, none for any other. The mappings were checked for the
   * built-in rules only, so a custom rule or another extension's rule that
   * reuses a mapped id goes under "No related controls".
   */
  private frameworksFor(packName: string): FrameworkIndex {
    return packName === this.defaultPackName() ? this._frameworks : NO_FRAMEWORKS;
  }

  /**
   * A framework node's title note (PCI DSS), as its first child: a line the
   * side bar shows in full above the titles it is about, even where the
   * framework node's description is cut off.
   */
  private titleNoteNodes(framework: RuleTreeItem): RuleTreeItem[] {
    const note = framework.framework?.titleNote;
    if (note === undefined) return [];
    return [new RuleTreeItem(note, vscode.TreeItemCollapsibleState.None, 'note', framework.packName)];
  }

  /** The rules of `packName` whose id is in `ids`. */
  private packRulesById(packName: string, ids: readonly string[]): IRule[] {
    const wanted = new Set(ids);
    return this.getPackRules(packName).filter((rule) => wanted.has(rule.id));
  }

  /**
   * Pack → Framework: one node per framework with rules of the pack related to
   * its controls (no count, decision 0022), then "No related controls" for the
   * pack's other rules. A node's state is `groupStateOf` over its rules, the
   * call vendor and category nodes use, so every grouping agrees.
   */
  private frameworkNodes(packName: string): RuleTreeItem[] {
    const sources = this.currentSources();
    const rules = this.getPackRules(packName);
    const { groups, unrelated } = groupByFramework(rules, { kind: FRAMEWORK_FILTER_ALL }, this.frameworksFor(packName));
    const items = groups.map(({ framework, controls }) => {
      const item = new RuleTreeItem(framework.label, vscode.TreeItemCollapsibleState.Collapsed, 'framework', packName);
      const groupRules = controls.flatMap((c) => c.rules);
      item.frameworkSlug = framework.slug;
      item.framework = framework;
      item.groupRuleIds = RulesTreeProvider.distinctIds(groupRules);
      item.applyGroupState(this.stateOf(groupRules, packName, sources));
      return item;
    });
    if (unrelated.length > 0) {
      const item = new RuleTreeItem(NO_RELATED_CONTROLS_LABEL, vscode.TreeItemCollapsibleState.Collapsed, 'unrelated', packName);
      item.groupRuleIds = RulesTreeProvider.distinctIds(unrelated);
      item.applyGroupState(this.stateOf(unrelated, packName, sources));
      items.push(item);
    }
    return items;
  }

  /** Framework → Control: one node per control (file order) with rules of the pack. */
  private controlNodes(packName: string, slug: string): RuleTreeItem[] {
    const frameworks = this.frameworksFor(packName);
    const framework = frameworks.get(slug);
    if (framework === undefined) return [];
    const sources = this.currentSources();
    const { groups } = groupByFramework(this.getPackRules(packName), { kind: 'framework', framework }, frameworks);
    return (groups[0]?.controls ?? []).map(({ control, rules }) => {
      const item = new RuleTreeItem(control.id, vscode.TreeItemCollapsibleState.Collapsed, 'control', packName);
      item.frameworkSlug = framework.slug;
      item.controlId = control.id;
      item.framework = framework;
      item.control = control;
      item.groupRuleIds = RulesTreeProvider.distinctIds(rules);
      item.applyGroupState(this.stateOf(rules, packName, sources));
      return item;
    });
  }

  /** Rule items for the rules of `packName` with these ids, errors first. */
  private ruleItemsById(packName: string, ids: readonly string[]): RuleTreeItem[] {
    const sources = this.currentSources();
    return this.packRulesById(packName, ids)
      .sort(compareRulesByLevel)
      .map((rule) => this.ruleItem(rule, packName, undefined, undefined, sources));
  }

  /** A rule item of `packName`, with its state and, for a built-in rule, its related controls. */
  private ruleItem(
    rule: IRule,
    packName: string,
    vendorId: string | undefined,
    categoryId: string | undefined,
    sources: DisableSources,
  ): RuleTreeItem {
    const item = new RuleTreeItem(
      rule.id,
      vscode.TreeItemCollapsibleState.None,
      'rule',
      packName,
      vendorId,
      categoryId,
      rule,
    );
    item.relatedControls = this.frameworksFor(packName).controlsForRule(rule.id);
    item.applyGroupState(ruleState(rule, packName, this.defaultPackName(), sources));
    return item;
  }

  /**
   * Get children under a vendor node
   */
  private getNodesUnderVendor(
    packName: string,
    vendorId: string,
    categoryId: string | undefined,
    grouping: TreeGrouping
  ): RuleTreeItem[] {
    switch (grouping) {
      case 'vendor':
        // Two-level: Pack -> Vendor -> Rules
        return this.getRuleNodesFiltered(packName, vendorId, undefined);
      case 'vendor-category':
        // Three-level: Pack -> Vendor -> Category -> Rules
        // At vendor level, show categories
        return this.getCategoryNodesForVendor(packName, vendorId);
      case 'category-vendor':
        // Three-level: Pack -> Category -> Vendor -> Rules
        // At vendor level (under category), show rules filtered by BOTH
        return this.getRuleNodesFiltered(packName, vendorId, categoryId);
      default:
        return this.getRuleNodesFiltered(packName, vendorId, undefined);
    }
  }

  /**
   * Get children under a category node
   */
  private getNodesUnderCategory(
    packName: string,
    categoryId: string,
    vendorId: string | undefined,
    grouping: TreeGrouping
  ): RuleTreeItem[] {
    switch (grouping) {
      case 'category':
        // Two-level: Pack -> Category -> Rules
        return this.getRuleNodesFiltered(packName, undefined, categoryId);
      case 'category-vendor':
        // Three-level: Pack -> Category -> Vendor -> Rules
        // At category level, show vendors
        return this.getVendorNodesForCategory(packName, categoryId);
      case 'vendor-category':
        // Three-level: Pack -> Vendor -> Category -> Rules
        // At category level (under vendor), show rules filtered by BOTH
        return this.getRuleNodesFiltered(packName, vendorId, categoryId);
      default:
        return this.getRuleNodesFiltered(packName, undefined, categoryId);
    }
  }

  /**
   * Get rules for this pack
   */
  getPackRules(packName: string): IRule[] {
    // Handle custom rules pack
    if (packName === RulesTreeProvider.CUSTOM_RULES_PACK) {
      // Cast JsonRule[] to IRule[] for display purposes
      // The check property type differs but is not used for tree display
      return this._getCustomRules() as unknown as IRule[];
    }

    const defaultPack = this._getDefaultPack();
    const registeredPacks = this._getRegisteredPacks();
    const isDefault = packName === defaultPack.name;
    return isDefault ? this._getAllRules() : (registeredPacks.get(packName)?.rules ?? []);
  }

  /**
   * Get the root pack nodes
   */
  private getPackNodes(): RuleTreeItem[] {
    const sources = this.currentSources();
    const packNames = [this._getDefaultPack().name, ...this._getRegisteredPacks().keys()];
    // Custom rules pack (show if custom rules exist, even if disabled)
    if (this._getCustomRules().length > 0) packNames.push(RulesTreeProvider.CUSTOM_RULES_PACK);

    return packNames.map((name) => {
      const rules = this.getPackRules(name);
      const item = new RuleTreeItem(
        `${name} (${rules.length} rules)`,
        vscode.TreeItemCollapsibleState.Collapsed,
        'pack',
        name,
      );
      // The pack switch, then the effective state of the pack's rules
      item.applyGroupState(packStateOf(rules, name, this.defaultPackName(), sources));
      return item;
    });
  }

  /**
   * Group rules of `packName` by vendor (`common` for rules that name none). A
   * built-in rule is listed under a vendor only when that vendor's scan runs it.
   */
  private groupByVendor(packName: string, rules: readonly IRule[]): Map<string, IRule[]> {
    const sources = this.currentSources();
    const defaultPack = this.defaultPackName();
    const vendorRules = new Map<string, IRule[]>();
    for (const rule of rules) {
      for (const vendor of packRuleVendors(rule, packName, defaultPack, sources)) {
        const list = vendorRules.get(vendor);
        if (list) list.push(rule);
        else vendorRules.set(vendor, [rule]);
      }
    }
    return vendorRules;
  }

  /** Group rules by category (`Uncategorized` for rules that name none). */
  private groupByCategory(rules: readonly IRule[]): Map<string, IRule[]> {
    const categoryRules = new Map<string, IRule[]>();
    for (const rule of rules) {
      for (const category of ruleCategories(rule)) {
        const list = categoryRules.get(category);
        if (list) list.push(rule);
        else categoryRules.set(category, [rule]);
      }
    }
    return categoryRules;
  }

  /** Vendor nodes for `rules` of a pack; `categoryId` is the parent category in `category-vendor`. */
  private vendorNodes(packName: string, rules: readonly IRule[], categoryId: string | undefined): RuleTreeItem[] {
    const sources = this.currentSources();
    const vendorRules = this.groupByVendor(packName, rules);
    return Array.from(vendorRules.keys()).sort().map((vendor) => {
      const vendorRuleList = vendorRules.get(vendor) ?? [];
      const item = new RuleTreeItem(
        `${vendor} (${vendorRuleList.length} rules)`,
        vscode.TreeItemCollapsibleState.Collapsed,
        'vendor',
        packName,
        vendor,
        categoryId, // Store parent category (category-vendor mode)
      );
      // The state for this vendor's files: off when its switch is off, even
      // while rules shared with other vendors still run for those vendors
      item.applyGroupState(vendorGroupStateOf(vendorRuleList, packName, this.defaultPackName(), sources, vendor));
      return item;
    });
  }

  /** Category nodes for `rules` of a pack; `vendorId` is the parent vendor in `vendor-category`. */
  private categoryNodes(packName: string, rules: readonly IRule[], vendorId: string | undefined): RuleTreeItem[] {
    const sources = this.currentSources();
    const categoryRules = this.groupByCategory(rules);
    return Array.from(categoryRules.keys()).sort().map((category) => {
      const categoryRuleList = categoryRules.get(category) ?? [];
      const item = new RuleTreeItem(
        `${category} (${categoryRuleList.length} rules)`,
        vscode.TreeItemCollapsibleState.Collapsed,
        'category',
        packName,
        vendorId, // Store parent vendor (vendor-category mode)
        category,
      );
      // Under a vendor node, the state for that vendor's files, like the vendor node
      item.applyGroupState(
        vendorId !== undefined
          ? vendorGroupStateOf(categoryRuleList, packName, this.defaultPackName(), sources, vendorId)
          : this.stateOf(categoryRuleList, packName, sources)
      );
      return item;
    });
  }

  /**
   * Get vendor nodes for a pack
   */
  private getVendorNodes(packName: string): RuleTreeItem[] {
    return this.vendorNodes(packName, this.getPackRules(packName), undefined);
  }

  /**
   * Get category nodes for a pack
   */
  private getCategoryNodes(packName: string): RuleTreeItem[] {
    return this.categoryNodes(packName, this.getPackRules(packName), undefined);
  }

  /**
   * Get category nodes for a specific vendor within a pack (for vendor-category mode)
   */
  private getCategoryNodesForVendor(packName: string, vendorId: string): RuleTreeItem[] {
    return this.categoryNodes(packName, this.getNodeRules(packName, vendorId), vendorId);
  }

  /**
   * Get vendor nodes for a specific category within a pack (for category-vendor mode)
   */
  private getVendorNodesForCategory(packName: string, categoryId: string): RuleTreeItem[] {
    return this.vendorNodes(packName, this.getNodeRules(packName, undefined, categoryId), categoryId);
  }

  /**
   * Get rule nodes filtered by vendor and/or category
   */
  private getRuleNodesFiltered(
    packName: string,
    vendorId: string | undefined,
    categoryId: string | undefined
  ): RuleTreeItem[] {
    const sources = this.currentSources();

    // Sort by level (errors first), then by ID
    const filteredRules = this.getNodeRules(packName, vendorId, categoryId).sort(compareRulesByLevel);

    return filteredRules.map((rule) => this.ruleItem(rule, packName, vendorId, categoryId, sources));
  }

  // ============================================================================
  // Tags Section Support
  // ============================================================================

  /**
   * Check if the tags section is enabled in settings
   */
  private getTagsSectionEnabled(): boolean {
    const config = vscode.workspace.getConfiguration('sentriflow');
    return config.get<boolean>('showTagsSection', true);
  }

  /**
   * Get the current tag type filter setting
   */
  private getTagTypeFilter(): TagType | 'all' {
    const config = vscode.workspace.getConfiguration('sentriflow');
    return config.get<TagType | 'all'>('tagTypeFilter', 'all');
  }

  /**
   * Get all tags across all rules, mapped to the rules that have them, each
   * with the pack it comes from (a rule that a registered pack overrides
   * appears once per pack). Takes the built-in pack and registered packs;
   * rules of a pack that is turned off show as disabled.
   * Returns both the rules and the first Tag object found for metadata display
   * PERF-001: Results are cached and invalidated on refresh()
   */
  private getAllTags(): Map<string, { entries: PackedRule[]; tagMeta: TagMeta }> {
    // Return cached result if available
    if (this._tagsCache) {
      return this._tagsCache;
    }

    const tagMap = new Map<string, { entries: PackedRule[]; tagMeta: TagMeta }>();

    const packedRules: PackedRule[] = this._getAllRules().map((rule) => ({
      rule,
      pack: this.defaultPackName(),
    }));
    for (const [packName, pack] of this._getRegisteredPacks()) {
      for (const rule of pack.rules) packedRules.push({ rule, pack: packName });
    }

    // Build tag map
    for (const entry of packedRules) {
      for (const tag of entry.rule.metadata.tags ?? []) {
        const existing = tagMap.get(tag.label);
        if (existing) {
          existing.entries.push(entry);
        } else {
          tagMap.set(tag.label, {
            entries: [entry],
            tagMeta: { type: tag.type, label: tag.label, score: tag.score },
          });
        }
      }
    }

    // Cache the result
    this._tagsCache = tagMap;
    return tagMap;
  }

  /**
   * Create the "By Tag" section header item
   */
  private getTagsSectionItem(): RuleTreeItem {
    const tagCount = this.getAllTags().size;
    const item = new RuleTreeItem(
      `By Tag (${tagCount} tags)`,
      vscode.TreeItemCollapsibleState.Collapsed,
      'tags-section'
    );
    return item;
  }

  /**
   * Get individual tag items (children of tags-section)
   */
  private getTagItems(): RuleTreeItem[] {
    const tagMap = this.getAllTags();
    const sources = this.currentSources();
    const defaultPackName = this.defaultPackName();
    const typeFilter = this.getTagTypeFilter();

    return Array.from(tagMap.entries())
      .filter(([, { tagMeta }]) => typeFilter === 'all' || tagMeta.type === typeFilter)
      .sort((a, b) => a[0].localeCompare(b[0]))  // Sort alphabetically
      .map(([tagLabel, { entries, tagMeta }]) => {
        const item = new RuleTreeItem(
          `${tagLabel} (${entries.length} rules)`,
          vscode.TreeItemCollapsibleState.Collapsed,
          'tag',
        );
        item.tagId = tagLabel;
        item.tagMeta = tagMeta;
        item.applyGroupState(groupStateOfEntries(entries, defaultPackName, sources));
        return item;
      });
  }

  /**
   * Get rule items for a specific tag; each carries its pack, so its state
   * and its enable and disable actions are the pack's.
   */
  private getRulesForTag(tagId: string): RuleTreeItem[] {
    const entries = this.getAllTags().get(tagId)?.entries ?? [];
    const sources = this.currentSources();

    // Sort by level (errors first), then by ID, then by pack
    const sorted = [...entries].sort(
      (a, b) => compareRulesByLevel(a.rule, b.rule) || a.pack.localeCompare(b.pack)
    );
    const packCounts = new Map<string, number>();
    for (const entry of entries) {
      packCounts.set(entry.rule.id, (packCounts.get(entry.rule.id) ?? 0) + 1);
    }

    return sorted.map(({ rule, pack }) => {
      const item = this.ruleItem(rule, pack, undefined, undefined, sources);
      // Name the pack when the same id comes from several packs
      if ((packCounts.get(rule.id) ?? 0) > 1) {
        item.description = [pack, item.description].filter(Boolean).join(' ');
      }
      return item;
    });
  }
}
