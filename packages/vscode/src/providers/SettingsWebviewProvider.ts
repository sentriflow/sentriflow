declare const __VERSION__: string;
declare const __CORE_VERSION__: string;
declare const __RULES_VERSION__: string;

import * as vscode from 'vscode';
import * as crypto from 'crypto';
import type { IRule, RulePack, RuleVendor } from '@sentriflow/core';
import { builtInRuleIds } from '@sentriflow/rules-default';
import { readDisableSources, updatePackOverride, updateRuleIds } from '../services/ruleManager';
import { packNodeState, setBlockedPacks, togglePack } from '../commands/ruleToggles';
import { frameworkIndex } from '../frameworks/bundled';
import type { FrameworkIndex } from '../frameworks/frameworkIndex';
import { FILTER_SETTING_HINT, frameworkFilterOptions } from '../frameworks/frameworkText';
import { ABOUT_BUTTONS, ABOUT_LINKS, SUPPORT_EMAIL, aboutRows, isAboutLinkId } from '../services/about';
import type { AboutInfo } from '../services/about';

/** Text for HTML: `&`, `<`, `>`, `"` and `'` escaped. */
function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** This build's versions: build-time defines (build.mjs), or 'unknown' when run from source. */
function buildInfo(): AboutInfo {
  return {
    extensionVersion: typeof __VERSION__ === 'undefined' ? 'unknown' : __VERSION__,
    coreVersion: typeof __CORE_VERSION__ === 'undefined' ? 'unknown' : __CORE_VERSION__,
    rulesVersion: typeof __RULES_VERSION__ === 'undefined' ? 'unknown' : __RULES_VERSION__,
    builtInRules: builtInRuleIds.size,
  };
}

/**
 * Settings the form never writes directly: pack and rule switches go through
 * the same code as the Rules view (ruleToggles, ruleManager).
 */
const SWITCH_SETTINGS = new Set([
  'enableDefaultRules',
  'blockedPacks',
  'customRules.enabled',
  'packOverrides',
  'disabledRules',
  'customRules.disabledRules',
]);

/**
 * Provides a webview-based settings panel for SentriFlow configuration
 */
export class SettingsWebviewProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = 'sentriflowSettings';

  private _view?: vscode.WebviewView;
  private _getDefaultPack: () => RulePack = () => ({ name: 'sf-default', version: '0.0.0', publisher: '', description: '', license: '', priority: 0, rules: [] });
  private _getRegisteredPacks: () => Map<string, RulePack> = () => new Map();
  private _getAllRules: () => IRule[] = () => [];
  private _getDisabledRulesSet: () => Set<string> = () => new Set();
  private _frameworks: FrameworkIndex = frameworkIndex;

  constructor(private readonly _extensionUri: vscode.Uri) {}

  /**
   * Initialize the provider with callbacks to access extension state
   */
  initialize(
    getDefaultPack: () => RulePack,
    getRegisteredPacks: () => Map<string, RulePack>,
    getAllRules: () => IRule[],
    getDisabledRulesSet: () => Set<string>,
    frameworks: FrameworkIndex = frameworkIndex,
  ): void {
    this._getDefaultPack = getDefaultPack;
    this._getRegisteredPacks = getRegisteredPacks;
    this._getAllRules = getAllRules;
    this._getDisabledRulesSet = getDisabledRulesSet;
    this._frameworks = frameworks;
  }

  resolveWebviewView(
    webviewView: vscode.WebviewView,
    _context: vscode.WebviewViewResolveContext,
    _token: vscode.CancellationToken,
  ): void {
    this._view = webviewView;

    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [this._extensionUri],
    };

    webviewView.webview.html = this._getHtmlContent(webviewView.webview);

    // Handle messages from webview
    webviewView.webview.onDidReceiveMessage(async (message) => {
      switch (message.command) {
        case 'getSettings':
          await this._sendSettings();
          break;
        case 'updateSetting':
          await this._updateSetting(message.key, message.value);
          break;
        case 'toggleRule':
          await this._toggleRule(message.ruleId);
          break;
        case 'enableRule':
          await this._enableRule(message.ruleId);
          break;
        case 'setPackVendor':
          await this._setPackVendor(message.pack, message.vendor, message.disabled);
          break;
        case 'togglePack':
          await this._togglePack(message.pack);
          break;
        case 'setBlockedPacks':
          await this._setBlockedPacks(message.packs);
          break;
        case 'openLink':
          await this._openLink(message.id);
          break;
        case 'getStarted':
          await vscode.commands.executeCommand('sentriflow.getStarted');
          break;
      }
    });

    // Send initial settings
    this._sendSettings();
  }

  /**
   * Refresh the webview when settings change
   */
  refresh(): void {
    if (this._view) {
      this._sendSettings();
    }
  }

  private async _sendSettings(): Promise<void> {
    if (!this._view) return;

    const config = vscode.workspace.getConfiguration('sentriflow');
    const settings = {
      defaultVendor: config.get<string>('defaultVendor', 'auto'),
      showVendorInStatusBar: config.get<boolean>('showVendorInStatusBar', true),
      revealResultsOnScan: config.get<boolean>('revealResultsOnScan', true),
      treeGrouping: config.get<string>('treeGrouping', 'vendor'),
      showTagsSection: config.get<boolean>('showTagsSection', true),
      tagTypeFilter: config.get<string>('tagTypeFilter', 'all'),
      frameworkFilter: config.get<string>('frameworkFilter', 'all'),
      ipFilterSpecialRanges: config.get<boolean>('ipAddresses.filterSpecialRanges', false),
      enableDefaultRules: config.get<boolean>('enableDefaultRules', true),
      blockedPacks: config.get<string[]>('blockedPacks', []),
      packOverrides: readDisableSources().packOverrides,
      disabledRules: Array.from(this._getDisabledRulesSet()),
    };

    // Build pack list; each pack shows the state of its Rules view node
    const packs = [];
    const defaultPack = this._getDefaultPack();
    const defaultState = packNodeState(defaultPack.name);
    packs.push({
      name: defaultPack.name,
      isDefault: true,
      ruleCount: this._getAllRules().length,
      isEnabled: defaultState !== 'disabled',
      isPartial: defaultState === 'partial',
      vendors: this._getVendorsForPack(defaultPack.name),
      disabledVendors: settings.packOverrides[defaultPack.name]?.disabledVendors ?? [],
    });

    for (const [name, pack] of this._getRegisteredPacks()) {
      const packState = packNodeState(name);
      packs.push({
        name,
        isDefault: false,
        ruleCount: pack.rules.length,
        isEnabled: packState !== 'disabled',
        isPartial: packState === 'partial',
        vendors: this._getVendorsForPack(name),
        disabledVendors: settings.packOverrides[name]?.disabledVendors ?? [],
      });
    }

    // Get all unique vendors from rules
    const allVendors = this._getAllVendors();

    this._view.webview.postMessage({
      command: 'settings',
      settings,
      packs,
      allRulesCount: this._getAllRules().length,
      disabledRulesCount: settings.disabledRules.length,
      allVendors,
    });
  }

  private _getVendorsForPack(packName: string): string[] {
    const defaultPack = this._getDefaultPack();
    const rules = packName === defaultPack.name
      ? this._getAllRules()
      : (this._getRegisteredPacks().get(packName)?.rules ?? []);

    const vendors = new Set<string>();
    for (const rule of rules) {
      if (rule.vendor) {
        const ruleVendors = Array.isArray(rule.vendor) ? rule.vendor : [rule.vendor];
        ruleVendors.forEach((v) => vendors.add(v));
      } else {
        vendors.add('common');
      }
    }

    return Array.from(vendors).sort();
  }

  private _getAllVendors(): string[] {
    const vendors = new Set<string>();

    // Collect from all rules across all packs
    for (const rule of this._getAllRules()) {
      if (rule.vendor) {
        const ruleVendors = Array.isArray(rule.vendor) ? rule.vendor : [rule.vendor];
        ruleVendors.forEach((v) => vendors.add(v));
      }
    }

    // Also collect from registered packs
    for (const [, pack] of this._getRegisteredPacks()) {
      for (const rule of pack.rules) {
        if (rule.vendor) {
          const ruleVendors = Array.isArray(rule.vendor) ? rule.vendor : [rule.vendor];
          ruleVendors.forEach((v) => vendors.add(v));
        }
      }
    }

    return Array.from(vendors).sort();
  }

  /**
   * Get the appropriate configuration target based on workspace availability.
   * Falls back to Global when no workspace is open.
   */
  private _getConfigTarget(): vscode.ConfigurationTarget {
    return vscode.workspace.workspaceFolders?.length
      ? vscode.ConfigurationTarget.Workspace
      : vscode.ConfigurationTarget.Global;
  }

  private async _updateSetting(key: unknown, value: unknown): Promise<void> {
    if (typeof key !== 'string' || SWITCH_SETTINGS.has(key)) return;
    const config = vscode.workspace.getConfiguration('sentriflow');
    await config.update(key, value, this._getConfigTarget());
    await this._sendSettings();
  }

  private async _toggleRule(ruleId: unknown): Promise<void> {
    if (typeof ruleId !== 'string' || ruleId.length === 0) return;
    const isDisabled = this._getDisabledRulesSet().has(ruleId);
    await updateRuleIds(undefined, isDisabled ? { enable: [ruleId] } : { disable: [ruleId] });
    await this._sendSettings();
  }

  private async _enableRule(ruleId: unknown): Promise<void> {
    if (typeof ruleId !== 'string' || ruleId.length === 0) return;
    await updateRuleIds(undefined, { enable: [ruleId] });
    await this._sendSettings();
  }

  /** A pack switch: Enable or Disable on the pack, as the Rules view does. */
  private async _togglePack(pack: unknown): Promise<void> {
    if (typeof pack !== 'string' || pack.length === 0) return;
    await togglePack(pack);
    await this._sendSettings();
  }

  /** The "Blocked packs" field: each added or removed pack goes through the pack switch. */
  private async _setBlockedPacks(packs: unknown): Promise<void> {
    if (!Array.isArray(packs)) return;
    await setBlockedPacks(packs.filter((p): p is string => typeof p === 'string'));
    await this._sendSettings();
  }

  /** A vendor chip: turn the vendor off or on for the pack, keeping its other switches. */
  private async _setPackVendor(pack: unknown, vendor: unknown, disabled: unknown): Promise<void> {
    if (typeof pack !== 'string' || typeof vendor !== 'string' || typeof disabled !== 'boolean') return;
    await updatePackOverride(pack, disabled ? { disableVendors: [vendor] } : { enableVendors: [vendor] });
    await this._sendSettings();
  }

  /** An About button: open the link with that id from the fixed list; anything else is ignored. */
  private async _openLink(id: unknown): Promise<void> {
    if (!isAboutLinkId(id)) return;
    await vscode.env.openExternal(vscode.Uri.parse(ABOUT_LINKS[id]));
  }

  private _getHtmlContent(webview: vscode.Webview): string {
    const nonce = this._getNonce();
    // The framework filter's choices: All rules, then each bundled framework
    const frameworkOptions = frameworkFilterOptions(this._frameworks)
      .map((option) => `<option value="${escapeHtml(option.value)}">${escapeHtml(option.label)}</option>`)
      .join('\n      ');
    // The About rows and the buttons that open a link (each by id; the host holds the URLs)
    const aboutRowsHtml = aboutRows(buildInfo())
      .map(
        (row) =>
          `<div class="setting-row">\n    <div class="about-label">${escapeHtml(row.label)}</div>\n    <div class="about-value">${escapeHtml(row.value)}</div>\n  </div>`,
      )
      .join('\n  ');
    const aboutButtonsHtml = ABOUT_BUTTONS.map((button) => {
      const target = button.id === 'email' ? SUPPORT_EMAIL : ABOUT_LINKS[button.id];
      return `<button class="about-button" data-link="${escapeHtml(button.id)}" title="${escapeHtml(target)}">${escapeHtml(button.label)}</button>`;
    }).join('\n    ');

    // Note: This HTML is static and safe. Dynamic content is handled via
    // postMessage and DOM APIs in the script, using textContent for text
    // and createElement for structure.
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
  <title>SentriFlow Settings</title>
  <style>
    body {
      font-family: var(--vscode-font-family);
      font-size: var(--vscode-font-size);
      color: var(--vscode-foreground);
      background: var(--vscode-sideBar-background);
      padding: 0 10px 10px 10px;
      margin: 0;
    }
    h3 {
      margin: 16px 0 8px 0;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: var(--vscode-sideBarSectionHeader-foreground);
      border-bottom: 1px solid var(--vscode-sideBarSectionHeader-border);
      padding-bottom: 4px;
    }
    .setting-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 0;
      border-bottom: 1px solid var(--vscode-widget-border, transparent);
    }
    .setting-row:last-child { border-bottom: none; }
    .setting-label { flex: 1; font-size: 12px; }
    .setting-description {
      font-size: 11px;
      color: var(--vscode-descriptionForeground);
      margin-top: 2px;
    }
    select {
      background: var(--vscode-dropdown-background);
      color: var(--vscode-dropdown-foreground);
      border: 1px solid var(--vscode-dropdown-border);
      padding: 4px 8px;
      font-size: 12px;
      border-radius: 2px;
      cursor: pointer;
    }
    select:focus { outline: 1px solid var(--vscode-focusBorder); }
    .setting-input {
      background: var(--vscode-input-background);
      color: var(--vscode-input-foreground);
      border: 1px solid var(--vscode-input-border);
      padding: 4px 8px;
      font-size: 12px;
      border-radius: 2px;
      width: 180px;
    }
    .setting-input:focus { outline: 1px solid var(--vscode-focusBorder); }
    .toggle {
      position: relative;
      width: 36px;
      height: 20px;
      background: var(--vscode-checkbox-background);
      border: 1px solid var(--vscode-checkbox-border);
      border-radius: 10px;
      cursor: pointer;
      transition: background 0.2s;
    }
    .toggle.active { background: var(--vscode-button-background); }
    .toggle::after {
      content: '';
      position: absolute;
      width: 14px;
      height: 14px;
      background: var(--vscode-checkbox-foreground);
      border-radius: 50%;
      top: 2px;
      left: 2px;
      transition: left 0.2s;
    }
    .toggle.active::after { left: 18px; }
    .pack-card {
      background: var(--vscode-editor-background);
      border: 1px solid var(--vscode-widget-border);
      border-radius: 4px;
      padding: 10px;
      margin-bottom: 8px;
    }
    .pack-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 8px;
    }
    .pack-name { font-weight: 600; font-size: 12px; }
    .pack-info {
      font-size: 11px;
      color: var(--vscode-descriptionForeground);
    }
    .vendor-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
      margin-top: 8px;
    }
    .vendor-chip {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 10px;
      font-size: 11px;
      cursor: pointer;
      background: var(--vscode-badge-background);
      color: var(--vscode-badge-foreground);
      transition: opacity 0.2s;
    }
    .vendor-chip.disabled {
      opacity: 0.5;
      text-decoration: line-through;
    }
    .vendor-chip:hover { opacity: 0.8; }
    .disabled-rules-list {
      max-height: 200px;
      overflow-y: auto;
      background: var(--vscode-editor-background);
      border: 1px solid var(--vscode-widget-border);
      border-radius: 4px;
      padding: 4px;
    }
    .disabled-rule-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 4px 8px;
      font-size: 11px;
      border-radius: 2px;
    }
    .disabled-rule-item:hover {
      background: var(--vscode-list-hoverBackground);
    }
    .remove-btn {
      background: none;
      border: none;
      color: var(--vscode-errorForeground);
      cursor: pointer;
      padding: 2px 6px;
      font-size: 12px;
      border-radius: 2px;
    }
    .remove-btn:hover {
      background: var(--vscode-inputValidation-errorBackground);
    }
    .about-label { flex: 1; font-size: 12px; }
    .about-value {
      font-size: 12px;
      color: var(--vscode-descriptionForeground);
      text-align: right;
      overflow-wrap: anywhere;
    }
    .about-buttons {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 8px;
    }
    .about-button {
      background: var(--vscode-button-secondaryBackground, var(--vscode-button-background));
      color: var(--vscode-button-secondaryForeground, var(--vscode-button-foreground));
      border: 1px solid var(--vscode-button-border, transparent);
      padding: 4px 10px;
      font-size: 12px;
      border-radius: 2px;
      cursor: pointer;
    }
    .about-button:hover { background: var(--vscode-button-secondaryHoverBackground, var(--vscode-button-hoverBackground)); }
    .about-button:focus { outline: 1px solid var(--vscode-focusBorder); }
    .empty-state {
      text-align: center;
      padding: 16px;
      color: var(--vscode-descriptionForeground);
      font-size: 11px;
    }
  </style>
</head>
<body>
  <h3>General</h3>
  <div class="setting-row">
    <div class="setting-label">
      Default Vendor
      <div class="setting-description">Vendor for parsing configuration files</div>
    </div>
    <select id="defaultVendor">
      <option value="auto">Auto-detect</option>
    </select>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Show Vendor in Status Bar
      <div class="setting-description">Display detected vendor name</div>
    </div>
    <div class="toggle" id="showVendorInStatusBar"></div>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Open Problems After a Scan
      <div class="setting-description">When a scan you start finds issues</div>
    </div>
    <div class="toggle" id="revealResultsOnScan"></div>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Tree Grouping
      <div class="setting-description">How to organize rules in the tree view</div>
    </div>
    <select id="treeGrouping">
      <option value="vendor">Vendor → Rules</option>
      <option value="category">Category → Rules</option>
      <option value="category-vendor">Category → Vendor → Rules</option>
      <option value="vendor-category">Vendor → Category → Rules</option>
      <option value="framework">Framework → Control → Rules</option>
    </select>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Show Tags Section
      <div class="setting-description">Show "By Tag" section in tree view</div>
    </div>
    <div class="toggle" id="showTagsSection"></div>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Tag Type Filter
      <div class="setting-description">Filter tags by type in tree view</div>
    </div>
    <select id="tagTypeFilter">
      <option value="all">All Types</option>
      <option value="security">Security</option>
      <option value="operational">Operational</option>
      <option value="compliance">Compliance</option>
      <option value="general">General</option>
    </select>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Framework Filter
      <div class="setting-description">${escapeHtml(FILTER_SETTING_HINT)}</div>
    </div>
    <select id="frameworkFilter">
      ${frameworkOptions}
    </select>
  </div>
  <div class="setting-row">
    <div class="setting-label">
      Filter Special IP Ranges
      <div class="setting-description">Hide 0.0.0.0, loopback, multicast, reserved IPs</div>
    </div>
    <div class="toggle" id="ipFilterSpecialRanges"></div>
  </div>

  <h3>External Packs</h3>
  <div class="setting-row">
    <div class="setting-label">
      Blocked Packs
      <div class="setting-description">Comma-separated names of packs to turn off</div>
    </div>
    <input type="text" id="blockedPacksInput" class="setting-input" placeholder="pack-name-1, pack-name-2">
  </div>

  <h3>Rule Packs</h3>
  <div id="packsContainer"></div>

  <h3>Disabled Rules (<span id="disabledCount">0</span>)</h3>
  <div id="disabledRulesContainer" class="disabled-rules-list">
    <div class="empty-state">No rules disabled</div>
  </div>

  <h3>About</h3>
  ${aboutRowsHtml}
  <div class="about-buttons">
    ${aboutButtonsHtml}
    <button class="about-button" id="aboutGetStarted">Get Started</button>
  </div>

  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    let currentSettings = {};

    const defaultVendorSelect = document.getElementById('defaultVendor');
    const showVendorToggle = document.getElementById('showVendorInStatusBar');
    const revealResultsToggle = document.getElementById('revealResultsOnScan');
    const treeGroupingSelect = document.getElementById('treeGrouping');
    const showTagsSectionToggle = document.getElementById('showTagsSection');
    const tagTypeFilterSelect = document.getElementById('tagTypeFilter');
    const frameworkFilterSelect = document.getElementById('frameworkFilter');
    const ipFilterSpecialRangesToggle = document.getElementById('ipFilterSpecialRanges');
    const blockedPacksInput = document.getElementById('blockedPacksInput');
    const packsContainer = document.getElementById('packsContainer');
    const disabledRulesContainer = document.getElementById('disabledRulesContainer');
    const disabledCountSpan = document.getElementById('disabledCount');

    vscode.postMessage({ command: 'getSettings' });

    window.addEventListener('message', (event) => {
      const message = event.data;
      if (message.command === 'settings') {
        currentSettings = message.settings;
        updateUI(message);
      }
    });

    defaultVendorSelect.addEventListener('change', () => {
      vscode.postMessage({
        command: 'updateSetting',
        key: 'defaultVendor',
        value: defaultVendorSelect.value,
      });
    });

    showVendorToggle.addEventListener('click', () => {
      const newValue = !showVendorToggle.classList.contains('active');
      vscode.postMessage({
        command: 'updateSetting',
        key: 'showVendorInStatusBar',
        value: newValue,
      });
    });

    revealResultsToggle.addEventListener('click', () => {
      const newValue = !revealResultsToggle.classList.contains('active');
      vscode.postMessage({
        command: 'updateSetting',
        key: 'revealResultsOnScan',
        value: newValue,
      });
    });

    treeGroupingSelect.addEventListener('change', () => {
      vscode.postMessage({
        command: 'updateSetting',
        key: 'treeGrouping',
        value: treeGroupingSelect.value,
      });
    });

    showTagsSectionToggle.addEventListener('click', () => {
      const newValue = !showTagsSectionToggle.classList.contains('active');
      vscode.postMessage({
        command: 'updateSetting',
        key: 'showTagsSection',
        value: newValue,
      });
    });

    tagTypeFilterSelect.addEventListener('change', () => {
      vscode.postMessage({
        command: 'updateSetting',
        key: 'tagTypeFilter',
        value: tagTypeFilterSelect.value,
      });
    });

    frameworkFilterSelect.addEventListener('change', () => {
      vscode.postMessage({
        command: 'updateSetting',
        key: 'frameworkFilter',
        value: frameworkFilterSelect.value,
      });
    });

    ipFilterSpecialRangesToggle.addEventListener('click', () => {
      const newValue = !ipFilterSpecialRangesToggle.classList.contains('active');
      vscode.postMessage({
        command: 'updateSetting',
        key: 'ipAddresses.filterSpecialRanges',
        value: newValue,
      });
    });

    // About: each button sends its link id (never a URL); the extension opens the page
    document.querySelectorAll('[data-link]').forEach((button) => {
      button.addEventListener('click', () => {
        vscode.postMessage({ command: 'openLink', id: button.getAttribute('data-link') });
      });
    });
    document.getElementById('aboutGetStarted').addEventListener('click', () => {
      vscode.postMessage({ command: 'getStarted' });
    });

    blockedPacksInput.addEventListener('change', () => {
      // Parse comma-separated list, trim whitespace, filter empty
      const packsArray = blockedPacksInput.value
        .split(',')
        .map(p => p.trim())
        .filter(p => p.length > 0);
      vscode.postMessage({
        command: 'setBlockedPacks',
        packs: packsArray,
      });
    });

    function updateUI(data) {
      // Populate vendors dropdown dynamically
      const currentValue = data.settings.defaultVendor;
      while (defaultVendorSelect.options.length > 1) {
        defaultVendorSelect.remove(1);
      }
      if (data.allVendors && data.allVendors.length > 0) {
        data.allVendors.forEach(vendor => {
          const option = document.createElement('option');
          option.value = vendor;
          option.textContent = vendor;
          defaultVendorSelect.appendChild(option);
        });
      }
      defaultVendorSelect.value = currentValue;

      showVendorToggle.classList.toggle('active', data.settings.showVendorInStatusBar);
      revealResultsToggle.classList.toggle('active', data.settings.revealResultsOnScan !== false);
      treeGroupingSelect.value = data.settings.treeGrouping || 'vendor';
      showTagsSectionToggle.classList.toggle('active', data.settings.showTagsSection !== false);
      tagTypeFilterSelect.value = data.settings.tagTypeFilter || 'all';
      frameworkFilterSelect.value = data.settings.frameworkFilter || 'all';
      ipFilterSpecialRangesToggle.classList.toggle('active', data.settings.ipFilterSpecialRanges === true);

      // Update external packs settings
      blockedPacksInput.value = (data.settings.blockedPacks || []).join(', ');

      // Clear and rebuild packs using DOM APIs
      while (packsContainer.firstChild) {
        packsContainer.removeChild(packsContainer.firstChild);
      }

      data.packs.forEach(pack => {
        const card = document.createElement('div');
        card.className = 'pack-card';

        const header = document.createElement('div');
        header.className = 'pack-header';

        const nameContainer = document.createElement('div');
        const nameSpan = document.createElement('span');
        nameSpan.className = 'pack-name';
        nameSpan.textContent = pack.name;
        const infoSpan = document.createElement('span');
        infoSpan.className = 'pack-info';
        infoSpan.textContent = ' (' + pack.ruleCount + ' rules' + (pack.isPartial ? ', partly disabled' : '') + ')';
        nameContainer.appendChild(nameSpan);
        nameContainer.appendChild(infoSpan);

        const toggle = document.createElement('div');
        toggle.className = 'toggle' + (pack.isEnabled ? ' active' : '');
        toggle.title = pack.isEnabled ? 'Disable the pack' : 'Enable the pack';
        toggle.addEventListener('click', () => {
          vscode.postMessage({
            command: 'togglePack',
            pack: pack.name,
          });
        });

        header.appendChild(nameContainer);
        header.appendChild(toggle);
        card.appendChild(header);

        if (pack.vendors.length > 0) {
          const chipsContainer = document.createElement('div');
          chipsContainer.className = 'vendor-chips';

          pack.vendors.forEach(v => {
            const chip = document.createElement('span');
            chip.className = 'vendor-chip' + (pack.disabledVendors.includes(v) ? ' disabled' : '');
            chip.textContent = v;
            chip.title = 'Turn ' + v + ' off or on for this pack (applies to ' + v + ' files)';
            chip.addEventListener('click', () => {
              vscode.postMessage({
                command: 'setPackVendor',
                pack: pack.name,
                vendor: v,
                disabled: !pack.disabledVendors.includes(v),
              });
            });
            chipsContainer.appendChild(chip);
          });

          card.appendChild(chipsContainer);
        }

        packsContainer.appendChild(card);
      });

      // Update disabled rules using DOM APIs
      disabledCountSpan.textContent = String(data.settings.disabledRules.length);

      while (disabledRulesContainer.firstChild) {
        disabledRulesContainer.removeChild(disabledRulesContainer.firstChild);
      }

      if (data.settings.disabledRules.length === 0) {
        const emptyState = document.createElement('div');
        emptyState.className = 'empty-state';
        emptyState.textContent = 'No rules disabled';
        disabledRulesContainer.appendChild(emptyState);
      } else {
        data.settings.disabledRules.sort().forEach(ruleId => {
          const item = document.createElement('div');
          item.className = 'disabled-rule-item';

          const ruleSpan = document.createElement('span');
          ruleSpan.textContent = ruleId;

          const removeBtn = document.createElement('button');
          removeBtn.className = 'remove-btn';
          removeBtn.textContent = '×';
          removeBtn.title = 'Enable rule';
          removeBtn.addEventListener('click', () => {
            vscode.postMessage({
              command: 'enableRule',
              ruleId: ruleId,
            });
          });

          item.appendChild(ruleSpan);
          item.appendChild(removeBtn);
          disabledRulesContainer.appendChild(item);
        });
      }
    }
  </script>
</body>
</html>`;
  }

  /**
   * SEC-002: Generate cryptographically secure nonce for CSP.
   * Uses crypto.randomBytes instead of Math.random for security.
   */
  private _getNonce(): string {
    return crypto.randomBytes(16).toString('base64');
  }
}
