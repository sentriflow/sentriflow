declare const __VERSION__: string;

import * as vscode from 'vscode';
import { cmdSanitiseConfig, cmdSanitiseFolder } from './commands/sanitise';
import { clearRetainedScanReports, cmdGenerateAssessmentReport } from './commands/assessmentReport';
import {
  IncrementalParser,
  SchemaAwareParser,
  RuleEngine,
  RULE_ID_PATTERN,
  detectVendor,
  getVendor,
  isValidVendor,
  getAvailableVendors,
  VALID_VENDOR_IDS,
  isValidVendorId,
  // Shared validation utilities (DRY)
  validateRule,
  isValidRulePack,
  ruleAppliesToVendor,
  // JSON Rules compilation
  compileJsonRules,
} from '@sentriflow/core';
import type {
  IRule,
  RuleVendor,
  RulePack,
  PackDisableConfig,
  VendorSchema,
  IncrementalParserOptions,
} from '@sentriflow/core';
import { allRules, getRulesByVendor } from '@sentriflow/rules-default';
import { RulesTreeProvider, RuleTreeItem } from './providers/RulesTreeProvider';
import { SettingsWebviewProvider } from './providers/SettingsWebviewProvider';
import { SentriFlowHoverProvider } from './providers/HoverProvider';
import {
  IPAddressesTreeProvider,
  IPTreeItem,
} from './providers/IPAddressesTreeProvider';
import { SuppressionsTreeProvider } from './providers/SuppressionsTreeProvider';
import { frameworkIndex } from './frameworks/bundled';
import { unknownFilterWarning } from './frameworks/frameworkText';
import { SentriFlowCodeActionProvider } from './providers/CodeActionProvider';
import { CustomRulesLoader } from './providers/CustomRulesLoader';
import { CustomRulesCompletionProvider } from './providers/CustomRulesCompletionProvider';
// Import utilities from extracted modules
import {
  parseCommaSeparated,
  formatCategory,
  getUniqueCategoriesFromRules,
  isConfigFile as isConfigFilePath,
  formatLogMessage,
  formatDebugMessage,
  SUPPORTED_LANGUAGES,
  DEBOUNCE_MS,
  MAX_FILE_SIZE,
  CONFIG_EXTENSIONS,
} from './utils/helpers';

// Import state management
import { initState, getState, disposeState } from './state/context';

// Import services - these replace local implementations
import { scheduleScan, runScan, rescanActiveEditor } from './services/scanner';
import { getDisabledRulesSet, getAllRules, getRuleById, readDisableSources } from './services/ruleManager';
import { SuppressionManager } from './services/suppressionManager';
import { rememberEditor } from './services/recentEditor';
import { WALKTHROUGH_SHOWN_KEY, shouldOpenWalkthrough, walkthroughRef } from './services/firstRun';
import { cmdCompareConfiguration } from './commands/compareConfiguration';
import { registerConsistency } from './consistency/review';
import { closeSampleConfig, closeSampleConfigs, isSampleConfig, openSampleConfig } from './services/sampleConfig';

// Import handlers
import { onDocumentChange, onDocumentClose, onActiveEditorChange, onConfigurationChange } from './handlers/events';

// Import UI
import { updateStatusBar, updateVendorStatusBar } from './ui/statusBar';

// Import all command handlers from extracted modules
import {
  // Scanning commands
  cmdScanFile,
  cmdExplainVendorDetection,
  cmdScanSelection,
  cmdScanBulk,
  cmdScanMatchingFiles,
  cmdSetLanguage,
  cmdToggleDebug,
  // Rules commands
  cmdShowRulePacks,
  cmdDisableTreeItem,
  cmdEnableTreeItem,
  cmdCopyRuleId,
  cmdViewRuleDetails,
  cmdTogglePack,
  cmdToggleVendor,
  cmdDisableRuleById,
  cmdEnableRuleById,
  cmdShowDisabled,
  cmdFilterTagType,
  cmdFilterByFramework,
  cmdFilterByCategory,
  cmdSelectVendor,
  // Custom rules commands
  cmdCreateCustomRulesFile,
  cmdCopyRuleToCustom,
  cmdDeleteCustomRule,
  cmdEditCustomRule,
  // Suppression commands
  cmdSuppressOccurrence,
  cmdSuppressRuleInFile,
  cmdSuppressInExplorer,
  cmdRemoveSuppression,
  cmdClearFileSuppressions,
  cmdClearAllSuppressions,
  cmdFocusSuppressionsView,
} from './commands';

// Re-export parseCommaSeparated for external consumers (testing)
export { parseCommaSeparated } from './utils/helpers';

// ============================================================================
// Configuration Constants
// ============================================================================

// Note: SUPPORTED_LANGUAGES, DEBOUNCE_MS, MAX_FILE_SIZE, CONFIG_EXTENSIONS
// are now imported from './utils/helpers'

// ============================================================================
// Rule Pack Management
// ============================================================================

// SEC-004: Use centralized VALID_VENDOR_IDS from @sentriflow/core instead of local duplicate

/** Default pack name */
const DEFAULT_PACK_NAME = 'sf-default';

/** Default pack containing built-in rules */
const defaultPack: RulePack = {
  name: DEFAULT_PACK_NAME,
  version: __VERSION__,
  publisher: 'SentriFlow',
  description: 'Default rules for network configuration validation',
  license: 'Apache-2.0',
  priority: 0,
  rules: [], // Populated dynamically via getRulesByVendor
};

// Note: ruleAppliesToVendor is now imported from @sentriflow/core

// Note: parseCommaSeparated() is now imported from './utils/helpers'
// Note: getDisabledRulesSet, getAllRules, getRuleById, rescanActiveEditor moved to services/ruleManager.ts and services/scanner.ts


/**
 * Open the Get Started walkthrough on the first activation only. The flag is
 * set before the walkthrough opens, so a failure to open it is not retried.
 */
async function openWalkthroughOnce(): Promise<void> {
  if (!shouldOpenWalkthrough(extensionContext.globalState.get<boolean>(WALKTHROUGH_SHOWN_KEY))) {
    return;
  }
  await extensionContext.globalState.update(WALKTHROUGH_SHOWN_KEY, true);
  await vscode.commands.executeCommand('sentriflow.getStarted');
}

/**
 * Prompt user about default rules preference on first activation.
 * Uses globalState to persist the "already asked" flag across VS Code restarts.
 */
async function promptDefaultRulesOnce(): Promise<void> {
  const PROMPT_KEY = 'sentriflow.defaultRulesPrompted';

  // Check if we've already prompted the user
  const alreadyPrompted = extensionContext.globalState.get<boolean>(
    PROMPT_KEY,
    false
  );
  if (alreadyPrompted) {
    return;
  }

  // Show the prompt
  const result = await vscode.window.showInformationMessage(
    'SentriFlow: Would you like to enable the built-in default rules for configuration validation?',
    { modal: false },
    'Yes, Enable',
    'No, Disable'
  );

  // Mark as prompted regardless of choice (even if dismissed)
  await extensionContext.globalState.update(PROMPT_KEY, true);

  if (result === 'No, Disable') {
    const config = vscode.workspace.getConfiguration('sentriflow');
    await config.update(
      'enableDefaultRules',
      false,
      vscode.ConfigurationTarget.Global
    );
    log('Default rules disabled by user choice during first activation');
    vscode.window.showInformationMessage(
      'SentriFlow: Default rules disabled. You can re-enable them in settings.'
    );
    rulesTreeProvider.refresh();
    rescanActiveEditor();
  } else if (result === 'Yes, Enable') {
    log('Default rules confirmed enabled by user during first activation');
  } else {
    // User dismissed the prompt - keep default (enabled)
    log('Default rules prompt dismissed, keeping default (enabled)');
  }
}

// ============================================================================
// Vendor Configuration
// ============================================================================

/**
 * Get the configured vendor option from VS Code settings.
 * Returns 'auto' or a specific vendor ID.
 */
function getConfiguredVendor(): VendorSchema | 'auto' {
  const config = vscode.workspace.getConfiguration('sentriflow');
  const vendorSetting = config.get<string>('defaultVendor', 'auto');

  if (vendorSetting === 'auto') {
    return 'auto';
  }

  if (isValidVendor(vendorSetting)) {
    return getVendor(vendorSetting);
  }

  // Invalid vendor setting - fallback to auto
  log(`Invalid vendor setting: ${vendorSetting}, falling back to auto`);
  return 'auto';
}

/**
 * Check if vendor should be shown in status bar.
 */
function shouldShowVendorInStatusBar(): boolean {
  const config = vscode.workspace.getConfiguration('sentriflow');
  return config.get<boolean>('showVendorInStatusBar', true);
}

// ============================================================================
// Singleton Instances - Reused across all scans to avoid GC pressure
// ============================================================================

// Create incremental parser with auto-detection by default
// Vendor will be resolved per-document based on settings
let incrementalParser = new IncrementalParser({ vendor: 'auto' });

const engine = new RuleEngine({
  enableTimeoutProtection: true,
  executionOptions: {
    timeoutMs: 100, // 100ms per rule per node
    maxTimeouts: 3, // Auto-disable after 3 timeouts
    onTimeout: (ruleId: string, nodeId: string, elapsedMs: number) => {
      log(
        `Rule ${ruleId} exceeded timeout (${elapsedMs.toFixed(
          1
        )}ms) on node: ${nodeId}`
      );
    },
    onRuleDisabled: (ruleId: string, reason: string) => {
      log(`Rule ${ruleId} auto-disabled: ${reason}`);
      vscode.window.showWarningMessage(
        `SentriFlow: Rule ${ruleId} was auto-disabled due to slow performance`
      );
    },
    onError: (ruleId: string, nodeId: string, error: unknown) => {
      log(
        `[ERROR] Rule ${ruleId} failed on ${nodeId}: ${
          error instanceof Error ? error.stack ?? error.message : String(error)
        }`
      );
    },
  },
});

// Track when rules change to rebuild index only when needed
let rulesVersion = 0;

// Module-level rule map for O(1) lookup by rule ID (used for diagnostics with category)
let currentRuleMap = new Map<string, IRule>();

// Note: getRuleById moved to services/ruleManager.ts
// Note: formatCategory() is now imported from './utils/helpers'

// Track current vendor for status bar display
let currentVendor: VendorSchema | null = null;

// Category filter for diagnostics (undefined = show all)
let categoryFilter: string | undefined = undefined;

/**
 * Get unique categories from current rules.
 */
function getUniqueCategories(): string[] {
  return getUniqueCategoriesFromRules(currentRuleMap.values());
}

// ============================================================================
// Extension State
// ============================================================================
let extensionContext: vscode.ExtensionContext;
let outputChannel: vscode.OutputChannel;
let statusBarItem: vscode.StatusBarItem;
let vendorStatusBarItem: vscode.StatusBarItem;
let diagnosticCollection: vscode.DiagnosticCollection;
let rulesTreeProvider: RulesTreeProvider;
let settingsWebviewProvider: SettingsWebviewProvider;
let ipAddressesTreeProvider: IPAddressesTreeProvider;
let suppressionsTreeProvider: SuppressionsTreeProvider;
let customRulesLoader: CustomRulesLoader;

// Debounce timers per document URI
const debounceTimers = new Map<string, NodeJS.Timeout>();

// Track scan version to cancel stale results
const scanVersions = new Map<string, number>();

// Per-document vendor overrides (URI → vendor ID)
const documentVendorOverrides = new Map<string, string>();

/** Storage key for persisting vendor overrides */
const VENDOR_OVERRIDES_STORAGE_KEY = 'sentriflow.documentVendorOverrides';

// Suppression manager for diagnostic suppressions
const suppressionManager = new SuppressionManager();

// Note: DEBOUNCE_MS, MAX_FILE_SIZE, CONFIG_EXTENSIONS are now imported from './utils/helpers'

// Debug mode - only log when explicitly enabled (read from settings on activation)
let debugMode = vscode.workspace.getConfiguration('sentriflow').get<boolean>('debug', false);


// ============================================================================
// Activation
// ============================================================================
export function activate(context: vscode.ExtensionContext): void {
  try {
    // Store context for use in API functions
    extensionContext = context;

    // Create output channel (lazy - don't show unless needed)
    outputChannel = vscode.window.createOutputChannel('SentriFlow Linter');

    // Create status bar item for scan results
    statusBarItem = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Left,
      100
    );
    statusBarItem.command = 'sentriflow.scan';
    statusBarItem.tooltip = 'Click to scan current file';
    statusBarItem.show();

    // Create status bar item for vendor selection
    vendorStatusBarItem = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Left,
      99
    );
    vendorStatusBarItem.command = 'sentriflow.selectVendor';
    vendorStatusBarItem.tooltip = 'Click to change vendor';
    vendorStatusBarItem.show();

    // Create diagnostic collection
    diagnosticCollection =
      vscode.languages.createDiagnosticCollection('sentriflow');

    // Create and register Rules TreeView
    rulesTreeProvider = new RulesTreeProvider();
    rulesTreeProvider.initialize(
      () => defaultPack,
      () => allRules,
      readDisableSources,
      () => customRulesLoader?.getRulesForDisplay() ?? [] // ignores enabled setting for tree display
    );
    const rulesTreeView = vscode.window.createTreeView('sentriflowRules', {
      treeDataProvider: rulesTreeProvider,
      showCollapseAll: true,
    });
    context.subscriptions.push(rulesTreeView);
    // The view's description shows the framework filter
    rulesTreeProvider.attachView(rulesTreeView);
    const startFilter = rulesTreeProvider.currentFilter();
    if (startFilter.kind === 'unknown') {
      vscode.window.showWarningMessage(unknownFilterWarning(startFilter.value));
    }

    // Create and register Settings Webview
    settingsWebviewProvider = new SettingsWebviewProvider(context.extensionUri);
    settingsWebviewProvider.initialize(
      () => defaultPack,
      () => allRules,
      getDisabledRulesSet
    );
    context.subscriptions.push(
      vscode.window.registerWebviewViewProvider(
        SettingsWebviewProvider.viewType,
        settingsWebviewProvider
      )
    );

    // Create and register IP Addresses TreeView
    ipAddressesTreeProvider = new IPAddressesTreeProvider();
    const ipAddressesTreeView = vscode.window.createTreeView(
      'sentriflowIPAddresses',
      {
        treeDataProvider: ipAddressesTreeProvider,
        showCollapseAll: true,
      }
    );
    context.subscriptions.push(ipAddressesTreeView);

    // Initialize IP view with current document
    if (vscode.window.activeTextEditor) {
      ipAddressesTreeProvider.updateFromDocument(
        vscode.window.activeTextEditor.document
      );
    }

    // Create and initialize Custom Rules Loader
    customRulesLoader = new CustomRulesLoader(context);
    customRulesLoader.initialize(); // Async initialization - will complete in background
    context.subscriptions.push({ dispose: () => customRulesLoader.dispose() });

    // Re-scan when custom rules change
    context.subscriptions.push(
      customRulesLoader.onDidChangeRules(() => {
        log('Custom rules changed, triggering rescan');
        rescanActiveEditor();
      })
    );

    // Create and register Suppressions TreeView
    suppressionsTreeProvider = new SuppressionsTreeProvider();
    const suppressionsTreeView = vscode.window.createTreeView('sentriflowSuppressions', {
      treeDataProvider: suppressionsTreeProvider,
      showCollapseAll: true,
    });
    context.subscriptions.push(suppressionsTreeView);

    // Load persisted vendor overrides from workspace state
    const savedOverrides = context.workspaceState.get<Record<string, string>>(
      VENDOR_OVERRIDES_STORAGE_KEY,
      {}
    );
    for (const [uri, vendorId] of Object.entries(savedOverrides)) {
      documentVendorOverrides.set(uri, vendorId);
    }

    // Initialize centralized state for extracted modules
    // This allows services, handlers, and UI modules to access shared state via getState()
    initState({
      // VS Code Integration
      context,
      outputChannel,
      diagnosticCollection,

      // UI Components
      statusBarItem,
      vendorStatusBarItem,

      // Tree Providers
      rulesTreeProvider,
      ipAddressesTreeProvider,
      suppressionsTreeProvider,
      settingsWebviewProvider,
      customRulesLoader,

      // Parser & Engine (from module-level singletons)
      incrementalParser,
      engine,

      // Rules State
      rulesVersion,
      currentRuleMap,
      currentVendor,
      categoryFilter,

      // Pack Management State
      defaultPack,

      // Scan State
      debounceTimers,
      scanVersions,
      debugMode,

      // Per-document vendor overrides
      documentVendorOverrides,

      // Suppression management
      suppressionManager,
    });

    // Initialize status bar displays (must be after initState)
    updateStatusBar('ready');

    // Connect SuppressionsTreeProvider to SuppressionManager
    suppressionsTreeProvider.setSuppressionManager(suppressionManager);

    // Set context key for suppressions (for keyboard shortcut when clauses)
    const updateSuppressionContext = () => {
      const hasSuppressions = suppressionManager.getSuppressionCount() > 0;
      vscode.commands.executeCommand('setContext', 'sentriflow.hasSuppressions', hasSuppressions);
    };
    suppressionManager.onDidChange(updateSuppressionContext);

    // Re-apply suppressions when the shared suppression file changes
    // (edited by hand, git checkout, or written by a suppress command).
    suppressionManager.onDidChange(() => {
      for (const doc of vscode.workspace.textDocuments) {
        if (SUPPORTED_LANGUAGES.includes(doc.languageId)) {
          scheduleScan(doc, 0);
        }
      }
    });
    context.subscriptions.push(suppressionManager);

    // Initialize suppression manager (must be after initState)
    suppressionManager
      .initialize()
      .then(() => {
        updateSuppressionContext();
      })
      .catch((err) => {
        log(`Failed to initialize suppression manager: ${(err as Error).message}`);
      });

    // Register hover provider for diagnostic tooltips with category and tags
    const hoverProvider = new SentriFlowHoverProvider(
      diagnosticCollection,
      getRuleById
    );
    context.subscriptions.push(
      vscode.languages.registerHoverProvider({ scheme: 'file' }, hoverProvider)
    );

    // Register code action provider for quick fix menu (Cmd+. / Ctrl+.)
    const codeActionProvider = new SentriFlowCodeActionProvider();
    context.subscriptions.push(
      vscode.languages.registerCodeActionsProvider(
        { scheme: 'file' },
        codeActionProvider,
        { providedCodeActionKinds: SentriFlowCodeActionProvider.providedCodeActionKinds }
      )
    );

    // Register completion provider for custom rules JSON files
    const customRulesCompletionProvider = new CustomRulesCompletionProvider();
    context.subscriptions.push(
      vscode.languages.registerCompletionItemProvider(
        { scheme: 'file', pattern: '**/.sentriflow/rules/*.json' },
        customRulesCompletionProvider,
        '"', // Trigger on quote
        ':' // Trigger on colon
      )
    );

    // Register commands
    registerConsistency(context);
    context.subscriptions.push(
      vscode.commands.registerCommand('sentriflow.scan', cmdScanFile),
      vscode.commands.registerCommand('sentriflow.generateAssessmentReport', cmdGenerateAssessmentReport),
      vscode.commands.registerCommand('sentriflow.compareConfiguration', cmdCompareConfiguration),
      vscode.commands.registerCommand('sentriflow.explainVendorDetection', cmdExplainVendorDetection),
      vscode.commands.registerCommand(
        'sentriflow.scanSelection',
        cmdScanSelection
      ),
      vscode.commands.registerCommand('sentriflow.scanBulk', cmdScanBulk),
      vscode.commands.registerCommand('sentriflow.scanMatchingFiles', cmdScanMatchingFiles),
      vscode.commands.registerCommand('sentriflow.sanitiseConfig', cmdSanitiseConfig),
      vscode.commands.registerCommand('sentriflow.sanitiseFolder', cmdSanitiseFolder),
      vscode.commands.registerCommand('sentriflow.setLanguage', cmdSetLanguage),
      vscode.commands.registerCommand('sentriflow.toggleDebug', cmdToggleDebug),
      vscode.commands.registerCommand(
        'sentriflow.selectVendor',
        cmdSelectVendor
      ),
      vscode.commands.registerCommand(
        'sentriflow.showRulePacks',
        cmdShowRulePacks
      ),
      // TreeView commands
      vscode.commands.registerCommand(
        'sentriflow.disableTreeItem',
        cmdDisableTreeItem
      ),
      vscode.commands.registerCommand(
        'sentriflow.enableTreeItem',
        cmdEnableTreeItem
      ),
      vscode.commands.registerCommand('sentriflow.copyRuleId', cmdCopyRuleId),
      vscode.commands.registerCommand(
        'sentriflow.viewRuleDetails',
        cmdViewRuleDetails
      ),
      vscode.commands.registerCommand('sentriflow.refreshRulesTree', () =>
        rulesTreeProvider.refresh()
      ),
      // Direct commands
      vscode.commands.registerCommand('sentriflow.togglePack', cmdTogglePack),
      vscode.commands.registerCommand(
        'sentriflow.toggleVendor',
        cmdToggleVendor
      ),
      vscode.commands.registerCommand(
        'sentriflow.disableRuleById',
        cmdDisableRuleById
      ),
      vscode.commands.registerCommand(
        'sentriflow.enableRuleById',
        cmdEnableRuleById
      ),
      vscode.commands.registerCommand(
        'sentriflow.showDisabled',
        cmdShowDisabled
      ),
      vscode.commands.registerCommand(
        'sentriflow.filterTagType',
        cmdFilterTagType
      ),
      vscode.commands.registerCommand('sentriflow.filterByFramework', () =>
        cmdFilterByFramework()
      ),
      vscode.commands.registerCommand(
        'sentriflow.filterByCategory',
        cmdFilterByCategory
      ),
      vscode.commands.registerCommand('sentriflow.focusRulesView', () =>
        vscode.commands.executeCommand('sentriflowRules.focus')
      ),
      vscode.commands.registerCommand('sentriflow.openSampleConfig', () =>
        openSampleConfig(documentVendorOverrides, logInfo)
      ),
      vscode.commands.registerCommand('sentriflow.getStarted', async () => {
        // The walkthrough opens as a preview tab in the active group, and a
        // preview tab replaces the group's preview tab (a file opened with a
        // single click). Pin the active editor first so the file stays open
        // for the walkthrough's Scan Now, Select Vendor and Set as Network
        // Config buttons.
        await vscode.commands.executeCommand('workbench.action.keepEditor');
        await vscode.commands.executeCommand(
          'workbench.action.openWalkthrough',
          walkthroughRef(context.extension.id),
          false
        );
      })
    );

    // Register Custom Rules commands
    context.subscriptions.push(
      vscode.commands.registerCommand(
        'sentriflow.createCustomRulesFile',
        cmdCreateCustomRulesFile
      ),
      vscode.commands.registerCommand(
        'sentriflow.copyRuleToCustom',
        cmdCopyRuleToCustom
      ),
      vscode.commands.registerCommand(
        'sentriflow.deleteCustomRule',
        cmdDeleteCustomRule
      ),
      vscode.commands.registerCommand(
        'sentriflow.editCustomRule',
        cmdEditCustomRule
      )
    );

    // Register Suppression commands
    context.subscriptions.push(
      vscode.commands.registerCommand(
        'sentriflow.suppressOccurrence',
        cmdSuppressOccurrence
      ),
      vscode.commands.registerCommand(
        'sentriflow.suppressRuleInFile',
        cmdSuppressRuleInFile
      ),
      vscode.commands.registerCommand(
        'sentriflow.suppressInExplorer',
        cmdSuppressInExplorer
      ),
      vscode.commands.registerCommand(
        'sentriflow.removeSuppression',
        cmdRemoveSuppression
      ),
      vscode.commands.registerCommand(
        'sentriflow.clearFileSuppressions',
        cmdClearFileSuppressions
      ),
      vscode.commands.registerCommand(
        'sentriflow.clearAllSuppressions',
        cmdClearAllSuppressions
      ),
      vscode.commands.registerCommand(
        'sentriflow.focusSuppressionsView',
        cmdFocusSuppressionsView
      )
    );

    // Register IP TreeView commands
    context.subscriptions.push(
      vscode.commands.registerCommand('sentriflow.refreshIPTree', () => {
        if (vscode.window.activeTextEditor) {
          ipAddressesTreeProvider.updateFromDocument(
            vscode.window.activeTextEditor.document
          );
        }
      }),
      vscode.commands.registerCommand('sentriflow.copyAllIPs', async () => {
        const allIPs = ipAddressesTreeProvider.getAllIPsForClipboard();
        if (allIPs) {
          await vscode.env.clipboard.writeText(allIPs);
          const counts = ipAddressesTreeProvider.getCounts();
          vscode.window.showInformationMessage(
            `SentriFlow: Copied ${counts.total} IP addresses/subnets to clipboard.`
          );
        } else {
          vscode.window.showInformationMessage('SentriFlow: No IP addresses to copy.');
        }
      }),
      vscode.commands.registerCommand(
        'sentriflow.copyIPValue',
        async (ipValue: string) => {
          if (ipValue) {
            await vscode.env.clipboard.writeText(ipValue);
            vscode.window.showInformationMessage(`SentriFlow: Copied ${ipValue}`);
          }
        }
      ),
      vscode.commands.registerCommand(
        'sentriflow.copyIPCategory',
        async (item: IPTreeItem) => {
          if (item?.categoryId) {
            const categoryIPs =
              ipAddressesTreeProvider.getCategoryIPsForClipboard(
                item.categoryId
              );
            if (categoryIPs) {
              await vscode.env.clipboard.writeText(categoryIPs);
              const count = ipAddressesTreeProvider.getCategoryCount(
                item.categoryId
              );
              const categoryLabel = item.categoryId
                .replace(/-/g, ' ')
                .replace(/ipv(\d)/g, 'IPv$1');
              vscode.window.showInformationMessage(
                `SentriFlow: Copied ${count} ${categoryLabel} to clipboard.`
              );
            }
          }
        }
      )
    );

    // Register event handlers with debouncing
    context.subscriptions.push(
      vscode.workspace.onDidChangeTextDocument(onDocumentChange),
      vscode.workspace.onDidSaveTextDocument((doc) => scheduleScan(doc, 0)), // Immediate on save
      vscode.workspace.onDidOpenTextDocument((doc) => scheduleScan(doc, 100)), // Quick on open
      vscode.workspace.onDidCloseTextDocument((doc) => {
        onDocumentClose(doc);
        const uri = doc.uri.toString();
        // VS Code also closes and reopens a document when its language changes.
        if (isSampleConfig(uri) && !vscode.window.tabGroups.all.some((group) =>
          group.tabs.some((tab) => tab.input instanceof vscode.TabInputText && tab.input.uri.toString() === uri)
        )) {
          return closeSampleConfig(uri, documentVendorOverrides, logInfo);
        }
        return undefined;
      }),
      vscode.window.onDidChangeActiveTextEditor(onActiveEditorChange),
      vscode.workspace.onDidChangeConfiguration(onConfigurationChange)
    );

    // Register disposables
    context.subscriptions.push(
      outputChannel,
      statusBarItem,
      vendorStatusBarItem,
      diagnosticCollection
    );

    // Initial scan of active editor
    rememberEditor(vscode.window.activeTextEditor);
    if (vscode.window.activeTextEditor) {
      scheduleScan(vscode.window.activeTextEditor.document, 0);
    }

    // First activation: open the walkthrough, then ask about the default rules (each once)
    void openWalkthroughOnce()
      .catch((error: unknown) => logInfo(`Could not open the walkthrough: ${String(error)}`))
      .finally(() => promptDefaultRulesOnce())
      .catch((error: unknown) => logInfo(`Default rules prompt failed: ${String(error)}`));

    logInfo('SentriFlow extension activated');
    logInfo(`Available vendors: ${getAvailableVendors().join(', ')}`);
    logInfo(`Framework mappings: ${frameworkIndex.frameworks.map((f) => f.label).join(', ') || 'none'}`);
  } catch (error) {
    console.error('SentriFlow: Activation error:', error);
    vscode.window.showErrorMessage('SentriFlow: The extension failed to activate.');
    return;
  }
}

// Event handlers moved to handlers/events.ts
// Scanning logic moved to services/scanner.ts
// Status bar logic moved to ui/statusBar.ts

/**
 * Log important operational messages (always visible)
 */
function logInfo(message: string) {
  outputChannel.appendLine(`[${new Date().toISOString()}] ${message}`);
}

/**
 * Log debug messages (only when debug mode is enabled)
 */
function log(message: string) {
  if (debugMode) {
    logInfo(`[DEBUG] ${message}`);
  }
}

/**
 * Save per-document vendor overrides to workspace state.
 * Called after modifying documentVendorOverrides.
 */
export async function saveDocumentVendorOverrides(): Promise<void> {
  const state = getState();
  await state.context.workspaceState.update(
    VENDOR_OVERRIDES_STORAGE_KEY,
    Object.fromEntries([...state.documentVendorOverrides].filter(([uri]) => !isSampleConfig(uri)))
  );
}

// ============================================================================
// Deactivation
// ============================================================================
export async function deactivate(): Promise<void> {
  clearRetainedScanReports();
  // Clear all pending timers
  for (const timer of debounceTimers.values()) {
    clearTimeout(timer);
  }
  debounceTimers.clear();
  scanVersions.clear();

  // Clear parser and engine caches
  incrementalParser.clearAll();
  engine.clearIndex();

  const sampleCleanup = closeSampleConfigs(documentVendorOverrides, logInfo);
  // Dispose centralized state
  disposeState();
  await sampleCleanup;
}
