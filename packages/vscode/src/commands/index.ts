/**
 * Commands Index
 *
 * Re-exports all command functions from specialized modules for easy import.
 */

// ============================================================================
// Scanning Commands
// ============================================================================

export {
  cmdScanFile,
  cmdScanSelection,
  cmdScanBulk,
  cmdScanMatchingFiles,
  cmdSetLanguage,
  cmdToggleDebug,
} from './scanning';
export { cmdExplainVendorDetection } from './vendorDetection';

// ============================================================================
// Pack Commands
// ============================================================================

export { cmdShowRulePacks } from './packs';

// ============================================================================
// Rules Commands
// ============================================================================

export {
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
} from './rules';

// ============================================================================
// Custom Rules Commands
// ============================================================================

export {
  cmdCreateCustomRulesFile,
  cmdCopyRuleToCustom,
  cmdDeleteCustomRule,
  cmdEditCustomRule,
} from './customRules';

// ============================================================================
// Suppression Commands
// ============================================================================

export {
  cmdSuppressOccurrence,
  cmdSuppressRuleInFile,
  cmdSuppressInExplorer,
  cmdRemoveSuppression,
  cmdClearFileSuppressions,
  cmdClearAllSuppressions,
  cmdFocusSuppressionsView,
} from './suppressions';
