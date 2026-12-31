// packages/core/src/index.ts

export * from './types/ConfigNode';
export * from './consistency/types';
export * from './consistency/notices';
export { analyzeConsistency, analyzeNoticeVariants, formatConsistency, formatConsistencyPolicy } from './consistency/analyze';
export { extractConsistency } from './consistency/extract';
export { canonicalEndpoint } from './consistency/endpoints';
export { sshCipherNames, sshMacNames } from './consistency/access-values';
export { junosPermissionNames } from './consistency/junos-access';
export { assertValidPolicy, validatePolicy, type PolicyDiagnostic } from './consistency/validation';
export {
  ConsistencyPolicyError, compareConsistencyCheck, consistencySetKey, evaluateConsistencyPolicy,
  normalizePolicyRows, parseConsistencyPolicy, parseNoticeTemplate, referencedNoticeTemplates, sameConsistencyValues,
} from './consistency/policy';
export type {
  ConsistencyPolicy, ConsistencyPolicyMismatch, ConsistencyPolicyResult, ConsistencyPolicyUnassessed,
} from './consistency/policy';
export { buildPolicyImpact, getPolicyImpactEvidence } from './consistency/impact';
export type { PolicyDeviceImpact, PolicyImpact, PolicyImpactRow, PolicyImpactBucket, PolicyImpactEvidence, PolicyImpactGap } from './consistency/impact';
export * from './consistency/repository-layout';
export { comparePeerGroupings, groupPeers, suggestPeerGrouping, validGroupLabel } from './consistency/grouping';
export type { GroupingMethod, PeerGrouping, PeerGroupingAdvice, PeerGroupingComparison, PeerMember } from './consistency/grouping';
export {
  analyzePeerPolicy, effectivePeerExpected, evaluatePeerPolicy, parsePeerGrouping, parsePeerInventory, parsePeerInventoryJsonText,
  parsePeerPolicy, parsePolicyDocument, serializePolicyDocument,
} from './consistency/peer-policy';
export type { PeerPolicy, PeerPolicyResult } from './consistency/peer-policy';
export { compileHierarchy, hierarchyLayerResolver, hierarchyLayers, hierarchyOrder, hierarchySelector, resolveHierarchySettings } from './consistency/hierarchy';
export type { HierarchyLayer, HierarchyMember, HierarchyPolicy, HierarchyPrecedence, HierarchyRule, HierarchyScope } from './consistency/hierarchy';
export * from './types/IRule';
export { SchemaAwareParser, detectInputFormat } from './parser/SchemaAwareParser';
export type { ParserOptions, ParseInputFormat, ParseWarning } from './parser/SchemaAwareParser';
export { isPartialScanWarning } from './parser/partialScanWarning';
export * from './parser/IncrementalParser';
export * from './parser/VendorSchema';
export * from './parser/vendors';
export * from './engine/Runner';
export * from './engine/RuleExecutor';
export { ancestorsOf } from './engine/ancestors';
export { ConfigDocument, defineFact, documentOf, type Fact, type ConfigDocumentInit, type Hierarchy } from './engine/document';
export { scan, scanDocument, RuleSet, type RuleSource, type ScanOptions, type ScanResult, type ScanSuppressions } from './scan';
export { compareFindings, type ScopedFinding, type FindingsDelta } from './compareFindings';
export { scopeFindings } from './scopeFindings';
export { SECRET_MASK, maskSecretText, maskSecretWords, maskSecretParams, secretValueOffset } from './engine/secrets/project';
export type { SecretLineContext, SecretSpan, SecretSpanKind } from './engine/secrets/spans';
export { SecretIndex, secretsOf } from './engine/secrets/secretIndex';
export { isPlaceholderValue } from './sanitize/placeholder-values';

// Config sanitiser: secrets and identity replaced by stable placeholders (shared by the CLI and the playground)
export * from './sanitize';
export * from './parser/Sanitizer';
export { lexLine, scanWords, scanWordsOpeningEveryQuote, paramsOf, type Word, type LexedLine } from './parser/lexLine';
export { freeTextOf, type FreeTextBlock } from './parser/freeText';
export type { LineKind, LineTable } from './parser/lines';
export * from './constants';
export * from './errors';

// Pack Provider interface: hosts plug in pack loading from outside core
export * from './pack-provider';

// JSON Rules - third-party rule authoring without TypeScript
export * from './json-rules';

// Rule Helpers - vendor-specific and common helper functions
export * as helpers from './helpers';
export { VENDOR_NAMESPACES, type VendorNamespace, getAllVendorModules, getVendorModule } from './helpers';

// Re-export common helpers at top level for convenience
export * from './helpers/common';

// IP/Subnet extraction module
export * from './ip';

// Validation utilities (shared with CLI and VS Code)
export * from './validation';

// Inline and file-based suppressions (shared by CLI and VS Code)
export * from './suppressions';

// Symbol tables: defined and referenced named objects (EXPERIMENTAL, Cisco IOS only)
export * from './symbols';

// Permanent rule documentation address
export * from './ruleDocs';
