// packages/core/src/index.ts

export * from './types/ConfigNode';
export * from './types/IRule';
export { SchemaAwareParser, detectInputFormat } from './parser/SchemaAwareParser';
export type { ParserOptions, ParseInputFormat, ParseWarning } from './parser/SchemaAwareParser';
export * from './parser/IncrementalParser';
export * from './parser/VendorSchema';
export * from './parser/vendors';
export * from './engine/Runner';
export * from './engine/RuleExecutor';
export { ancestorsOf } from './engine/ancestors';
export { ConfigDocument, defineFact, documentOf, type Fact, type ConfigDocumentInit } from './engine/document';
export { scan, scanDocument, RuleSet, type RuleSource, type ScanOptions, type ScanResult, type ScanSuppressions } from './scan';
export { SECRET_MASK, maskSecretText, maskSecretWords, maskSecretParams, secretValueOffset } from './engine/secretMask';
export type { SecretLineContext } from './engine/secretMask';
export { isPlaceholderValue } from './sanitize/placeholder-values';

// Config sanitiser: secrets and identity replaced by stable placeholders (shared by the CLI and the playground)
export * from './sanitize';
export * from './parser/Sanitizer';
export { lexLine, scanWords, scanWordsOpeningEveryQuote, paramsOf, type Word, type LexedLine } from './parser/lexLine';
export * from './constants';
export * from './errors';

// Pack Provider interface: hosts plug in pack loading from outside core
export * from './pack-provider';

// SEC-001: Declarative rules (native evaluation; `custom` uses the restricted expression language)
export * from './types/DeclarativeRule';
export * from './engine/SandboxedExecutor';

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
