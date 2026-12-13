import type { ParseWarning } from './SchemaAwareParser';

// These warnings mean rules may have missed or misread settings. Unsupported
// formats have their own skipped outcome, and an ignored DOCTYPE is advisory.
const PARTIAL_SCAN_WARNINGS: ReadonlySet<string> = new Set<ParseWarning['code']>([
  'SET_FORMAT_UNSTRUCTURED_LINES',
  'FLAT_FORMAT_UNSTRUCTURED_LINES',
  'SET_LINES_IN_BRACE_FORMAT',
  'UNBALANCED_BRACES',
  'UNTERMINATED_BLOCK',
  'LINE_TOO_LONG',
  'XML_MALFORMED',
  'JUNOS_INHERITANCE_UNRESOLVED',
]);

/** Whether this warning code means a rule scan may have missed or misread settings. */
export function isPartialScanWarning(code: string): boolean {
  return PARTIAL_SCAN_WARNINGS.has(code);
}
