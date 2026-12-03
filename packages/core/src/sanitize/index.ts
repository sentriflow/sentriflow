// The public surface of the config sanitiser (gecko#60). The parts it is built from (placeholders,
// address mapping, identity statements) are internal and are not exported from the package.

export { sanitizeConfig } from './sanitizeConfig';
export type { SanitizeOptions, SanitizeResult, SanitizeReport, SanitizedSpan } from './sanitizeConfig';
export { SANITIZE_CATEGORIES, SanitizeError } from './types';
export type { SanitizeCategory, SanitizeNotice } from './types';
