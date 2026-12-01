// packages/core/src/json-rules/SafeRegex.ts

/**
 * Runtime guard for regex patterns supplied by declarative / JSON rules.
 *
 * Applies the same checks as JsonRuleValidator (length limit, the
 * nested-quantifier heuristic and the flag allowlist) at compile time, so
 * rules that skipped validation cannot use those patterns either. The
 * heuristic does not catch every catastrophic pattern; see SECURITY.md.
 */

import { MAX_PATTERN_LENGTH, REDOS_PATTERN } from '../constants';

/** Raised when a rule regex pattern is rejected as unsafe. */
export class UnsafePatternError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'UnsafePatternError';
    }
}

/**
 * Flags a rule pattern may use. `g` and `y` are excluded: they make `test()`
 * stateful (it resumes from `lastIndex`), so a cached pattern would skip
 * matches on later lines.
 */
const ALLOWED_FLAGS = /^[imsu]*$/;

/**
 * Compile a rule-supplied regex pattern.
 * @throws UnsafePatternError if the pattern is too long, has nested quantifiers
 *         or uses a flag other than i, m, s and u
 * @throws SyntaxError if the pattern is not a valid regex
 */
export function compileRulePattern(pattern: string, flags?: string): RegExp {
    if (flags !== undefined && !ALLOWED_FLAGS.test(flags)) {
        throw new UnsafePatternError(`Regex flags '${flags}' are not supported (allowed: i, m, s, u)`);
    }
    if (pattern.length > MAX_PATTERN_LENGTH) {
        throw new UnsafePatternError(`Regex pattern exceeds ${MAX_PATTERN_LENGTH} characters`);
    }
    if (REDOS_PATTERN.test(pattern)) {
        throw new UnsafePatternError('Regex pattern contains nested quantifiers');
    }
    return new RegExp(pattern, flags);
}

/**
 * Test a compiled rule pattern against text. Resets `lastIndex` first, so a
 * cached pattern always tests from the start of the text.
 */
export function testRulePattern(regex: RegExp, text: string): boolean {
    regex.lastIndex = 0;
    return regex.test(text);
}
