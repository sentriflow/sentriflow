// The one list of values that are placeholders, not secrets (gecko#60). A rule skips such a value.
// The sanitiser keeps one where a name stands. Where a secret stands the value may be a real
// password of that shape, so it is replaced by one of two fixed forms that this list still matches
// (`$SF_SECRET_N`, `<sf-secret-N>`), and the rule skips it as before. Every other placeholder the
// sanitiser generates matches nothing here. rules-default's isPlaceholderSecret delegates here.

export const PLACEHOLDER_PATTERNS: readonly RegExp[] = [
  /^<[^<>]*>$/, // <RADIUS_SECRET>, <secret hidden>, <removed>
  /^\{\{.*\}\}$/, // Jinja / Go template variable
  /^\{%.*%\}$/,
  /^\$\{[^}]*\}$/, // ${VAR}
  /^\$[A-Z_][A-Z0-9_]*$/, // $VAR (a Junos $9$/$8$ value starts with a digit)
  /^\*+$/, // masked by the exporter: ******
  /^x{3,}$/i, // xxxx
  /^(?:redacted|removed|hidden|sanitized|sanitised)$/i,
  /^%[A-Z_]+%$/, // %CENSORED%
];

/** True when `value` is empty or a template variable or placeholder left by a sanitiser or exporter. */
export const isPlaceholderValue = (value: string): boolean => {
  const v = value.trim();
  return v === '' || PLACEHOLDER_PATTERNS.some((re) => re.test(v));
};
