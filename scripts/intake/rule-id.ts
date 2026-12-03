// A gitleaks rule id as the intake reads it from a report and shows it in a comment: lower-case
// letters, digits and hyphens, at most 64 characters. Anything else is refused, so a rule id can
// carry no markdown, HTML or line break into the comment.
export const RULE_ID = /^[a-z0-9-]{1,64}$/;
