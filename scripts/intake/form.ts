// The share-config issue form, as the intake scripts see it. The form is held in
// scripts/intake/share-config.form.yml, outside the issue chooser, until the owner turns the intake
// on; it is then moved to .github/ISSUE_TEMPLATE/share-config.yml (docs/config-intake.md, "Turning
// intake on"). tests/github/share-config-form.test.ts keeps its place and the site's SHARE_CONFIG
// flag together. A GitHub issue-form body has "### <label>" headings, not field ids, so the labels here
// are the single source: tests/github/share-config-form.test.ts asserts the YAML uses exactly
// these, and the intake scripts parse issue bodies by them.

/** Where the form file is, from the repository root: `held` while the intake is off, `live` once it is on. */
export const FORM_FILE = { held: 'scripts/intake/share-config.form.yml', live: '.github/ISSUE_TEMPLATE/share-config.yml' } as const;

export interface FormField {
  /** The field id in the YAML. */
  readonly id: 'platform' | 'version' | 'config' | 'notes' | 'confirm';
  /** The field label, which is the heading text in the issue body. */
  readonly label: string;
}

/** The five fields, in the order the form shows them. */
export const FORM_FIELDS: readonly FormField[] = [
  { id: 'platform', label: 'Platform' },
  { id: 'version', label: 'Software version' },
  { id: 'config', label: 'Sanitised config' },
  { id: 'notes', label: 'Notes' },
  { id: 'confirm', label: 'Confirm' },
];

/** Label by field id, derived from FORM_FIELDS so the two cannot drift. */
export const FORM_LABEL = Object.fromEntries(FORM_FIELDS.map((f) => [f.id, f.label])) as Readonly<Record<FormField['id'], string>>;

/** The heading GitHub writes above a field's answer in the issue body. */
export function formHeading(label: string): string {
  return `### ${label}`;
}

/** The label the form puts on its issues. */
export const FORM_ISSUE_LABEL = 'share-config';

/** A ticked checkbox line: GitHub writes `- [X]` for a ticked issue-form box; `- [x]` is accepted too. */
export const CONFIRM_TICKED = /^- \[[xX]\] /;

/** How many boxes the Confirm field has; accept.ts requires each of them ticked. tests/github/share-config-form.test.ts checks the YAML. */
export const CONFIRM_BOXES = 2;
