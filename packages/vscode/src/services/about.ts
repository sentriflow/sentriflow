/**
 * The About section of the Settings view: the versions in this build, who
 * makes SentriFlow, how to reach them, and the pages its buttons open.
 *
 * No `vscode` import, so it is tested with `bun test` (test/about.test.ts).
 * The author's name appears only here, in package.json `author` and in that
 * test; the test enforces it.
 */

export const AUTHOR = 'Evgeny Danilchenko';
export const SUPPORT_EMAIL = 'support@sentriflow.com.au';

/**
 * The pages the About buttons open, by id. The webview sends an id and the
 * extension opens the URL from this list, so the webview never sends a URL.
 * Each one comes from the repository: package.json `homepage` and
 * `repository`, the README's documentation link, and the website's
 * support address and configuration-sharing guide.
 */
export const ABOUT_LINKS = {
  website: 'https://www.sentriflow.com.au',
  docs: 'https://docs.sentriflow.com.au',
  github: 'https://github.com/sentriflow/sentriflow',
  email: 'mailto:support@sentriflow.com.au',
  shareConfig: 'https://www.sentriflow.com.au/community/share-config/',
} as const;

export type AboutLinkId = keyof typeof ABOUT_LINKS;

/** The About buttons that open a link, in order, with their labels. */
export const ABOUT_BUTTONS: readonly { readonly id: AboutLinkId; readonly label: string }[] = [
  { id: 'website', label: 'Website' },
  { id: 'docs', label: 'Documentation' },
  { id: 'github', label: 'GitHub' },
  { id: 'email', label: 'Email' },
  { id: 'shareConfig', label: 'Share a sanitised config' },
];

/** True only for an id of ABOUT_LINKS itself (not `__proto__`, `toString` or a URL). */
export function isAboutLinkId(value: unknown): value is AboutLinkId {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(ABOUT_LINKS, value);
}

/** This build's versions and the number of built-in rules. */
export interface AboutInfo {
  extensionVersion: string;
  coreVersion: string;
  rulesVersion: string;
  builtInRules: number;
}

/** The rows of the About section, in order. */
export function aboutRows(info: AboutInfo): Array<{ label: string; value: string }> {
  return [
    { label: 'Extension', value: info.extensionVersion },
    { label: 'Engine', value: `@sentriflow/core ${info.coreVersion}` },
    { label: 'Built-in rules', value: `${info.builtInRules} (rule set ${info.rulesVersion})` },
    { label: 'Author', value: AUTHOR },
    { label: 'Contact', value: SUPPORT_EMAIL },
  ];
}
