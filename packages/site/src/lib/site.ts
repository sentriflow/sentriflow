/** Addresses and build facts used across the site. One place to change them. */
import { getSiteData } from './data';
import { buildLabel } from './text';

export { ORIGIN } from './origin';
const DOCS = 'https://docs.sentriflow.com.au';
const REPO = 'https://github.com/sentriflow/sentriflow';

export const links = {
  docs: `${DOCS}/`,
  docsInstall: `${DOCS}/getting-started/installation/`,
  docsCi: `${DOCS}/integrations/github-actions/`,
  docsIntegrations: `${DOCS}/integrations/`,
  docsGitlab: `${DOCS}/integrations/gitlab-ci/`,
  docsPreCommit: `${DOCS}/integrations/docker-pre-commit/`,
  docsVscode: `${DOCS}/vscode/installation/`,
  docsConsistency: `${DOCS}/vscode/consistency/`,
  docsConsistencyCli: `${DOCS}/cli/commands/#check-configuration-consistency`,
  docsConsistencyCi: `${DOCS}/integrations/github-actions/#enforce-configuration-consistency`,
  docsFleetPolicy: `${DOCS}/guides/fleet-policy/`,
  vscodeTelnetDemo: `${DOCS}/vscode-demos/fix-telnet.mp4`,
  docsSuppressions: `${DOCS}/cli/suppressions/`,
  docsAuthoring: `${DOCS}/authoring/typescript-rules/`,
  // Short redirects (public/_redirects), so a changed target never needs a copy change.
  github: '/github',
  discord: '/discord',
  vscode: '/vscode',
  releases: `${REPO}/releases`,
  releasesFeed: `${REPO}/releases.atom`,
  changelog: '/changelog/',
  changelogFeed: '/changelog/rss.xml',
  changelogSource: `${REPO}/blob/main/CHANGELOG.md`,
  contributing: `${REPO}/blob/main/CONTRIBUTING.md`,
  editExamples: `${REPO}/edit/main/packages/rules-default/examples/index.ts`,
  finishRulePage: `${REPO}/blob/main/CONTRIBUTING.md#finishing-a-rule-page`,
  codeOfConduct: `${REPO}/blob/main/CODE_OF_CONDUCT.md`,
  licence: `${REPO}/blob/main/LICENSE`,
  editComparison: `${REPO}/edit/main/packages/site/src/pages/compare/index.astro`,
  corpusResults: '/corpus/',
  corpusReport: `${REPO}/blob/main/docs/corpus-results.md`,
  vulnerability: `${REPO}/security/advisories/new`,
  discussions: `${REPO}/discussions`,
  falseResult: `${REPO}/issues/new?template=false_result.yml`,
  bugReport: `${REPO}/issues/new?template=bug_report.yml`,
  ruleRequest: `${REPO}/issues/new?template=rule_request.yml`,
  vendorRequest: `${REPO}/issues/new?template=vendor_request.yml`,
  /** The playground's "Contribute this config": a fixed address, never with a query made from the config. */
  shareConfig: `${REPO}/issues/new?template=share-config.yml`,
  goodFirstIssues: `${REPO}/labels/good%20first%20issue`,
  cloudflarePrivacy: 'https://www.cloudflare.com/privacypolicy/',
  apacheLicence: 'https://www.apache.org/licenses/LICENSE-2.0',
} as const;

export const SUPPORT_EMAIL = 'support@sentriflow.com.au';

const data = getSiteData();

export const build = {
  version: data.build.version,
  /** "v<version>", or "a development build after v<version> (<commit>)" without a release tag. */
  label: buildLabel(data.build),
  date: data.build.date,
  ruleCount: data.rules.length,
  platformCount: data.vendors.length,
} as const;

/** The content file that holds a rule page's title, text and sources, as GitHub's editor opens it. */
export function ruleEditUrl(id: string): string {
  return `${REPO}/edit/main/packages/rules-default/content/rules/${id}.yaml`;
}

/** A framework mapping file (decision 0022) at main, as GitHub shows it. */
export function frameworkFileUrl(slug: string): string {
  return `${REPO}/blob/main/packages/rules-default/content/frameworks/${slug}.yaml`;
}
