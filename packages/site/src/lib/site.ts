/** Addresses and build facts used across the site. One place to change them. */
import { allRules } from '@sentriflow/rules-default';
import { getAvailableVendors } from '@sentriflow/core';
import { cliVersion } from './repo';

export const ORIGIN = 'https://www.sentriflow.com.au';
const DOCS = 'https://docs.sentriflow.com.au';
const REPO = 'https://github.com/sentriflow/sentriflow';

export const links = {
  docs: `${DOCS}/`,
  docsInstall: `${DOCS}/getting-started/installation/`,
  docsCi: `${DOCS}/integrations/github-actions/`,
  docsIntegrations: `${DOCS}/integrations/`,
  docsVscode: `${DOCS}/vscode/installation/`,
  docsRules: `${DOCS}/rules/`,
  docsAuthoring: `${DOCS}/authoring/typescript-rules/`,
  docsHardening: `${DOCS}/guides/cisco-ios-hardening-checklist/`,
  // Short redirects (public/_redirects), so a changed target never needs a copy change.
  github: '/github',
  discord: '/discord',
  vscode: '/vscode',
  releases: `${REPO}/releases`,
  releasesFeed: `${REPO}/releases.atom`,
  changelog: `${REPO}/blob/main/CHANGELOG.md`,
  contributing: `${REPO}/blob/main/CONTRIBUTING.md`,
  codeOfConduct: `${REPO}/blob/main/CODE_OF_CONDUCT.md`,
  licence: `${REPO}/blob/main/LICENSE`,
  corpusResults: `${REPO}/blob/main/docs/corpus-results.md`,
  vulnerability: `${REPO}/security/advisories/new`,
  discussions: `${REPO}/discussions`,
  falseResult: `${REPO}/issues/new?template=false_result.yml`,
  ruleRequest: `${REPO}/issues/new?template=rule_request.yml`,
  vendorRequest: `${REPO}/issues/new?template=vendor_request.yml`,
  goodFirstIssues: `${REPO}/labels/good%20first%20issue`,
  cloudflarePrivacy: 'https://www.cloudflare.com/privacypolicy/',
  apacheLicence: 'https://www.apache.org/licenses/LICENSE-2.0',
} as const;

export const SUPPORT_EMAIL = 'support@sentriflow.com.au';

export const build = {
  version: cliVersion(),
  date: new Date().toISOString().slice(0, 10),
  ruleCount: allRules.length,
  platformCount: getAvailableVendors().length,
} as const;
