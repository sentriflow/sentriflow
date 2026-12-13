/**
 * Plain types for the site data file. The site imports
 * no engine types, so its type-check never pulls the engine in. The build
 * script (scripts/site-data/types.ts) imports these same declarations, so the
 * data the script writes and the data the pages read cannot drift apart.
 */

export type Level = 'error' | 'warning' | 'info';

export interface Source {
  title: string;
  url: string;
}

/** One finding from running a failing example. `line` is 1-based; 0 means no location. */
export interface ExampleFinding {
  line: number;
  level: Level;
  message: string;
}

/**
 * One related control of a rule, from the framework mapping files
 * (packages/rules-default/content/frameworks/, scripts/site-data/frameworks.ts).
 * One per (rule, control).
 */
export interface FrameworkRef {
  /** Framework slug, also the page path: `nist-csf`, `pci-dss`, `cis`. */
  framework: string;
  frameworkName: string;
  /** Display form, printed after the name: "2.0", "v4.0.1"; for CIS the benchmark's version, e.g. "v2.2.2". */
  version: string;
  controlId: string;
  controlTitle: string;
  /** One sentence, our words: how the checked setting relates to the control. */
  note: string;
  /** The framework source, or for CIS the benchmark listing the control was checked against. */
  checkedAgainst: Source;
  /** YYYY-MM-DD. */
  date: string;
  /** CIS only: the benchmark name, e.g. "CIS Cisco IOS XE 17.x Benchmark". */
  benchmark?: string;
  /** CIS only: the level of the listing the control was checked against. */
  level?: 1 | 2;
}

/** A rule entry under a control: the note and the check, with the source resolved. */
export interface SiteFrameworkRule {
  id: string;
  note: string;
  checked: { against: Source; date: string };
}

export interface SiteFrameworkControl {
  id: string;
  title: string;
  /** CIS only: the id of a benchmark in `benchmarks`. */
  benchmark?: string;
  /** Rules the engine root has, in file order; never empty. */
  rules: SiteFrameworkRule[];
}

/** A CIS benchmark: its public recommendation listings, one per level, and the site vendor ids it applies to. */
export interface SiteBenchmark {
  id: string;
  name: string;
  /** Display form, e.g. "v2.2.2". */
  version: string;
  listings: Array<Source & { level: 1 | 2 }>;
  vendors: string[];
}

/**
 * One framework mapping file, restricted to the rules the engine root has
 * (preflight A5, A6). Controls in file order.
 */
export interface SiteFramework {
  /** `nist-csf`, `pci-dss`, `cis`: also the page path /frameworks/<slug>/. */
  slug: string;
  name: string;
  /** Absent for CIS, where each benchmark has its own. */
  version?: string;
  /** Absent for CIS, where each benchmark lists its own sources. */
  source?: Source;
  /** CIS only. */
  benchmarks?: SiteBenchmark[];
  controls: SiteFrameworkControl[];
  /** Distinct rules across the controls. */
  ruleCount: number;
  /**
   * FRAMEWORKS_PUBLISHED is on and the framework has at least five related rules
   * (preflight A7). Rule pages show a framework's controls, and link to its page,
   * only when this is true.
   */
  published: boolean;
}

export interface SiteRule {
  id: string;
  title?: string;
  /** Vendor ids where the rule applies, in vendors.yaml order. */
  vendors: string[];
  level: Level;
  /** metadata.level first, then other levels seen in the failing example. */
  levels: Level[];
  category: string;
  cwe: string[];
  remediation: string;
  description?: string;
  checks?: string;
  /** Present only when the content has a `checked` record. */
  why?: string;
  sources: Source[];
  checked?: { against: Source; date: string };
  topic?: string;
  /** Plain text from the content file: a known problem with the rule, shown as a warning on its page. */
  knownIssue?: string;
  /** `vendor` is the site vendor id the example config is written for; it can differ from `vendors[0]`. */
  examples?: { vendor: string; fail: { text: string; findings: ExampleFinding[] }; pass: { text: string } };
  /** Distinct failing-example messages, else the JSON rule's failureMessage, else []. */
  messages: string[];
  /** A failing-example message contains the secret mask. */
  masksSecrets: boolean;
  /** Faithful to the corpus summary; pages apply `corpus.minFilesForRate`. */
  prevalence: Record<string, { applicableFiles: number; filesFired: number; findings: number }>;
  /** Repo-relative file and 1-based line of the rule id. */
  source: { path: string; line: number };
  since?: string;
  /** The later of the content file's git date and the release date. */
  lastModified: string;
  completeness: { title: boolean; why: boolean; examples: boolean };
  indexable: boolean;
  /** The same check on other platforms: same-topic rules with at least one vendor outside `vendors`, by id. */
  sameCheck: string[];
  /** Up to 6 rules of the same category sharing a vendor, by id. */
  sameCategory: string[];
  /** Related controls, one per (rule, control), in framework then file order; [] when none. */
  frameworks: FrameworkRef[];
}

export interface RemovedRule {
  id: string;
  title: string;
  /** A vendor id, or `common` for all platforms. */
  vendor: string;
  removedIn: string;
  reason: string;
  replacedBy?: string;
}

/**
 * A rule id that a prerelease carried and the deployed engine does not have
 * (spec Part B, option a). Its page is a short `noindex` placeholder, so a
 * link a prerelease printed never 404s.
 */
export interface PrereleaseRule {
  id: string;
  /** `upcoming`: planned for `arrivesIn`. `withdrawn`: in a prerelease only, never released. */
  status: 'upcoming' | 'withdrawn';
  /** First prerelease that carried the id, e.g. "0.12.0-rc.1", and its tag. */
  prerelease: string;
  tag: string;
  /** 'upcoming' only: the final version it is planned for, e.g. "0.12.0". */
  arrivesIn?: string;
  /** Repo-relative file and 1-based line at `tag`, for the GitHub source link. */
  source: { path: string; line: number };
}

export interface SiteVendor {
  id: string;
  name: string;
  shortName: string;
  tier: 'tier1' | 'experimental';
  /** Number of rules that apply to the vendor. */
  ruleCount: number;
  /** Line-comment leader for example configs, e.g. "!" or "#". */
  commentLeader: string;
  exportCommands: string[];
  knownGaps: string[];
  guides: Source[];
  /** Absent when the corpus holds no device files for the vendor. */
  corpus?: { deviceFiles: number; sources: number; detectedPct: number; parseCleanPct: number };
}

export interface DemoFinding {
  ruleId: string;
  level: Level;
  /** 1-based line, as the CLI prints it; 0 when the finding has no location. */
  line: number;
  message: string;
}

export interface HomeDemo {
  file: string;
  vendorId: string;
  vendorName: string;
  lines: string[];
  /** Engine order, which is the order the CLI prints. */
  findings: DemoFinding[];
}

/** A playground sample: the exact file text and the findings the engine gave it at build time. */
export interface PlaygroundSample {
  name: string;
  label: string;
  vendorId: string;
  text: string;
  findings: DemoFinding[];
}

export interface SiteData {
  schemaVersion: 1;
  build: { version: string; date: string; commit: string; tag?: string; releaseDate: string };
  corpus: { date: string; engineCommit: string; deviceFiles: number; sources: number; minFilesForRate: number };
  vendors: SiteVendor[];
  rules: SiteRule[];
  removed: RemovedRule[];
  /** Ids only a prerelease has: placeholder pages, never listed or indexed. */
  prerelease: PrereleaseRule[];
  home: HomeDemo;
  playground: { samples: PlaygroundSample[]; defaultSample: 'cisco-ios-edge' };
  /** The framework mapping files, in page order: NIST CSF, PCI DSS, CIS. */
  frameworks: SiteFramework[];
}

/**
 * The playground engine's answer (`scanConfig` in the engine's scripts/browser-entry.ts),
 * declared here so the site never imports engine types. `confidence`,
 * `parserWarnings` and `directiveWarnings` are missing when the site is built from an older release:
 * read them as 'high', [] and [].
 */
export interface PlayFinding {
  ruleId: string;
  level: Level;
  message: string;
  /** https://www.sentriflow.com.au/rules/<RULE-ID>/, built-in rules only. */
  docsUrl?: string;
  /** 0-based, as in CLI `-f json`. */
  loc?: { startLine: number; endLine: number };
}

/** A non-fatal parse problem; `lines` are 1-based. */
export interface ParserWarning {
  code: string;
  /** The engine's text, as the CLI prints it (lines named from 1); absent in older engines. */
  message?: string;
  lines: number[];
}

/** A malformed or misplaced inline directive; `lines` are 1-based. */
export interface DirectiveWarning {
  message: string;
  lines: number[];
}

export type ScanOutcome =
  | {
      vendor: { id: string; name: string };
      confidence?: 'high' | 'low' | 'none';
      parserWarnings?: ParserWarning[];
      /** Warnings for malformed inline `sentriflow-disable*` comments; absent in older engines. */
      directiveWarnings?: DirectiveWarning[];
      findings: PlayFinding[];
      /** Whether the parser found statements. Older engines omit this field. */
      hasConfigurationStatements?: boolean;
      /** Findings hidden by inline `sentriflow-disable*` comments; absent in older engines. */
      suppressed?: number;
    }
  | { vendor: null; confidence?: 'high' | 'low' | 'none'; parserWarnings?: ParserWarning[]; directiveWarnings?: DirectiveWarning[]; findings: []; suppressed?: undefined; reason: string };

/**
 * What the engine's config sanitiser replaced (`sanitizeForShare` in the engine's
 * scripts/browser-sanitize-entry.ts, core's `sanitizeConfig`): plain copies, so the
 * site imports no engine type. tests/browser-bundle.test.ts checks that the engine's
 * result is assignable to `SanitizeOutcome`.
 */
export type SanitizeCategory = 'secret' | 'snmp-community' | 'account' | 'ipv4' | 'ipv6' | 'mac' | 'serial' | 'name' | 'text' | 'token';

export type SanitizeNotice = 'vendor-unknown' | 'parse-failed' | 'ipv4-slots-exhausted';

/** One replaced token of the output: `line` 0-based, `start`/`end` offsets in that output line. */
export interface SanitizedSpan {
  line: number;
  start: number;
  end: number;
  category: SanitizeCategory;
}

/** Category names, counts and line numbers only: never a replaced value. */
export interface SanitizeReport {
  /** The platform whose statements were read; null when none was detected (notice `vendor-unknown`). */
  vendor: { id: string; name: string } | null;
  lines: number;
  replacedLines: number;
  /** values = distinct input values; replacements = places replaced. */
  counts: Record<SanitizeCategory, { values: number; replacements: number }>;
  notices: SanitizeNotice[];
}

export interface SanitizeOutcome {
  text: string;
  spans: SanitizedSpan[];
  report: SanitizeReport;
}

/**
 * Page to engine worker (src/play/worker.ts). `kind` defaults to 'scan'; a 'sanitize'
 * request reads `keepText` (keep descriptions, remarks, comments and banners).
 */
export interface WorkerRequest {
  id: number;
  content: string;
  vendorId?: string;
  kind?: 'scan' | 'sanitize';
  keepText?: boolean;
}

/**
 * Engine worker to page: `{ ready: true, sanitize }` once loaded (`sanitize` is true when
 * the worker was given the sanitiser module's URL), then one reply per request.
 */
export type WorkerMessage =
  | { ready: true; sanitize?: boolean }
  | { id: number; outcome: ScanOutcome }
  | { id: number; sanitized: SanitizeOutcome }
  | { id: number; error: string };

/**
 * src/data/playground-assets.json (scripts/build-playground.ts): the URLs of the hashed
 * scripts. `sanitize` is present only when the engine root has scripts/browser-sanitize-entry.ts;
 * `share` (the "Sanitise to share" panel, site code) is always built.
 */
export interface PlaygroundAssets {
  engine: string;
  ui: string;
  share: string;
  sanitize?: string;
}

/**
 * The playground page's `<script type="application/json" id="play-data">` (plan 1b
 * Task 4, preflight M15): written by src/pages/play/index.astro, read by
 * src/play/ui.ts. Not executed, so the page's CSP allows it.
 */
export interface PlayData {
  /** URL of the engine worker (`playground-assets.json` `engine`). The UI starts it after first paint; it is never a page script (ruling C1). */
  engineUrl: string;
  /**
   * URL of the sanitiser module (`playground-assets.json` `sanitize`), absent when the engine
   * has none. The UI passes it to the worker in the worker URL's `sanitize` parameter; the
   * worker imports it on the first sanitise request.
   */
  sanitizeUrl?: string;
  /** URL of the "Sanitise to share" panel module (`playground-assets.json` `share`): the UI imports it on the first click. */
  shareUrl: string;
  /**
   * The share-config issue form (`links.shareConfig`) for the panel's "Contribute this config" link,
   * or '' while the SHARE_CONFIG flag is off: the panel then has no contribute link.
   */
  shareConfigUrl: string;
  defaultSample: string;
  /** In vendors order: one per Tier 1 platform, so `?vendor=<id>` can load its sample (ruling C3). */
  samples: PlaygroundSample[];
  /** Every platform in vendors order; `deviceFiles` is absent when the corpus has none (the Experimental banner's numbers). */
  vendors: Array<{ id: string; name: string; tier: 'tier1' | 'experimental'; deviceFiles?: number }>;
  /** Where the banners' and errors' "report it" links go: a false result (Experimental banner) or a bug (time-out, crash). */
  report: { falseResult: string; bug: string };
}
