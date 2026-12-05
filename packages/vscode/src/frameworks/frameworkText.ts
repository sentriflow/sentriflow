/**
 * Framework Text
 *
 * Every string the extension shows about framework mappings: the related
 * controls in a rule's tooltip and hover, the framework and control nodes'
 * tooltips, the description of a group node, and the Rules view's framework
 * filter (its choices, the view description and its messages). The wording
 * follows the website (decision 0022): "related controls", never an
 * assessment. Labels, disclaimers and the PCI DSS title note come from the
 * bundled data, which takes them from the site's own text functions.
 *
 * Pure module: no `vscode` import, so it is tested with `bun test`.
 */

import type { RuleState } from '../services/ruleState';
import { FRAMEWORK_FILTER_ALL } from './frameworkIndex';
import type { BundledControl, BundledFramework, FrameworkFilter, FrameworkIndex, RelatedControl } from './frameworkIndex';

/** The first line of a rule page's "Related controls" section on the website, verbatim. */
export const RELATED_CONTROLS_INTRO = 'This rule checks a setting related to these controls. Passing it is not evidence of compliance.';

/** The Rules view node holding a pack's rules that no listed control names. */
export const NO_RELATED_CONTROLS_LABEL = 'No related controls';

/** The link under a framework or control node's tooltip. */
const PAGE_LINK_TEXT = 'Related rules on the SentriFlow website';

/** A node's state in words, as every Rules view tooltip shows it. */
export const STATE_WORDS: Record<RuleState, string> = {
  enabled: 'enabled',
  disabled: 'disabled',
  partial: 'partly disabled',
};

/** ` (partly disabled)` after a tooltip heading, or nothing without a state. */
function stateSuffix(state: RuleState | undefined): string {
  return state === undefined ? '' : ` (${STATE_WORDS[state]})`;
}

/**
 * The related controls of a rule, for its tooltip in the Rules view and its
 * hover: one line per framework with a link to the framework's page and the
 * control ids, then the website's intro sentence. Ids only, no titles, so the
 * PCI DSS title note is not needed here. `undefined` when there are none.
 */
export function relatedControlsMarkdown(related: readonly RelatedControl[]): string | undefined {
  if (related.length === 0) return undefined;
  const byFramework = new Map<string, { framework: BundledFramework; ids: string[] }>();
  for (const { framework, control } of related) {
    const entry = byFramework.get(framework.slug);
    if (entry === undefined) byFramework.set(framework.slug, { framework, ids: [control.id] });
    else if (!entry.ids.includes(control.id)) entry.ids.push(control.id);
  }
  let text = '**Related controls**\n\n';
  for (const { framework, ids } of byFramework.values()) {
    text += `- [${framework.label}](${framework.pageUrl}): ${ids.map((id) => `\`${id}\``).join(', ')}\n`;
  }
  return `${text}\n*${RELATED_CONTROLS_INTRO}*\n`;
}

/** The link to the framework's page on the website. */
function pageLink(framework: BundledFramework): string {
  return `[${PAGE_LINK_TEXT}](${framework.pageUrl})`;
}

/**
 * A framework node's tooltip: its label (with the node's state, as other
 * nodes' tooltips show it), the website's disclaimer, the title note where
 * there is one, and its page.
 */
export function frameworkNodeTooltip(framework: BundledFramework, state?: RuleState): string {
  const note = framework.titleNote !== undefined ? `${framework.titleNote}\n\n` : '';
  return `**${framework.label}**${stateSuffix(state)}\n\n${framework.disclaimer}\n\n${note}${pageLink(framework)}`;
}

/**
 * A control node's tooltip: its id and title (with the node's state), its
 * framework, the title note where there is one, and the framework's page.
 */
export function controlNodeTooltip(framework: BundledFramework, control: BundledControl, state?: RuleState): string {
  const note = framework.titleNote !== undefined ? `${framework.titleNote}\n\n` : '';
  return `**${control.id}** ${control.title}${stateSuffix(state)}\n\n${framework.label}\n\n${note}${pageLink(framework)}`;
}

/**
 * A group node's description: `title` (a control's title, the PCI DSS title
 * note on its framework node), with the state first when the node is not
 * fully enabled, so a narrow side bar never cuts it off:
 * `partly disabled · <title>`, or the state alone without a title.
 * `undefined` for an enabled node without a title.
 */
export function groupDescription(state: RuleState, title?: string): string | undefined {
  if (state === 'enabled') return title;
  const words = STATE_WORDS[state];
  return title !== undefined ? `${words} · ${title}` : words;
}

// ============================================================================
// The Rules view's framework filter (sentriflow.frameworkFilter)
// ============================================================================

/** The filter choice that shows every rule. */
export const FILTER_ALL_LABEL = 'All rules';

/** One choice of the framework filter: the setting value, its label and what it does. */
export interface FilterOption {
  readonly value: string;
  readonly label: string;
  readonly detail: string;
}

/**
 * The framework filter's choices, for the quick pick, the Settings view and
 * the setting's enum: All rules, then each bundled framework. No counts.
 */
export function frameworkFilterOptions(index: FrameworkIndex): FilterOption[] {
  return [
    { value: FRAMEWORK_FILTER_ALL, label: FILTER_ALL_LABEL, detail: 'Show every rule' },
    ...index.frameworks.map((framework) => ({
      value: framework.slug,
      label: framework.label,
      detail: `Show only the rules related to ${framework.label} controls`,
    })),
  ];
}

/** The Rules view's description: the active filter, or why a value is ignored; none without a filter. */
export function filterViewDescription(filter: FrameworkFilter): string | undefined {
  switch (filter.kind) {
    case 'all':
      return undefined;
    case 'framework':
      return `Filter: ${filter.framework.label}`;
    case 'unknown':
      return `Unknown framework filter "${filter.value}", showing all rules`;
  }
}

/** The confirmation after a filter is picked. The filter never changes what a scan runs. */
export function filterAppliedMessage(filter: FrameworkFilter): string {
  return filter.kind === 'framework'
    ? `SentriFlow: Rules view shows the rules related to ${filter.framework.label} controls. Scanning still runs every enabled rule.`
    : 'SentriFlow: Rules view shows all rules';
}

/** The warning for a `sentriflow.frameworkFilter` value that names no bundled framework. */
export function unknownFilterWarning(value: string): string {
  return `SentriFlow: The framework filter "${value}" is not available, so the Rules view shows all rules.`;
}

/**
 * The end of a pack, vendor or category node's tooltip while a framework
 * filter is on: its Enable and Disable still act on every rule it holds.
 */
export const FILTERED_SCOPE_NOTE = 'Enable and Disable apply to all its rules, including rules the framework filter hides.';

/**
 * The end of a tag node's tooltip while a framework filter is on: a tag has
 * no Enable or Disable, but its state is that of every rule with the tag.
 */
export const FILTERED_TAG_NOTE = 'Its state includes rules the framework filter hides.';

/** Filter by Framework in a build with no framework mappings. */
export const NO_FRAMEWORK_MAPPINGS_MESSAGE = 'SentriFlow: No framework mappings are available in this build.';

/** The Settings view's line under "Framework Filter". */
export const FILTER_SETTING_HINT = 'Rules view only; scanning is unchanged';
