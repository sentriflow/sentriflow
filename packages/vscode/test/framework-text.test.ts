/**
 * Framework strings in the extension (src/frameworks/frameworkText.ts): the
 * related controls in a rule's tooltip and hover, the framework and control
 * nodes' tooltips and descriptions. Decision 0022: "related controls", the
 * website's own sentences, the PCI DSS title note wherever its titles show,
 * and never CIS.
 */
import { describe, it, expect } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { bundledFrameworks } from '../scripts/framework-data';
import { buildFrameworkIndex, type BundledFramework, type FrameworkFilter } from '../src/frameworks/frameworkIndex';
import {
  FILTERED_SCOPE_NOTE,
  FILTERED_TAG_NOTE,
  FILTER_ALL_LABEL,
  FILTER_SETTING_HINT,
  NO_FRAMEWORK_MAPPINGS_MESSAGE,
  NO_RELATED_CONTROLS_LABEL,
  RELATED_CONTROLS_INTRO,
  controlNodeTooltip,
  filterAppliedMessage,
  filterViewDescription,
  frameworkFilterOptions,
  frameworkNodeTooltip,
  groupDescription,
  relatedControlsMarkdown,
  unknownFilterWarning,
} from '../src/frameworks/frameworkText';
import type { RuleState } from '../src/services/ruleState';
import { FRAMEWORK_BANNED, RELATED_CONTROLS_INTRO as SITE_INTRO, frameworkTitleNote } from '../../site/src/lib/text';
import { NOTE_BANNED } from '../../../scripts/site-data/frameworks';

const frameworks = bundledFrameworks({ published: true });
const index = buildFrameworkIndex(frameworks);

function framework(slug: string): BundledFramework {
  const found = frameworks.find((f) => f.slug === slug);
  if (found === undefined) throw new Error(`framework ${slug} is not bundled`);
  return found;
}

const NIST = framework('nist-csf');
const PCI = framework('pci-dss');
const STATES: readonly RuleState[] = ['enabled', 'partial', 'disabled'];

describe('framework text', () => {
  it('relatedControlsMarkdown lists each framework with its control ids', () => {
    const ruleId = [...index.relatedRuleIds(NIST.slug)].find((id) => index.relatedRuleIds(PCI.slug).has(id));
    if (ruleId === undefined) throw new Error('no rule related to controls of both frameworks');
    const related = index.controlsForRule(ruleId);
    const text = relatedControlsMarkdown(related);
    if (text === undefined) throw new Error('no markdown');
    expect(text.startsWith('**Related controls**\n\n')).toBe(true);
    const lines = text.split('\n');
    const nist = lines.filter((l) => l.startsWith('- [NIST Cybersecurity Framework 2.0](https://www.sentriflow.com.au/frameworks/nist-csf/): '));
    const pci = lines.filter((l) => l.startsWith('- [PCI DSS v4.0.1](https://www.sentriflow.com.au/frameworks/pci-dss/): '));
    expect(nist).toHaveLength(1);
    expect(pci).toHaveLength(1);
    for (const { framework: fw, control } of related) {
      const line = fw.slug === NIST.slug ? nist[0] : pci[0];
      expect(line).toContain(`\`${control.id}\``);
    }
    expect(text).not.toContain(PCI.controls[0]?.title ?? 'missing');
    expect(text.endsWith(`*${RELATED_CONTROLS_INTRO}*\n`)).toBe(true);
    expect(relatedControlsMarkdown([])).toBeUndefined();
  });

  it('RELATED_CONTROLS_INTRO is the site sentence', () => {
    expect(RELATED_CONTROLS_INTRO).toBe(SITE_INTRO);
  });

  it('PCI titles carry the attribution, NIST titles do not need it', () => {
    const note = frameworkTitleNote({ slug: 'pci-dss' });
    if (note === undefined) throw new Error('no PCI title note');
    expect(PCI.controls.length).toBeGreaterThan(0);
    for (const control of PCI.controls) expect(controlNodeTooltip(PCI, control)).toContain(note);
    expect(frameworkNodeTooltip(PCI)).toContain(note);
    for (const control of NIST.controls) expect(controlNodeTooltip(NIST, control)).not.toContain('short labels');
    expect(frameworkNodeTooltip(NIST)).not.toContain('short labels');
  });

  it('the PCI title note is always in its framework node description, after the state words', () => {
    const note = frameworkTitleNote({ slug: 'pci-dss' }) ?? 'missing';
    expect(groupDescription('enabled', PCI.titleNote)).toBe(note);
    expect(groupDescription('partial', PCI.titleNote)).toBe(`partly disabled · ${note}`);
    expect(groupDescription('disabled', PCI.titleNote)).toBe(`disabled · ${note}`);
    expect(groupDescription('enabled', NIST.titleNote)).toBeUndefined();
  });

  it('framework and control tooltips carry the state words other node tooltips use', () => {
    const control = PCI.controls[0];
    if (control === undefined) throw new Error('no PCI control');
    expect(frameworkNodeTooltip(PCI, 'partial')).toStartWith(`**${PCI.label}** (partly disabled)\n\n`);
    expect(frameworkNodeTooltip(NIST, 'enabled')).toStartWith(`**${NIST.label}** (enabled)\n\n`);
    expect(controlNodeTooltip(PCI, control, 'disabled')).toStartWith(`**${control.id}** ${control.title} (disabled)\n\n`);
    expect(controlNodeTooltip(PCI, control, 'disabled')).toContain(PCI.titleNote ?? 'missing');
  });

  it('framework and control tooltips link to the framework page', () => {
    for (const fw of frameworks) {
      expect(frameworkNodeTooltip(fw)).toStartWith(`**${fw.label}**\n\n${fw.disclaimer}\n\n`);
      expect(frameworkNodeTooltip(fw).endsWith(`[Related rules on the SentriFlow website](${fw.pageUrl})`)).toBe(true);
      for (const control of fw.controls) {
        expect(controlNodeTooltip(fw, control)).toStartWith(`**${control.id}** ${control.title}\n\n${fw.label}\n\n`);
        expect(controlNodeTooltip(fw, control).endsWith(`(${fw.pageUrl})`)).toBe(true);
      }
    }
  });

  it('filter options are All rules then each bundled framework', () => {
    const options = frameworkFilterOptions(index);
    expect(options.map((o) => o.value)).toEqual(['all', 'nist-csf', 'pci-dss']);
    expect(options.map((o) => o.label)).toEqual(['All rules', 'NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1']);
    expect(options[0]).toEqual({ value: 'all', label: FILTER_ALL_LABEL, detail: 'Show every rule' });
    expect(options.slice(1).map((o) => o.detail)).toEqual([
      'Show only the rules related to NIST Cybersecurity Framework 2.0 controls',
      'Show only the rules related to PCI DSS v4.0.1 controls',
    ]);
    // no counts anywhere in the quick pick
    for (const option of options) expect(`${option.label} ${option.detail}`).not.toMatch(/\d+ rules?\b/);
    expect(frameworkFilterOptions(buildFrameworkIndex([]))).toEqual([{ value: 'all', label: 'All rules', detail: 'Show every rule' }]);
  });

  it('view description names the active filter', () => {
    expect(filterViewDescription({ kind: 'all' })).toBeUndefined();
    expect(filterViewDescription({ kind: 'framework', framework: PCI })).toBe('Filter: PCI DSS v4.0.1');
    expect(filterViewDescription({ kind: 'framework', framework: NIST })).toBe('Filter: NIST Cybersecurity Framework 2.0');
    expect(filterViewDescription({ kind: 'unknown', value: 'cis' })).toBe('Unknown framework filter "cis", showing all rules');
  });

  it('messages say scanning is unchanged', () => {
    const pci: FrameworkFilter = { kind: 'framework', framework: PCI };
    expect(filterAppliedMessage(pci)).toBe(
      'SENTRIFLOW: Rules view shows the rules related to PCI DSS v4.0.1 controls. Scanning still runs every enabled rule.',
    );
    expect(filterAppliedMessage(pci)).toContain('Scanning still runs every enabled rule.');
    expect(filterAppliedMessage({ kind: 'all' })).toBe('SENTRIFLOW: Rules view shows all rules');
    expect(unknownFilterWarning('cis')).toBe('SENTRIFLOW: The framework filter "cis" is not available, so the Rules view shows all rules.');
    // pack, vendor and category nodes: both actions act on the hidden rules too
    expect(FILTERED_SCOPE_NOTE).toBe('Enable and Disable apply to all its rules, including rules the framework filter hides.');
    // tag nodes have no toggle: only their state includes the hidden rules
    expect(FILTERED_TAG_NOTE).toBe('Its state includes rules the framework filter hides.');
    expect(FILTERED_TAG_NOTE).not.toMatch(/Enable|Disable/);
    expect(NO_FRAMEWORK_MAPPINGS_MESSAGE).toBe('SENTRIFLOW: No framework mappings are available in this build.');
  });

  it('no banned wording in any framework string', () => {
    const pkg = JSON.parse(readFileSync(join(import.meta.dir, '..', 'package.json'), 'utf8')) as {
      contributes: {
        configuration: { properties: Record<string, { description?: string; enumDescriptions?: string[] } | undefined> };
        commands: { command: string; title: string }[];
      };
    };
    const grouping = pkg.contributes.configuration.properties['sentriflow.treeGrouping'];
    const filterSetting = pkg.contributes.configuration.properties['sentriflow.frameworkFilter'];
    const filterCommand = pkg.contributes.commands.find((c) => c.command === 'sentriflow.filterByFramework');
    expect(filterSetting?.enumDescriptions?.length).toBe(3);
    expect(filterCommand).toBeDefined();
    const strings: string[] = [
      NO_RELATED_CONTROLS_LABEL,
      RELATED_CONTROLS_INTRO,
      grouping?.description ?? '',
      ...(grouping?.enumDescriptions ?? []),
      filterSetting?.description ?? '',
      ...(filterSetting?.enumDescriptions ?? []),
      filterCommand?.title ?? '',
      FILTERED_SCOPE_NOTE,
      FILTERED_TAG_NOTE,
      FILTER_SETTING_HINT,
      NO_FRAMEWORK_MAPPINGS_MESSAGE,
      filterViewDescription({ kind: 'unknown', value: 'x' }) ?? '',
      filterAppliedMessage({ kind: 'all' }),
      unknownFilterWarning('x'),
    ];
    for (const option of frameworkFilterOptions(index)) strings.push(option.label, option.detail);
    for (const fw of frameworks) {
      const filter: FrameworkFilter = { kind: 'framework', framework: fw };
      strings.push(filterViewDescription(filter) ?? '', filterAppliedMessage(filter));
      strings.push(frameworkNodeTooltip(fw));
      for (const state of STATES) {
        strings.push(groupDescription(state, fw.titleNote) ?? '', frameworkNodeTooltip(fw, state));
      }
      for (const control of fw.controls) {
        strings.push(controlNodeTooltip(fw, control));
        for (const state of STATES) {
          strings.push(groupDescription(state, control.title) ?? '', controlNodeTooltip(fw, control, state));
        }
      }
    }
    for (const id of new Set(frameworks.flatMap((fw) => fw.controls.flatMap((c) => c.ruleIds)))) {
      strings.push(relatedControlsMarkdown(index.controlsForRule(id)) ?? '');
    }
    expect(strings.length).toBeGreaterThan(50);
    for (const text of strings) {
      const rest = text
        .replaceAll('does not assess or certify compliance', '')
        .replaceAll('not evidence of compliance', '')
        .replaceAll('non-compliance', '');
      expect({ text, banned: FRAMEWORK_BANNED.exec(rest)?.[0] }).toEqual({ text, banned: undefined });
      expect({ text, banned: NOTE_BANNED.exec(rest)?.[0] }).toEqual({ text, banned: undefined });
      expect(text).not.toMatch(/\bCIS\b/);
      expect(text).not.toContain('/frameworks/cis/');
    }
  });

  it('groupDescription', () => {
    expect(groupDescription('enabled', 'T')).toBe('T');
    expect(groupDescription('partial', 'T')).toBe('partly disabled · T');
    expect(groupDescription('disabled', 'T')).toBe('disabled · T');
    expect(groupDescription('disabled')).toBe('disabled');
    expect(groupDescription('partial')).toBe('partly disabled');
    expect(groupDescription('enabled')).toBeUndefined();
  });
});
