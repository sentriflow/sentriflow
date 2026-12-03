// The playground samples (site design 3.2): one config per Tier 1 platform,
// listed in tests/fixtures/site/samples.yaml. Each is scanned at build time the
// way the CLI does it (detect the vendor, keep the rules that apply to it,
// parse, run), so the page can show findings before the engine has loaded.
// `text` is the exact file text: it goes into the playground textarea.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SiteDataError } from './engine';
import type { DemoFinding, Engine, Level, PlaygroundSample } from './types';

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';
const isLevel = (v: string): v is Level => v === 'error' || v === 'warning' || v === 'info';

interface Entry {
    name: string;
    label: string;
    vendor: string;
    file: string;
}

export const DEFAULT_SAMPLE = 'cisco-ios-edge';

function readEntries(samplesFile: string): Entry[] {
    let raw: unknown;
    try {
        raw = Bun.YAML.parse(readFileSync(samplesFile, 'utf8'));
    } catch (e) {
        throw new SiteDataError(`${samplesFile}: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!Array.isArray(raw)) throw new SiteDataError(`${samplesFile}: expected a list`);
    return raw.map((item: unknown, i) => {
        if (!isObj(item) || !isStr(item['name']) || !isStr(item['label']) || !isStr(item['vendor']) || !isStr(item['file'])) {
            throw new SiteDataError(`${samplesFile}: entry ${i} needs name, label, vendor and file`);
        }
        return { name: item['name'], label: item['label'], vendor: item['vendor'], file: item['file'] };
    });
}

export function buildSamples(engine: Engine, samplesFile: string, baseDir: string): { samples: PlaygroundSample[]; defaultSample: typeof DEFAULT_SAMPLE } {
    const { RuleEngine, SchemaAwareParser, detectVendorWithConfidence, ruleAppliesToVendor } = engine.core;
    const entries = readEntries(samplesFile);
    if (!entries.some((e) => e.name === DEFAULT_SAMPLE)) throw new SiteDataError(`${samplesFile}: no sample named ${DEFAULT_SAMPLE}`);

    const samples = entries.map((entry): PlaygroundSample => {
        const path = join(baseDir, entry.file);
        const text = readFileSync(path, 'utf8');
        const detection = detectVendorWithConfidence(text);
        const vendor = detection.vendor;
        if (!vendor || vendor.id !== entry.vendor) {
            throw new SiteDataError(`${entry.name}: detected ${vendor?.id ?? 'no vendor'}, expected ${entry.vendor}`);
        }
        if (detection.confidence !== 'high') {
            throw new SiteDataError(`${entry.name}: vendor detected with ${detection.confidence} confidence, expected high`);
        }

        const rules = engine.rules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
        const nodes = new SchemaAwareParser({ vendor }).parse(text);
        const findings: DemoFinding[] = [];
        for (const r of new RuleEngine().run(nodes, rules)) {
            if (r.passed) continue;
            if (!isLevel(r.level)) throw new SiteDataError(`${r.ruleId}: unexpected level ${String(r.level)}`);
            // loc is 0-based; the CLI prints line 0 when a finding has no location.
            findings.push({ ruleId: r.ruleId, level: r.level, line: r.loc ? r.loc.startLine + 1 : 0, message: r.message });
        }
        if (!findings.some((f) => f.level === 'error')) {
            throw new SiteDataError(`${entry.name} no longer produces an error finding; update the sample`);
        }
        return { name: entry.name, label: entry.label, vendorId: vendor.id, text, findings };
    });
    return { samples, defaultSample: DEFAULT_SAMPLE };
}
