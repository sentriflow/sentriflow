// The config sanitiser: replaces secrets and identity in a device
// configuration with stable placeholders, line by line. The CLI and the playground share this one
// function. It keeps every line and its ending, maps one value to one placeholder, changes nothing on
// a second run, and replaces when in doubt. Values are matched by string scanning and Map or Set
// lookup only; no pattern is built from the input, and nothing reported or thrown holds an input value.
//
// Pass 1 (analyse.ts) reads what each line holds; pass 2 (rewrite.ts) replaces it.

import { parseWithXmlTextCapture, SchemaAwareParser } from '../parser/SchemaAwareParser';
import { ConfigDocument } from '../engine/document';
import { defaultVendor, detectVendorWithConfidence, vendorSchemas } from '../parser/vendors';
import type { VendorDetectionResult } from '../parser/vendors';
import { ONE_LINE_QUOTES } from '../engine/secrets/contexts';
import { Analyser } from './analyse';
import { Rewriter } from './rewrite';
import type { SanitizedSpan } from './rewrite';
import { emptyStructure, readStructure } from './structure';
import type { Structure } from './structure';
import type { Span } from './found';
import { TOKEN_MIN_LENGTH } from './tokens';
import { SANITIZE_CATEGORIES, SanitizeError } from './types';
import type { SanitizeCategory, SanitizeNotice } from './types';

export type { SanitizedSpan } from './rewrite';

export interface SanitizeOptions {
  /** A vendor id; omitted or 'auto' detects it as the CLI does. An unknown id throws SanitizeError. */
  vendorId?: string;
  /** Keep descriptions, remarks, comments and banners (default false). */
  keepText?: boolean;
}

export interface SanitizeReport {
  /** The platform whose statements were read; null when none was detected (notice `vendor-unknown`). */
  vendor: { id: string; name: string } | null;
  lines: number;
  replacedLines: number;
  /** values = distinct input values; replacements = places replaced. */
  counts: Record<SanitizeCategory, { values: number; replacements: number }>;
  notices: SanitizeNotice[];
}

export interface SanitizeResult {
  text: string;
  spans: SanitizedSpan[];
  report: SanitizeReport;
}

const BOM = '\uFEFF';
const PANOS_BANNER_FIELDS: ReadonlySet<string> = new Set(['message', 'banner-header']);

const addXmlSpan = (byLine: Map<number, Span[]>, line: number, start: number, end: number): void => {
  const spans = byLine.get(line);
  if (spans) spans.push({ start, end });
  else byLine.set(line, [{ start, end }]);
};

/** The lines of `text` and the ending of each: `\n`, `\r\n`, a bare `\r`, or '' for a last line without one. */
const splitLines = (text: string): { texts: string[]; endings: string[] } => {
  const texts: string[] = [];
  const endings: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c !== 10 && c !== 13) continue;
    const ending = c === 13 && text.charCodeAt(i + 1) === 10 ? '\r\n' : text[i] ?? '\n';
    texts.push(text.slice(start, i));
    endings.push(ending);
    i += ending.length - 1;
    start = i + 1;
  }
  // what follows the last ending is a line too, as `split` counts it: empty after a final newline
  texts.push(text.slice(start));
  endings.push('');
  return { texts, endings };
};

/** The platform, and whether it is certain: named by the caller, or detected with high confidence. */
const resolveVendor = (content: string, vendorId: string | undefined): Pick<VendorDetectionResult, 'vendor' | 'confidence'> => {
  if (vendorId !== undefined && vendorId !== 'auto') {
    const vendor = vendorSchemas.find((schema) => schema?.id === vendorId);
    if (!vendor) throw new SanitizeError('unknown vendor id');
    return { vendor, confidence: 'high' };
  }
  try {
    return detectVendorWithConfidence(content);
  } catch {
    return { vendor: null, confidence: 'none' };
  }
};

/**
 * Replaces the secrets and the identity of a device configuration with stable placeholders.
 * The output has the same lines and line endings; a second run changes nothing. A configuration
 * whose platform is not detected is sanitised with every platform's statements (notice
 * `vendor-unknown`), and so is one whose platform was detected without high confidence. Throws SanitizeError, whose message holds no input value, for an unknown
 * vendor id or when the text cannot be sanitised; the input is never returned unsanitised.
 */
export function sanitizeConfig(content: string, options: SanitizeOptions = {}): SanitizeResult {
  const { vendor: schema, confidence } = resolveVendor(content, options.vendorId);
  try {
    const notices: SanitizeNotice[] = [];
    if (!schema) notices.push('vendor-unknown');

    // A leading BOM and each line's own ending are set aside and put back
    const bom = content.startsWith(BOM) ? BOM : '';
    const { texts, endings } = splitLines(bom ? content.slice(1) : content);
    const lines = texts.length - (texts[texts.length - 1] === '' ? 1 : 0);

    // The parsed document only tells where a line stands and which lines are free text. It is read
    // from the lines joined by `\n`, so its line numbers are ours whatever the endings. Without it
    // (D2.4) every table applies.
    let xmlNames: Map<number, Span[]> | undefined;
    let structure: Structure;
    let parsed = true;
    try {
      const vendor = schema ?? defaultVendor;
      const parser = new SchemaAwareParser({ vendor });
      const joined = texts.join('\n');
      let xmlBanners: Map<number, Span[]> | undefined;
      const roots = vendor.id === 'paloalto-panos' ? parseWithXmlTextCapture(parser, joined, {
        names: {
          // A slash or base64 padding can make an adjoining name look like a longer token.
          minLength: TOKEN_MIN_LENGTH - 2,
          add: (line, start, end) => addXmlSpan(xmlNames ??= new Map(), line, start, end),
        },
        parent: 'motd-and-banner',
        elements: PANOS_BANNER_FIELDS,
        add: (line, start, end) => addXmlSpan(xmlBanners ??= new Map(), line, start, end),
      }) : parser.parse(joined);
      const doc = ConfigDocument.from({ roots, text: joined, vendor, inputFormat: parser.getInputFormat(), inactive: parser.getInactive() });
      structure = readStructure(doc, texts, doc.inputFormat === 'set' || doc.inputFormat === 'flat');
      if (xmlBanners) structure.xmlBanners = xmlBanners;
    } catch {
      xmlNames = undefined;
      structure = emptyStructure();
      parsed = false;
      notices.push('parse-failed');
    }

    const vendorId = parsed ? schema?.id : undefined;
    const quotesRunOn = vendorId === undefined || !ONE_LINE_QUOTES.has(vendorId);
    // a platform that was only guessed still shapes the tree, but every platform's statements are read (D2.4)
    const identity = confidence === 'high' ? vendorId : undefined;
    const keepText = options.keepText === true;
    // a quote inside a word (`l'admin`) is read both ways, as a character and as opening a quoted string,
    // and every range either reading claims is replaced; only the lines it can change are read twice
    const analysis = Analyser.read(texts, structure, identity, quotesRunOn, keepText);
    const rewriter = new Rewriter(content, texts, analysis, vendorId === 'aruba-aosswitch');
    const out = rewriter.run(xmlNames);
    if (rewriter.slotsExhausted) notices.push('ipv4-slots-exhausted');

    let text = bom;
    for (let i = 0; i < out.length; i++) text += `${out[i] ?? ''}${endings[i] ?? ''}`;
    // offsets on the first line count the BOM: they index the output line
    if (bom) {
      for (const span of rewriter.spans) {
        if (span.line !== 0) break;
        span.start += bom.length;
        span.end += bom.length;
      }
    }

    const values = rewriter.values();
    const counts = {} as Record<SanitizeCategory, { values: number; replacements: number }>;
    for (const category of SANITIZE_CATEGORIES) counts[category] = { values: values[category], replacements: rewriter.replacements.get(category) ?? 0 };
    return {
      text,
      spans: rewriter.spans,
      report: { vendor: schema ? { id: schema.id, name: schema.name } : null, lines, replacedLines: rewriter.replacedLines, counts, notices },
    };
  } catch (error) {
    if (error instanceof SanitizeError) throw error;
    // never the input, and never the cause: its message may quote the text
    throw new SanitizeError('the configuration could not be sanitised');
  }
}
