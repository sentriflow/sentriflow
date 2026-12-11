// bun scripts/corpus/placement-audit.ts --cache <corpus cache>
// Publish counts only. File keys, commands and operands may be sensitive.
import { ConfigDocument, getVendor, SchemaAwareParser } from '../../packages/core/src';
import { parseArgs } from './args';
import { corpusFiles, type CorpusFile } from './full-results';

export function placementAudit(files: readonly Pick<CorpusFile, 'vendor' | 'text'>[]) {
  if (!files.length) throw new Error('No corpus files found');
  const counts = new Map<string, number>();
  let remaining = 0;
  for (const { vendor, text } of files) {
    const schema = getVendor(vendor);
    const parser = new SchemaAwareParser({ vendor: schema });
    const roots = parser.parse(text);
    const doc = ConfigDocument.from({
      roots, text, vendor: schema, inputFormat: parser.getInputFormat(), inactive: parser.getInactive(),
    });
    for (const node of doc.topLevel()) {
      if (!doc.uncertainTopLevel(node) || doc.hasGlobalBoundary(node)) continue;
      remaining++;
      counts.set(vendor, (counts.get(vendor) ?? 0) + 1);
    }
  }
  return { files: files.length, remaining, byVendor: Object.fromEntries(counts) };
}

if (import.meta.main) {
  const args = parseArgs(process.argv.slice(2));
  console.log(JSON.stringify(placementAudit(corpusFiles(args.cache, args)), null, 2));
}
