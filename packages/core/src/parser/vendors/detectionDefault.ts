import type { VendorSchema } from '../VendorSchema';
import { looksLikeXml } from '../xmlFormat';
import { CiscoIOSSchema } from './cisco-ios';
import { IOS_STRONG_PATTERNS, IOS_WEAK_PATTERNS, PANOS_XML_MARKERS, UNSUPPORTED_PLATFORMS } from './detectionGates';
import { detectionSample, matchSetFormVendor } from './detectionReaders.generated';
import { SHARED_SET_STATEMENT } from './detectionSetForm';
import type { VendorDetectionResult } from './index';
import { JuniperJunOSSchema } from './juniper-junos';
import { PaloAltoPANOSSchema } from './paloalto-panos';
import { VyOSSchema } from './vyos-vyos';
import { afterShared, beforeShared, footer, leading } from './detectionOrdinary.generated';

const FOOTER_LENGTH = 4000;
const SET_FORM_STATEMENT = /^set\s/m;
const UNKNOWN_XML = null;
const SHARED_SET_ONLY = 1;

type OrdinarySelection = VendorSchema | typeof UNKNOWN_XML | typeof SHARED_SET_ONLY | undefined;

function resolveSetForm(configText: string): VendorSchema | undefined {
  const vendor = matchSetFormVendor(configText);
  if (vendor === 'vyos') return VyOSSchema;
  if (vendor === 'juniper-junos') return JuniperJunOSSchema;
  return undefined;
}

function match(configText: string, sample: string): OrdinarySelection {
  if (looksLikeXml(sample)) {
    return PANOS_XML_MARKERS.some((pattern) => pattern.test(sample)) ? PaloAltoPANOSSchema : UNKNOWN_XML;
  }

  const early = leading(sample) ?? footer(configText.slice(-FOOTER_LENGTH));
  if (early) return early;

  const lines = sample.split('\n');
  const before = beforeShared(sample, lines);
  if (before) return before;

  if (SHARED_SET_STATEMENT.test(sample)) return resolveSetForm(configText) ?? SHARED_SET_ONLY;

  const after = afterShared(sample, lines);
  if (after) return after;

  return SET_FORM_STATEMENT.test(sample) ? resolveSetForm(configText) : undefined;
}

export function detectVendor(configText: string): VendorSchema {
  const selected = match(configText, detectionSample(configText));
  if (selected === SHARED_SET_ONLY) return JuniperJunOSSchema;
  return selected ?? CiscoIOSSchema;
}

export function detectVendorWithConfidence(configText: string): VendorDetectionResult {
  const sample = detectionSample(configText);
  for (const { name, patterns } of UNSUPPORTED_PLATFORMS) {
    if (patterns.some((pattern) => pattern.test(sample))) {
      return { vendor: null, confidence: 'none', reason: 'Looks like ' + name + ', which is not yet supported' };
    }
  }

  const selected = match(configText, sample);
  if (selected === UNKNOWN_XML) {
    return { vendor: null, confidence: 'none', reason: 'XML configuration not recognised; only PAN-OS XML is supported' };
  }
  if (selected === SHARED_SET_ONLY) {
    return {
      vendor: JuniperJunOSSchema,
      confidence: 'low',
      reason: 'Set-form statements that both JunOS and VyOS/EdgeOS write, with no marker for either; assuming JunOS, but it may be VyOS',
    };
  }
  if (selected) return { vendor: selected, confidence: 'high', reason: 'Matched ' + selected.name + ' syntax patterns' };

  if (IOS_STRONG_PATTERNS.some((pattern) => pattern.test(sample))) {
    return { vendor: CiscoIOSSchema, confidence: 'high', reason: 'Matched Cisco IOS syntax patterns' };
  }
  if (IOS_WEAK_PATTERNS.some((pattern) => pattern.test(sample))) {
    return { vendor: CiscoIOSSchema, confidence: 'low', reason: 'Only generic IOS-like commands found; vendor may be wrong' };
  }
  return { vendor: null, confidence: 'none', reason: 'No vendor-specific syntax recognised' };
}
