// packages/core/src/parser/vendors/index.ts

import type { VendorSchema } from '../VendorSchema';
import { CiscoIOSSchema } from './cisco-ios';
import { CiscoNXOSSchema } from './cisco-nxos';
import { JuniperJunOSSchema } from './juniper-junos';
import { ArubaAOSCXSchema } from './aruba-aoscx';
import { ArubaAOSSwitchSchema } from './aruba-aosswitch';
import { ArubaWLCSchema } from './aruba-wlc';
import { PaloAltoPANOSSchema } from './paloalto-panos';
import { AristaEOSSchema } from './arista-eos';
import { VyOSSchema } from './vyos-vyos';
import { FortinetFortiGateSchema } from './fortinet-fortigate';
import { ExtremeEXOSSchema } from './extreme-exos';
import { ExtremeVOSSSchema } from './extreme-voss';
import { HuaweiVRPSchema } from './huawei-vrp';
import { MikroTikRouterOSSchema } from './mikrotik-routeros';
import { NokiaSROSSchema } from './nokia-sros';
import { CumulusLinuxSchema } from './cumulus-linux';

/** All registered vendor schemas */
export const vendorSchemas: VendorSchema[] = [
  CiscoIOSSchema,
  CiscoNXOSSchema,
  JuniperJunOSSchema,
  ArubaAOSCXSchema,
  ArubaAOSSwitchSchema,
  ArubaWLCSchema,
  PaloAltoPANOSSchema,
  AristaEOSSchema,
  VyOSSchema,
  FortinetFortiGateSchema,
  ExtremeEXOSSchema,
  ExtremeVOSSSchema,
  HuaweiVRPSchema,
  MikroTikRouterOSSchema,
  NokiaSROSSchema,
  CumulusLinuxSchema,
];

/** Default vendor when none specified or detection fails */
export const defaultVendor = CiscoIOSSchema;

/**
 * Get vendor schema by ID.
 * @param vendorId The vendor identifier (e.g., 'cisco-ios', 'juniper-junos')
 * @returns The matching VendorSchema
 * @throws Error if vendor not found
 */
export function getVendor(vendorId: string): VendorSchema {
  const vendor = vendorSchemas.find((v) => v.id === vendorId);
  if (!vendor) {
    const available = vendorSchemas.map((v) => v.id).join(', ');
    throw new Error(`Unknown vendor: ${vendorId}. Available: ${available}`);
  }
  return vendor;
}

/**
 * Check if a vendor ID is valid.
 * @param vendorId The vendor identifier to check
 * @returns true if the vendor exists
 */
export function isValidVendor(vendorId: string): boolean {
  return vendorSchemas.some((v) => v.id === vendorId);
}

/**
 * Get all available vendor IDs.
 * @returns Array of vendor identifiers
 */
export function getAvailableVendors(): string[] {
  return vendorSchemas.map((v) => v.id);
}

/**
 * Vendor info for display purposes.
 */
export interface VendorInfo {
  id: string;
  name: string;
}

/**
 * Get all available vendors with their display names.
 * @returns Array of vendor info objects
 */
export function getAvailableVendorInfo(): VendorInfo[] {
  return vendorSchemas.map((v) => ({ id: v.id, name: v.name }));
}

/** Confidence level of a vendor detection result */
export type DetectionConfidence = 'high' | 'low' | 'none';

/** Result of {@link detectVendorWithConfidence} */
export interface VendorDetectionResult {
  /** Detected schema, or null when nothing matched (or the vendor is unsupported) */
  vendor: VendorSchema | null;
  /** 'high' = vendor-specific syntax; 'low' = only generic IOS-like signals; 'none' = no match */
  confidence: DetectionConfidence;
  /** Human-readable explanation of the result */
  reason: string;
}

/**
 * Auto-detect vendor, falling back to Cisco IOS when nothing matches.
 *
 * Kept for backward compatibility; prefer {@link detectVendorWithConfidence},
 * which reports when the fallback would have been a guess.
 *
 * @param configText The configuration text to analyze
 * @returns The detected VendorSchema (defaults to Cisco IOS)
 */
export { detectVendor } from './detectionDefault';

/**
 * Auto-detect vendor and report how trustworthy the answer is.
 *
 * Unlike {@link detectVendor}, this never falls back silently: when nothing
 * matches (or only an unsupported platform such as Cisco ASA / IOS-XR is
 * recognised) the result has `vendor: null` and `confidence: 'none'`.
 */
export { detectVendorWithConfidence } from './detectionDefault';

export { explainVendorDetection } from './evidence/detectionEvidence';
export type { VendorDetectionExplanation, VendorDetectionMatch } from './evidence/detectionEvidence';

/**
 * Top-level statements that identify Cisco NX-OS: a `version n.n(n)` line and
 * statements that exist only on NX-OS among the supported vendors. Anchored at
 * line start (multiline), so they match a whole configuration or one statement.
 * Shared with the NX-OS inference in the rules.
 */
export { NXOS_STATEMENT_MARKERS } from './cisco-nxos-statements';

// Re-export all vendor schemas for direct access
export { CiscoIOSSchema } from './cisco-ios';
export { CiscoNXOSSchema } from './cisco-nxos';
export { JuniperJunOSSchema } from './juniper-junos';
export { ArubaAOSCXSchema } from './aruba-aoscx';
export { ArubaAOSSwitchSchema } from './aruba-aosswitch';
export { ArubaWLCSchema } from './aruba-wlc';
export { PaloAltoPANOSSchema } from './paloalto-panos';
export { AristaEOSSchema } from './arista-eos';
export { VyOSSchema } from './vyos-vyos';
export { FortinetFortiGateSchema } from './fortinet-fortigate';
export { ExtremeEXOSSchema } from './extreme-exos';
export { ExtremeVOSSSchema } from './extreme-voss';
export { HuaweiVRPSchema } from './huawei-vrp';
export { MikroTikRouterOSSchema } from './mikrotik-routeros';
export { NokiaSROSSchema } from './nokia-sros';
export { CumulusLinuxSchema } from './cumulus-linux';
