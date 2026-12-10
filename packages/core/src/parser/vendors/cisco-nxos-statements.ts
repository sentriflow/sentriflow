/** Top-level NX-OS statements shared by detection and the Cisco default rules. */
export const NXOS_STATEMENT_MARKERS: readonly RegExp[] = [
  /^version\s+\d+\.\d+\(\d+[^)\s]*\)/m,
  /^switchname\s+\S+/m,
  /^copp\s+profile\s+\S+/m,
  /^nxapi\s+(?:http|https|ssl)\b/m,
  /^userpassphrase\s+\S+/m,
  /^(?:no\s+)?password\s+strength-check\b/m,
];
