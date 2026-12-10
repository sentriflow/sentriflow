import { sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'aruba-wlc';

export const arubaWlcMarkers: readonly DetectionMarker[] = [
  sampleMarker('aruba-wlc/wlan-profile', vendorId, 62, [
    'aruba-wlc/wlan-profile', /^wlan\s+(ssid-profile|virtual-ap)\s+["']?[^"'\n]+["']?/m,
  ]),
  sampleMarker('aruba-wlc/ap-group', vendorId, 63, ['aruba-wlc/ap-group', /^ap-group\s+["']?[^"'\n]+["']?/m]),
  sampleMarker('aruba-wlc/radius-server-name', vendorId, 64, [
    'aruba-wlc/radius-server-name', /^aaa\s+authentication-server\s+radius\s+["'][^"']+["']/m,
  ]),
  sampleMarker('aruba-wlc/rf-profile', vendorId, 65, [
    'aruba-wlc/rf-profile', /^rf\s+(arm-profile|dot11[ag]-radio-profile)\s+["']?[^"'\n]+["']?/m,
  ]),
  sampleMarker('aruba-wlc/aaa-profile', vendorId, 66, ['aruba-wlc/aaa-profile', /^aaa\s+profile\s+["'][^"']+["']/m]),
  sampleMarker('aruba-wlc/netservice', vendorId, 67, ['aruba-wlc/netservice', /^netservice\s+\S+\s+(tcp|udp|\d+)\b/m]),
  sampleMarker('aruba-wlc/controller-version', vendorId, 68, [
    (match) => match[0].slice('version'.length).trimStart()[0] + '-series', /^version\s+[68]\.\d{1,2}\s*$/m,
  ]),
];
