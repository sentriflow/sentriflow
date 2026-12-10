import { aristaEosMarkers } from './arista-eos.markers';
import { arubaAosCxMarkers } from './aruba-aoscx.markers';
import { arubaAosSwitchMarkers } from './aruba-aosswitch.markers';
import { arubaWlcMarkers } from './aruba-wlc.markers';
import { ciscoNxosMarkers } from './cisco-nxos.markers';
import { cumulusLinuxMarkers } from './cumulus-linux.markers';
import type { DetectionMarker } from './detectionMarker';
import { extremeExosMarkers } from './extreme-exos.markers';
import { extremeVossMarkers } from './extreme-voss.markers';
import { fortinetFortiGateMarkers } from './fortinet-fortigate.markers';
import { huaweiVrpMarkers } from './huawei-vrp.markers';
import { juniperJunosMarkers } from './juniper-junos.markers';
import { mikrotikRouterOsMarkers } from './mikrotik-routeros.markers';
import { nokiaSrosMarkers } from './nokia-sros.markers';
import { paloAltoPanosMarkers } from './paloalto-panos.markers';
import { vyosMarkers } from './vyos-vyos.markers';

/** Fixed rows only. The selector inserts the conditional XML and set-form gates. */
export function createDetectionMarkers(): readonly DetectionMarker[] {
  return [
    ...aristaEosMarkers,
    ...arubaAosCxMarkers,
    ...arubaAosSwitchMarkers,
    ...arubaWlcMarkers,
    ...ciscoNxosMarkers,
    ...cumulusLinuxMarkers,
    ...extremeExosMarkers,
    ...extremeVossMarkers,
    ...fortinetFortiGateMarkers,
    ...huaweiVrpMarkers,
    ...juniperJunosMarkers,
    ...mikrotikRouterOsMarkers,
    ...nokiaSrosMarkers,
    ...paloAltoPanosMarkers,
    ...vyosMarkers,
  ];
}
