// The examples module's vendor keys (packages/rules-default/examples), as site
// vendor ids (vendors.yaml, which are also the engine's vendor ids). Shared by
// the site data script and the playground build; it imports nothing, so the
// site's type-check does not pull the engine in.
export const EXAMPLE_VENDOR_IDS: Readonly<Record<string, string>> = {
    cisco: 'cisco-ios',
    nxos: 'cisco-nxos',
    junos: 'juniper-junos',
    fortinet: 'fortinet-fortigate',
    arista: 'arista-eos',
    mikrotik: 'mikrotik-routeros',
    paloalto: 'paloalto-panos',
    vyos: 'vyos',
    huawei: 'huawei-vrp',
    cumulus: 'cumulus-linux',
    aoscx: 'aruba-aoscx',
    aosswitch: 'aruba-aosswitch',
    arubawlc: 'aruba-wlc',
    nokia: 'nokia-sros',
    exos: 'extreme-exos',
    voss: 'extreme-voss',
};
