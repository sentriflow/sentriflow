export const guides = {
  firstCheck: {
    path: '/guides/first-config-check/',
    title: 'Run your first configuration check',
    description: 'Try a sample, check a config from your own device, and work through a finding before running the same checks locally or in CI.',
  },
  cisco: {
    path: '/guides/cisco-ios-hardening-checklist/',
    title: 'Cisco IOS hardening checklist',
    description: 'Review management access, switching and routing on IOS and IOS-XE. See the configuration each rule accepts and the checks that still need an operator.',
  },
  automation: {
    path: '/guides/automating-network-compliance/',
    title: 'Automating network compliance checks',
    description: 'Run a local scan, put the same checks into code review and compare reports with an approved configuration.',
  },
} as const;
