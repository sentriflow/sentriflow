/** Keep older playground engines from displaying unsafe default remediation. */
export function findingMessage(ruleId: string, message: string): string {
  if (ruleId !== 'CISCO-DATA-003') return message;
  return message.replace(
    / should have "no ip unreachables" configured\.$/,
    ' does not explicitly disable ICMP unreachables. Review the interface policy and assess IPv4 Path MTU Discovery before changing the default.',
  );
}
