// Exercise the exported client and its index, metadata, WASM and result fragments offline.
// Nextra imports /_pagefind/pagefind.js on the first search.
const client = new URL('../out/_pagefind/pagefind.js', import.meta.url);
const pagefind = await import(client.href);
await pagefind.options({ baseUrl: '/' });

for (const [query, route] of [
  ['consistency', '/vscode/consistency/'],
  ['exclude backups', '/vscode/consistency/'],
  ['repository layout', '/cli/commands/'],
  ['SARIF', '/cli/sarif/'],
  ['fleet assessment', '/guides/fleet-policy/'],
] as const) {
  const { results } = await pagefind.search(query);
  let found = false;
  for (const result of results) {
    if ((await result.data()).url === route) {
      found = true;
      break;
    }
  }
  if (!found) throw new Error(`Search for "${query}" did not return ${route}`);
  console.log(`Search for "${query}" returned ${route}`);
}
