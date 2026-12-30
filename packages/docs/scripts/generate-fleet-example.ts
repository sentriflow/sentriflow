import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { zipSync, type Zippable } from 'fflate';

const example = fileURLToPath(new URL('../examples/fleet-policy/', import.meta.url));
const output = fileURLToPath(new URL('../public/examples/fleet-policy.zip', import.meta.url));
const files = (await readdir(example, { recursive: true, withFileTypes: true }))
  .filter(entry => entry.isFile())
  .map(entry => join(entry.parentPath, entry.name))
  .sort();

const entries: Zippable = {};
for (const file of files) {
  entries[relative(example, file).split(sep).join('/')] = await readFile(file);
}

// ZIP stores local DOS times. Use a fixed local date and a stable entry order.
const zip = zipSync(entries, { level: 0, mtime: new Date(2000, 0, 1) });
await mkdir(dirname(output), { recursive: true });
await writeFile(output, zip);
