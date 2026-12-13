// Builds public/admin/admin.css from resources/css/admin.css and the
// classes the templates use, with the Tailwind this repository already has.
// Run from the repository root:  node watchfire/scripts/build-admin-css.mjs
// Elsewhere, Tailwind's standalone CLI does the same:
//   tailwindcss -i resources/css/admin.css -o public/admin/admin.css --minify
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile, optimize } from '@tailwindcss/node';
import { Scanner } from '@tailwindcss/oxide';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const input = resolve(root, 'resources/css/admin.css');
const output = resolve(root, 'public/admin/admin.css');

const compiler = await compile(await readFile(input, 'utf8'), { base: dirname(input), onDependency: () => {} });
const scanner = new Scanner({ sources: compiler.sources.map((source) => ({ ...source, negated: source.negated ?? false })) });
const css = compiler.build(scanner.scan());
const { code } = optimize(css, { minify: true });
await writeFile(output, code);
console.log(`Wrote ${output} (${code.length} bytes).`);
