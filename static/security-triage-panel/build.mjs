// Custom UI production build script using esbuild (included with Vite).
// Produces a classic IIFE script (`assets/index.js`) and an external stylesheet (`assets/index.css`)
// with relative paths and no `type="module"` or `crossorigin` attributes, avoiding CORS/CSP issues
// inside Forge's sandboxed Custom UI iframe.
import { build } from 'esbuild';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

const outDir = path.resolve('build');
const assetsDir = path.join(outDir, 'assets');

await rm(outDir, { recursive: true, force: true });
await mkdir(assetsDir, { recursive: true });

await build({
  entryPoints: ['src/main.jsx'],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2020'],
  jsx: 'automatic',
  outfile: path.join(assetsDir, 'index.js'),
  define: {
    'process.env.NODE_ENV': '"production"'
  }
});

const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Security Triage Agent</title>
    <link rel="stylesheet" href="./assets/index.css" />
    <script defer src="./assets/index.js"></script>
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>
`;

await writeFile(path.join(outDir, 'index.html'), html, 'utf8');
console.log('Custom UI build complete: build/index.html, build/assets/index.js, build/assets/index.css');
