import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const distDir = path.resolve(__dirname, '../dist')
const outDir = path.resolve(__dirname, '../../internal/report/ui')

const cssPath = path.join(distDir, 'style.css')
const jsPath = path.join(distDir, 'app.js')

const css = fs.readFileSync(cssPath, 'utf8')
let js = fs.readFileSync(jsPath, 'utf8')

// 1. Security & CSP invariants
if (/\bnew\s+Function\s*\(/.test(js)) {
  throw new Error('CSP check failed: found `new Function(` in compiled bundle')
}
// Escape literal closing script tags so inline <script> never closes prematurely
js = js.replace(/<\/script/gi, '<\\/script')

// Guard against Go replacer placeholder collisions in compiled bundle
for (const marker of ['/*__TONGLE_STYLE__*/', '/*__TONGLE_BOOTSTRAP__*/', '/*__TONGLE_SCRIPT__*/', '__TONGLE_LOGO_URI__']) {
  if (css.includes(marker) || js.includes(marker)) {
    throw new Error(`Placeholder collision detected in compiled output: ${marker}`)
  }
}

const indexHTML = `<!DOCTYPE html>
<html lang="zh-CN" class="dark" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>通了 — 多设备远控与串流直连诊断台</title>
  <link rel="icon" type="image/webp" href="__TONGLE_LOGO_URI__">
  <style>/*__TONGLE_STYLE__*/</style>
</head>
<body class="bg-[#050506] text-[#F5F5F7] dark:bg-[#050506] dark:text-[#F5F5F7]">
  <div id="root" data-logo="__TONGLE_LOGO_URI__"><a href="https://github.com/lllujohn" style="display:none" rel="noopener noreferrer">github.com/lllujohn</a></div>
  <script id="tongle-bootstrap" type="application/json">/*__TONGLE_BOOTSTRAP__*/</script>
  <script>/*__TONGLE_SCRIPT__*/</script>
</body>
</html>
`

fs.mkdirSync(outDir, { recursive: true })
fs.writeFileSync(path.join(outDir, 'style.css'), css, 'utf8')
fs.writeFileSync(path.join(outDir, 'app.js'), js, 'utf8')
fs.writeFileSync(path.join(outDir, 'index.html'), indexHTML, 'utf8')

console.log(
  `Synced embed assets to internal/report/ui/ (style.css: ${(css.length / 1024).toFixed(1)} KB, app.js: ${(js.length / 1024).toFixed(1)} KB)`
)
