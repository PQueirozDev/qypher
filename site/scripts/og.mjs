// Gera public/og.png (1200x630), a imagem que aparece ao compartilhar o link do site.
// Usa as mesmas fontes e o mesmo logo em pixel art do site. Uso: npm run og
import { chromium } from '@playwright/test';
import fs from 'node:fs/promises';
import path from 'node:path';

const site = path.resolve(import.meta.dirname, '..');
const asData = async (file, type) =>
  `data:${type};base64,${(await fs.readFile(path.join(site, file))).toString('base64')}`;

const [geist, mono, logo] = await Promise.all([
  asData('public/fonts/geist.woff2', 'font/woff2'),
  asData('public/fonts/geist-mono.woff2', 'font/woff2'),
  asData('public/assets/qypher-logo.svg', 'image/svg+xml'),
]);

const html = `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8" />
<style>
  @font-face { font-family: Geist; src: url(${geist}) format('woff2'); font-weight: 100 900; }
  @font-face { font-family: 'Geist Mono'; src: url(${mono}) format('woff2'); font-weight: 100 900; }
  * { box-sizing: border-box; margin: 0; }
  body {
    width: 1200px; height: 630px; padding: 64px 80px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: #131209; color: #f2eee3; font-family: Geist, sans-serif;
  }
  .logo { width: 280px; image-rendering: pixelated; }
  h1 {
    font-size: 72px; line-height: 1; font-weight: 600; letter-spacing: -0.03em;
    background: linear-gradient(90deg, #ffffff, #9b9b9b);
    -webkit-background-clip: text; background-clip: text; color: transparent;
  }
  p { margin-top: 24px; color: #aaa492; font-size: 30px; line-height: 36px; }
  .command {
    display: flex; gap: 16px; align-items: center; align-self: flex-start;
    padding: 16px 24px; border: 1px solid rgb(236 227 192 / 0.2); border-radius: 12px;
    background: #000000; font-family: 'Geist Mono', monospace; font-size: 24px; line-height: 32px;
  }
  .command span { color: #bfb38c; }
</style>
</head>
<body>
  <img class="logo" src="${logo}" alt="" />
  <div>
    <h1>Descubra o que o seu site<br />está deixando vazar</h1>
    <p>Auditoria de segurança pelo terminal. Grátis, local e sem conta.</p>
  </div>
  <div class="command"><span>PS&gt;</span>irm https://qypher.pqueirozdev.com.br/install.ps1 | iex</div>
</body>
</html>`;

const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || 'chrome' });
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
  await page.setContent(html);
  await page.evaluate(() => document.fonts.ready);
  const out = path.join(site, 'public/og.png');
  await page.screenshot({ path: out });
  console.log(`og.png gerada em ${out}`);
} finally {
  await browser.close();
}
