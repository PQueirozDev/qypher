// Teste do site num navegador de verdade (Chrome via Playwright), contra o build em dist/.
// Sobe um servidor local que imita a Vercel: os cabeçalhos do vercel.json (CSP incluída),
// cleanUrls e a página 404. Assim uma violação de CSP aparece aqui antes do deploy.
// Uso: npm run build && npm run test:browser   (SITE_BASE_URL testa um endereço já publicado)
import { chromium } from '@playwright/test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const dist = path.resolve(import.meta.dirname, '../dist');
const shots = process.env.SITE_SHOTS || path.join(os.tmpdir(), 'qypher-site-shots');
await fs.mkdir(shots, { recursive: true });

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.json': 'application/json',
};

async function vercelLikeServer() {
  const config = JSON.parse(await fs.readFile(path.resolve(import.meta.dirname, '../vercel.json'), 'utf8'));
  const rules = config.headers.map(({ source, headers }) => ({
    pattern: new RegExp(`^${source.replace(/\.(?!\*)/g, '\\.')}$`),
    headers,
  }));
  const file = async (relative) => {
    const full = path.resolve(dist, `.${relative}`);
    if (!full.startsWith(dist)) return null;
    try {
      return (await fs.stat(full)).isFile() ? full : null;
    } catch {
      return null;
    }
  };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let pathname = decodeURIComponent(url.pathname);
    if (pathname.endsWith('.html')) {
      res.writeHead(308, { Location: pathname.replace(/(index)?\.html$/, '') });
      res.end();
      return;
    }
    let found = await file(pathname === '/' ? '/index.html' : pathname);
    if (!found && !path.extname(pathname)) found = await file(`${pathname}.html`);
    let status = 200;
    if (!found) {
      status = 404;
      found = path.join(dist, '404.html');
    }
    const headers = { 'Content-Type': TYPES[path.extname(found)] ?? 'application/octet-stream' };
    for (const rule of rules) {
      if (!rule.pattern.test(url.pathname)) continue;
      for (const { key, value } of rule.headers) headers[key] = value;
    }
    res.writeHead(status, headers);
    res.end(await fs.readFile(found));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server;
}

const server = process.env.SITE_BASE_URL ? null : await vercelLikeServer();
const base = process.env.SITE_BASE_URL || `http://127.0.0.1:${server.address().port}/`;
const origin = new URL(base).origin;
const axeSource = await fs.readFile(
  path.resolve(import.meta.dirname, '../../node_modules/axe-core/axe.min.js'),
  'utf8',
);
const WINDOWS_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const MAC_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15';

const browser = await chromium.launch({
  channel: process.env.PLAYWRIGHT_CHANNEL || 'chrome',
  headless: true,
});
const problems = [];
const summary = {};

/** Página com coleta de erros de script, de console (CSP entra aqui) e de pedidos externos. */
async function open(context, url, label, { notFound = false } = {}) {
  const page = await context.newPage();
  const documentUrl = new URL(url, base).href;
  page.on('pageerror', (error) => problems.push(`${label}: erro de script: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    // Na página 404, o próprio documento responder 404 é o esperado.
    if (notFound && message.location().url === documentUrl && /status of 404/.test(message.text())) return;
    problems.push(`${label}: console: ${message.text()}`);
  });
  page.on('request', (request) => {
    const target = new URL(request.url());
    if (target.protocol !== 'data:' && target.origin !== origin) {
      problems.push(`${label}: pedido externo: ${request.url()}`);
    }
  });
  const response = await page.goto(new URL(url, base).href);
  return { page, response };
}

async function axe(page, label) {
  // Pelo protocolo de depuração: a CSP do site (corretamente) barra <script> injetado.
  await page.evaluate(axeSource);
  const violations = await page.evaluate(async () =>
    (
      await window.axe.run(document, {
        runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
      })
    ).violations.map(({ id, nodes }) => `${id} (${nodes.map((n) => n.target.join(' ')).join(', ')})`),
  );
  for (const v of violations) problems.push(`${label}: acessibilidade: ${v}`);
}

/** Rola a página inteira devagar, como uma pessoa, para disparar revelações e a frase. */
async function scrollThrough(page) {
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  for (let y = 0; y <= height; y += 300) {
    await page.mouse.wheel(0, 300);
    await page.waitForTimeout(60);
  }
  await page.waitForTimeout(900);
}

try {
  // ---- Desktop, Windows ----
  const desktop = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    userAgent: WINDOWS_UA,
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  const { page, response } = await open(desktop, '/', 'desktop');
  assert.equal(response.status(), 200);
  const csp = response.headers()['content-security-policy'] ?? '';
  if (!process.env.SITE_BASE_URL) assert.match(csp, /script-src 'self'/);

  assert.equal(
    (await page.locator('h1').innerText()).replace(/\s+/g, ' '),
    'Descubra o que o seu site está deixando vazar',
  );
  // Sistema detectado e comando oficial (o servidor local é HTTP, então vale o endereço canônico).
  const hero = page.locator('#instalar');
  await assert.doesNotReject(hero.locator('#hero-panel-windows').waitFor({ state: 'visible' }));
  assert.equal(await hero.locator('#hero-panel-unix').isVisible(), false);
  const windowsCommand = (await hero.locator('[data-command="windows"]').innerText()).trim();
  assert.equal(windowsCommand, 'irm https://qypher.pqueirozdev.com.br/install.ps1 | iex');

  // Copiar: área de transferência recebe o comando e o botão confirma sem sumir.
  await hero.locator('[data-copy="windows"]').click();
  await page.waitForFunction(() =>
    document.querySelector('[data-copy="windows"]')?.textContent?.includes('Copiado'),
  );
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), windowsCommand);
  summary.copy = 'ok';

  // Abas pelo teclado, sincronizadas entre o topo e a chamada final.
  await hero.locator('#hero-tab-windows').focus();
  await page.keyboard.press('ArrowRight');
  assert.equal(await hero.locator('#hero-tab-unix').getAttribute('aria-selected'), 'true');
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'hero-tab-unix');
  assert.equal(await page.locator('#cta-panel-unix').isHidden(), false);
  assert.match(
    await hero.locator('[data-command="unix"]').innerText(),
    /^curl -fsSL https:\/\/qypher.pqueirozdev.com.br\/install\.sh \| sh$/,
  );
  await page.keyboard.press('Home');
  assert.equal(await hero.locator('#hero-tab-windows').getAttribute('aria-selected'), 'true');

  // Demo do terminal: termina sozinha, com o resumo e o botão de repetir.
  await page.locator('[data-replay]:not([hidden])').waitFor({ timeout: 20000 });
  assert.equal(await page.locator('[data-screen] .is-pending').count(), 0);
  assert.match(await page.locator('[data-result]').innerText(), /Auditoria concluída/);
  await page.locator('[data-terminal]').screenshot({ path: path.join(shots, 'terminal.png') });
  summary.terminal = 'ok';

  // Rolagem: revelações, frase de destaque e item atual na navegação.
  await scrollThrough(page);
  const hidden = await page.locator('.reveal:not(.is-visible)').count();
  assert.equal(hidden, 0, `${hidden} blocos não apareceram ao rolar`);
  const words = await page.locator('[data-tagline] .word').count();
  assert.equal(await page.locator('[data-tagline] .word.is-lit').count(), words);
  await page.evaluate(() => document.getElementById('como-funciona')?.scrollIntoView({ block: 'start' }));
  await page.waitForTimeout(1500);
  assert.equal(
    await page.locator('.nav-links a[aria-current]').innerText(),
    'Como instalar',
  );

  // Dúvidas abrem e fecham.
  const faq = page.locator('.faq-item').first();
  await faq.locator('summary').click();
  assert.equal(await faq.evaluate((d) => d.open), true);
  await faq.locator('summary').click();
  assert.equal(await faq.evaluate((d) => d.open), false);

  // Nada pode passar da largura da janela.
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.evaluate(() => scrollTo(0, 0));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(shots, 'desktop-top.png') });
  await page.screenshot({ path: path.join(shots, 'desktop-full.png'), fullPage: true });
  await axe(page, 'desktop');

  // Falha ao copiar: mensagem visível e o comando fica selecionado para Ctrl+C.
  const blocked = await browser.newContext({ viewport: { width: 1280, height: 800 }, userAgent: WINDOWS_UA });
  await blocked.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: () => Promise.reject(new Error('negado')) },
    });
  });
  const { page: noClip } = await open(blocked, '/', 'sem-clipboard');
  await noClip.locator('#instalar [data-copy="windows"]').click();
  const status = noClip.locator('#instalar [data-copy-status]');
  await noClip.waitForFunction(() =>
    document.querySelector('#instalar [data-copy-status]')?.textContent?.includes('Ctrl+C'),
  );
  assert.equal(await status.isVisible(), true);
  assert.equal(
    await noClip.evaluate(() => getSelection()?.toString().trim()),
    'irm https://qypher.pqueirozdev.com.br/install.ps1 | iex',
  );
  summary.copyFallback = 'ok';

  // ---- macOS: aba certa já aberta ----
  const mac = await browser.newContext({ viewport: { width: 1280, height: 800 }, userAgent: MAC_UA });
  // O Chrome de teste roda no Windows: só o userAgent não basta, a plataforma também precisa mudar.
  await mac.addInitScript(() => {
    Object.defineProperty(navigator, 'platform', { get: () => 'MacIntel' });
    Object.defineProperty(navigator, 'userAgentData', { get: () => ({ platform: 'macOS' }) });
  });
  const { page: macPage } = await open(mac, '/', 'mac');
  assert.equal(await macPage.locator('#hero-tab-unix').getAttribute('aria-selected'), 'true');
  assert.equal(await macPage.locator('#hero-panel-unix').isVisible(), true);

  // ---- Movimento reduzido: tudo no estado final, sem animação ----
  const calm = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    reducedMotion: 'reduce',
    userAgent: WINDOWS_UA,
  });
  const { page: calmPage } = await open(calm, '/', 'movimento-reduzido');
  assert.equal(await calmPage.locator('[data-screen] .is-pending').count(), 0);
  assert.equal(await calmPage.locator('[data-replay]').isHidden(), true);
  const calmWords = await calmPage.locator('[data-tagline] .word').count();
  assert.equal(await calmPage.locator('[data-tagline] .word.is-lit').count(), calmWords);

  // ---- Celular ----
  const phone = await browser.newContext({
    viewport: { width: 390, height: 844 },
    isMobile: true,
    hasTouch: true,
    // Em DPR 2 a captura da página inteira passa do limite do Chrome (16.384 px) e se repete.
    deviceScaleFactor: 1,
    userAgent:
      'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36',
  });
  const { page: mobile } = await open(phone, '/', 'celular');
  const toggle = mobile.locator('[data-menu-toggle]');
  assert.equal(await toggle.isVisible(), true);
  await toggle.click();
  await mobile.locator('#menu.is-open').waitFor();
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
  assert.equal(await mobile.evaluate(() => document.querySelector('main')?.inert), true);
  await mobile.waitForTimeout(600);
  await mobile.screenshot({ path: path.join(shots, 'mobile-menu.png') });
  await mobile.keyboard.press('Escape');
  await mobile.locator('#menu').waitFor({ state: 'hidden' });
  assert.equal(await mobile.evaluate(() => document.querySelector('main')?.inert), false);
  // Um link do menu leva à seção e fecha o menu.
  await toggle.click();
  await mobile.locator('#menu.is-open').waitFor();
  await mobile.locator('#menu a[href="#duvidas"]').click();
  await mobile.locator('#menu').waitFor({ state: 'hidden' });
  await mobile.waitForTimeout(800);
  assert.ok((await mobile.evaluate(() => scrollY)) > 1000, 'o link do menu não rolou até a seção');
  await mobile.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
  await scrollThrough(mobile);
  await mobile.locator('[data-replay]:not([hidden])').waitFor({ timeout: 20000 });
  assert.equal(await mobile.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await mobile.evaluate(() => scrollTo(0, 0));
  await mobile.waitForTimeout(300);
  await mobile.screenshot({ path: path.join(shots, 'mobile-full.png'), fullPage: true });
  await axe(mobile, 'celular');

  // ---- Páginas internas ----
  const { page: privacy, response: privacyResponse } = await open(desktop, '/privacidade', 'privacidade');
  assert.equal(privacyResponse.status(), 200);
  assert.equal(await privacy.locator('.nav-links a[aria-current="page"]').innerText(), 'Privacidade');
  await privacy.screenshot({ path: path.join(shots, 'privacidade.png'), fullPage: true });
  await axe(privacy, 'privacidade');

  const { page: missing, response: missingResponse } = await open(desktop, '/nao-existe', '404', {
    notFound: true,
  });
  if (!process.env.SITE_BASE_URL) assert.equal(missingResponse.status(), 404);
  assert.equal(await missing.locator('h1').innerText(), 'Esta página não existe');
  assert.equal(await missing.locator('[data-path]').innerText(), '/nao-existe');
  await missing.screenshot({ path: path.join(shots, '404.png') });
  await axe(missing, '404');

  // ---- Instaladores: texto puro em UTF-8, legíveis no navegador ----
  for (const script of ['install.ps1', 'install.sh']) {
    const res = await fetch(new URL(script, base));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');
  }
  summary.installers = 'text/plain; charset=utf-8';
} finally {
  await browser.close();
  server?.close();
}

summary.screenshots = shots;
summary.problems = problems;
console.log(JSON.stringify(summary, null, 2));
if (problems.length) process.exit(1);
