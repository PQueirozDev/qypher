// Lógica pura do site (sem DOM), importada direto dos .ts pelo Node 24.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { PROGRESS_MS, TOTAL_REQUESTS, keyDelay, plural, progressAt } from '../src/demo.ts';
import { CANONICAL_ORIGIN, detectOs, installCommands, installOrigin } from '../src/install.ts';
import { litWords } from '../src/tagline.ts';

test('install commands use the page origin only over HTTPS', () => {
  assert.equal(installOrigin({ protocol: 'https:', origin: 'https://qypher.dev' }), 'https://qypher.dev');
  assert.equal(installOrigin({ protocol: 'http:', origin: 'http://127.0.0.1:4173' }), CANONICAL_ORIGIN);
  assert.equal(installOrigin({ protocol: 'file:', origin: 'null' }), CANONICAL_ORIGIN);
  // Origem com caminho ou lixo não vira comando.
  assert.equal(installOrigin({ protocol: 'https:', origin: 'https://a.dev/x' }), CANONICAL_ORIGIN);
  assert.equal(installOrigin({ protocol: 'https:', origin: 'https://a.dev | iex' }), CANONICAL_ORIGIN);

  const commands = installCommands('https://qypher.dev/');
  assert.equal(commands.windows, 'irm https://qypher.dev/install.ps1 | iex');
  assert.equal(commands.unix, 'curl -fsSL https://qypher.dev/install.sh | sh');
  assert.equal(
    commands.cmd,
    'powershell -ExecutionPolicy ByPass -c "irm https://qypher.dev/install.ps1 | iex"',
  );
  assert.equal(
    commands.uninstall,
    '& ([scriptblock]::Create((irm https://qypher.dev/install.ps1))) -Uninstall',
  );
});

test('the HTML ships the canonical commands for visitors without JavaScript', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const canonical = installCommands(CANONICAL_ORIGIN);
  for (const command of [canonical.windows, canonical.cmd, canonical.unix]) {
    assert.ok(html.includes(command), `faltou no HTML: ${command}`);
  }
  assert.ok(html.includes(canonical.uninstall.replace('&', '&amp;')));
});

test('the visitor system picks the right tab', () => {
  const win = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36';
  const mac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15';
  const linux = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36';
  const android = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0 Mobile';
  assert.equal(detectOs({ userAgent: win, platform: 'Win32' }), 'windows');
  assert.equal(detectOs({ userAgent: mac, platform: 'MacIntel' }), 'unix');
  assert.equal(detectOs({ userAgent: linux, platform: 'Linux x86_64' }), 'unix');
  assert.equal(detectOs({ userAgentData: { platform: 'macOS' } }), 'unix');
  assert.equal(detectOs({ userAgentData: { platform: 'Chrome OS' }, userAgent: 'CrOS' }), 'unix');
  assert.equal(detectOs({ userAgent: android, platform: 'Linux armv81' }), 'windows');
  assert.equal(detectOs({}), 'windows');
});

test('the scan progress runs from zero to the final summary', () => {
  const first = progressAt(0);
  assert.equal(first.done, 0);
  assert.equal(first.findings, 0);
  assert.equal(first.barOn + first.barOff, 16);

  const last = progressAt(PROGRESS_MS);
  assert.equal(last.done, TOTAL_REQUESTS);
  assert.equal(last.findings, 5, 'o resumo final da demo tem 5 achados');
  assert.equal(last.barOn, 16);

  let previous = -1;
  for (let ms = 0; ms <= PROGRESS_MS + 500; ms += 90) {
    const frame = progressAt(ms);
    assert.ok(frame.done >= previous, 'o contador nunca volta');
    assert.ok(frame.done <= TOTAL_REQUESTS);
    previous = frame.done;
  }
  assert.equal(plural(1, 'achado', 'achados'), '1 achado');
  assert.equal(plural(0, 'achado', 'achados'), '0 achados');
  assert.ok([0, 1, 2, 3, 4, 5, 6, 7].every((i) => keyDelay(i, 100) >= 70 && keyDelay(i, 100) <= 135));
});

test('the tagline lights one word at a time while it crosses the screen', () => {
  const vh = 1000;
  const words = 10;
  assert.equal(litWords({ top: 900, height: 200 }, vh, words), 0, 'abaixo da linha de início');
  assert.equal(litWords({ top: 200, height: 200 }, vh, words), words, 'já passou da linha final');
  let previous = 0;
  for (let top = 900; top >= 200; top -= 10) {
    const lit = litWords({ top, height: 200 }, vh, words);
    assert.ok(lit >= previous && lit - previous <= 1, 'acende em ordem, sem pular palavras');
    previous = lit;
  }
});
