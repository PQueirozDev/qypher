/**
 * Demo do terminal: digita `qypher`, mostra as boas-vindas, digita o endereço, roda o progresso
 * e imprime o resultado linha a linha. O HTML já traz o estado final, que é o que aparece sem
 * JavaScript ou com movimento reduzido.
 */
import { PROGRESS_MS, keyDelay, plural, progressAt } from './demo.ts';
import type { ProgressFrame } from './demo.ts';

const TICK_MS = 90;

function wait(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }
    const id = window.setTimeout(resolve, ms);
    signal.addEventListener(
      'abort',
      () => {
        clearTimeout(id);
        reject(signal.reason);
      },
      { once: true },
    );
  });
}

function progressLine(frame: ProgressFrame): string {
  return (
    `<span class="t-accent t-strong">${frame.spinner} ${frame.verb}… </span>` +
    `<span class="t-accent">${'█'.repeat(frame.barOn)}</span>` +
    `<span class="t-frame">${'░'.repeat(frame.barOff)}</span>` +
    ` ${frame.done}/${frame.total} req • ${plural(frame.findings, 'achado', 'achados')} • ${frame.elapsed}s` +
    `<span class="t-muted"> • ${frame.last}</span>`
  );
}

export function setupTerminal(reduced: boolean): void {
  const figure = document.querySelector<HTMLElement>('[data-terminal]');
  const screen = figure?.querySelector<HTMLElement>('[data-screen]');
  const replay = figure?.querySelector<HTMLButtonElement>('[data-replay]');
  const result = screen?.querySelector<HTMLElement>('[data-result]');
  if (!figure || !screen || !replay || !result || reduced) return;

  const units = [...screen.children] as HTMLElement[];
  const typing = units.filter((unit) => unit.hasAttribute('data-typing'));
  const typed = new Map<HTMLElement, string>();
  for (const unit of typing) {
    const target = unit.querySelector<HTMLElement>('[data-typed]');
    if (target) typed.set(target, target.textContent ?? '');
  }
  const finalResult = result.innerHTML;
  const changing = [...typing, result];
  let controller: AbortController | null = null;

  const caret = document.createElement('span');
  caret.className = 'caret';

  /** Volta ao começo: só o prompt do PowerShell à vista, sem nada mudar de altura depois. */
  const reset = (): void => {
    caret.remove();
    result.classList.remove('t-progress');
    result.innerHTML = finalResult;
    for (const [target, text] of typed) target.textContent = text;
    for (const unit of changing) unit.style.minHeight = '';
    for (const unit of changing) unit.style.minHeight = `${unit.getBoundingClientRect().height}px`;
    for (const [target] of typed) target.textContent = '';
    units.forEach((unit, index) => unit.classList.toggle('is-pending', index > 0));
  };

  const type = async (unit: HTMLElement, base: number, signal: AbortSignal): Promise<void> => {
    const target = unit.querySelector<HTMLElement>('[data-typed]');
    if (!target) return;
    const text = typed.get(target) ?? '';
    unit.classList.remove('is-pending');
    target.after(caret);
    await wait(420, signal);
    for (let i = 0; i < text.length; i += 1) {
      target.textContent = text.slice(0, i + 1);
      await wait(keyDelay(i, base), signal);
    }
  };

  const scan = async (signal: AbortSignal): Promise<void> => {
    result.classList.add('t-progress');
    result.classList.remove('is-pending');
    const started = performance.now();
    for (;;) {
      const elapsed = performance.now() - started;
      result.innerHTML = progressLine(progressAt(elapsed));
      if (elapsed >= PROGRESS_MS) break;
      await wait(TICK_MS, signal);
    }
    await wait(240, signal);
    result.classList.remove('t-progress');
    result.innerHTML = finalResult;
  };

  const run = async (): Promise<void> => {
    controller?.abort();
    controller = new AbortController();
    const { signal } = controller;
    reset();
    try {
      await type(units[0], 95, signal);
      await wait(360, signal);
      caret.remove();
      const input = typing[1];
      const before = units.slice(1, units.indexOf(input));
      for (const unit of before) {
        unit.classList.remove('is-pending');
        await wait(110, signal);
      }
      await type(input, 46, signal);
      await wait(340, signal);
      caret.remove();
      await scan(signal);
      for (const unit of units.slice(units.indexOf(result) + 1)) {
        unit.classList.remove('is-pending');
        await wait(55, signal);
      }
      for (const unit of changing) unit.style.minHeight = '';
      replay.hidden = false;
    } catch {
      // Interrompida por um novo "Repetir": a próxima execução recomeça do zero.
    }
  };

  replay.addEventListener('click', () => void run());

  reset();
  const observer = new IntersectionObserver(
    ([entry]) => {
      if (!entry.isIntersecting) return;
      observer.disconnect();
      void run();
    },
    { threshold: 0.15 },
  );
  observer.observe(figure);
}
