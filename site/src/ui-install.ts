/** Caixas de instalação: abas por sistema, comando com a origem certa e botão de copiar. */
import { detectOs, installCommands, installOrigin } from './install.ts';
import type { InstallCommands, Os } from './install.ts';

const RESET_MS = 2000;
const timers = new WeakMap<HTMLButtonElement, number>();

function say(status: HTMLElement | null, message: string, quiet: boolean): void {
  if (!status) return;
  status.classList.toggle('is-quiet', quiet);
  // Limpar antes faz o leitor de tela anunciar de novo uma mensagem repetida.
  status.textContent = '';
  requestAnimationFrame(() => {
    status.textContent = message;
  });
}

function selectText(el: HTMLElement): void {
  const range = document.createRange();
  range.selectNodeContents(el);
  const selection = getSelection();
  selection?.removeAllRanges();
  selection?.addRange(range);
}

function showCopied(button: HTMLButtonElement): void {
  const label = button.querySelector<HTMLElement>('[data-copy-label]');
  const icon = button.querySelector('use');
  button.classList.add('is-copied');
  if (label) label.textContent = 'Copiado';
  icon?.setAttribute('href', '#i-check');
  clearTimeout(timers.get(button));
  timers.set(
    button,
    window.setTimeout(() => {
      button.classList.remove('is-copied');
      if (label) label.textContent = 'Copiar';
      icon?.setAttribute('href', '#i-copy');
    }, RESET_MS),
  );
}

async function copy(button: HTMLButtonElement, box: HTMLElement): Promise<void> {
  const code = box.querySelector<HTMLElement>(`[data-command="${button.dataset.copy}"]`);
  const status = box.querySelector<HTMLElement>('[data-copy-status]');
  if (!code) return;
  const text = (code.textContent ?? '').trim();
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Área de transferência indisponível');
    await navigator.clipboard.writeText(text);
    showCopied(button);
    say(status, 'Comando copiado. Cole no terminal e aperte Enter.', true);
  } catch {
    selectText(code);
    say(
      status,
      'Não deu para copiar automaticamente. O comando ficou selecionado: copie com Ctrl+C.',
      false,
    );
  }
}

function applyCommands(commands: InstallCommands): void {
  for (const el of document.querySelectorAll<HTMLElement>('[data-command]')) {
    const key = el.dataset.command;
    if (key && Object.hasOwn(commands, key)) el.textContent = commands[key as keyof InstallCommands];
  }
}

export function setupInstall(): void {
  const boxes = [...document.querySelectorAll<HTMLElement>('[data-install]')];
  applyCommands(installCommands(installOrigin(location)));
  if (!boxes.length) return;

  const select = (os: Os, focus?: HTMLButtonElement): void => {
    for (const box of boxes) {
      for (const tab of box.querySelectorAll<HTMLButtonElement>('[role="tab"]')) {
        const on = tab.dataset.os === os;
        tab.setAttribute('aria-selected', String(on));
        tab.tabIndex = on ? 0 : -1;
      }
      for (const panel of box.querySelectorAll<HTMLElement>('[data-panel]')) {
        panel.hidden = panel.dataset.panel !== os;
      }
      for (const note of box.querySelectorAll<HTMLElement>('[data-note]')) {
        note.hidden = note.dataset.note !== os;
      }
      const status = box.querySelector<HTMLElement>('[data-copy-status]');
      if (status && !status.classList.contains('is-quiet')) status.textContent = '';
    }
    focus?.focus();
  };

  select(detectOs(navigator));

  for (const box of boxes) {
    const tabs = [...box.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => select(tab.dataset.os as Os));
      tab.addEventListener('keydown', (event) => {
        const moves: Record<string, number> = {
          ArrowRight: index + 1,
          ArrowLeft: index - 1,
          Home: 0,
          End: tabs.length - 1,
        };
        const next = moves[event.key];
        if (next === undefined) return;
        event.preventDefault();
        const target = tabs[(next + tabs.length) % tabs.length];
        select(target.dataset.os as Os, target);
      });
    });
    for (const button of box.querySelectorAll<HTMLButtonElement>('[data-copy]')) {
      button.addEventListener('click', () => void copy(button, box));
    }
  }
}
