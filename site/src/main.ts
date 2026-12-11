/** Entrada do site: liga instalação, navegação, revelações e a demo do terminal. */
import { setupInstall } from './ui-install.ts';
import { setupReveal, setupTagline } from './ui-motion.ts';
import { setupMenu, setupScrollSpy } from './ui-nav.ts';
import { setupTerminal } from './ui-terminal.ts';

const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const observers = 'IntersectionObserver' in window;

// Sem observadores, nada fica escondido à espera de uma revelação que não viria.
if (observers) document.documentElement.classList.add('is-ready');

setupInstall();
setupMenu(reduced);

// Na página 404, o terminal mostra o caminho que o visitante tentou abrir (só como texto).
const path = document.querySelector<HTMLElement>('[data-path]');
if (path) {
  let shown = location.pathname;
  try {
    shown = decodeURI(shown);
  } catch {
    // Endereço com escape inválido: mostra como veio.
  }
  path.textContent = shown.slice(0, 60) || '/';
}

if (observers) {
  setupScrollSpy();
  setupReveal();
  setupTagline(reduced);
  setupTerminal(reduced);
}
