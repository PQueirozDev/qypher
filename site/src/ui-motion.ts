/** Revelação das seções ao rolar e a frase de destaque que acende palavra por palavra. */
import { litWords } from './tagline.ts';

const STAGGER_MS = 60;
const MAX_STAGGER_MS = 240;

export function setupReveal(): void {
  const items = document.querySelectorAll<HTMLElement>('.reveal');
  const observer = new IntersectionObserver(
    (entries) => {
      let order = 0;
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const el = entry.target as HTMLElement;
        // Cartões que entram juntos chegam em sequência, sem passar de 240 ms no total.
        el.style.transitionDelay = `${Math.min(order * STAGGER_MS, MAX_STAGGER_MS)}ms`;
        order += 1;
        el.classList.add('is-visible');
        observer.unobserve(el);
        el.addEventListener(
          'transitionend',
          () => {
            el.style.transitionDelay = '';
          },
          { once: true },
        );
      }
    },
    { rootMargin: '0px 0px -10% 0px', threshold: 0.1 },
  );
  for (const item of items) observer.observe(item);
}

/** Troca os nós de texto por um <span class="word"> por palavra, mantendo as quebras de linha. */
function splitWords(el: HTMLElement): HTMLElement[] {
  const words: HTMLElement[] = [];
  for (const node of [...el.childNodes]) {
    if (node.nodeType !== Node.TEXT_NODE) continue;
    const fragment = document.createDocumentFragment();
    for (const part of (node.textContent ?? '').split(/(\s+)/)) {
      if (!part) continue;
      if (/^\s+$/.test(part)) {
        fragment.append(part);
        continue;
      }
      const span = document.createElement('span');
      span.className = 'word';
      span.textContent = part;
      fragment.append(span);
      words.push(span);
    }
    node.replaceWith(fragment);
  }
  return words;
}

export function setupTagline(reduced: boolean): void {
  const el = document.querySelector<HTMLElement>('[data-tagline]');
  if (!el) return;
  const words = splitWords(el);
  if (reduced) {
    for (const word of words) word.classList.add('is-lit');
    return;
  }
  let lit = 0;
  let frame = 0;
  const update = (): void => {
    frame = 0;
    const box = el.getBoundingClientRect();
    const next = litWords({ top: box.top, height: box.height }, innerHeight, words.length);
    // Cada palavra acende uma vez: voltar a rolagem não apaga o que já foi lido.
    for (let i = lit; i < next; i += 1) words[i].classList.add('is-lit');
    lit = Math.max(lit, next);
    if (lit >= words.length) stop();
  };
  const onScroll = (): void => {
    if (!frame) frame = requestAnimationFrame(update);
  };
  const start = (): void => {
    addEventListener('scroll', onScroll, { passive: true });
    addEventListener('resize', onScroll, { passive: true });
    update();
  };
  const stop = (): void => {
    removeEventListener('scroll', onScroll);
    removeEventListener('resize', onScroll);
    observer.disconnect();
  };
  const observer = new IntersectionObserver(([entry]) => {
    if (entry.isIntersecting) start();
    else {
      removeEventListener('scroll', onScroll);
      removeEventListener('resize', onScroll);
    }
  });
  observer.observe(el);
}
