/** Navegação: menu de tela cheia no celular e destaque da seção atual. */

export function setupMenu(reduced: boolean): void {
  const toggle = document.querySelector<HTMLButtonElement>('[data-menu-toggle]');
  const menu = document.querySelector<HTMLElement>('[data-menu]');
  if (!toggle || !menu) return;
  const label = toggle.querySelector<HTMLElement>('[data-menu-label]');
  const outside = [...document.querySelectorAll<HTMLElement>('main, footer')];
  let hideTimer = 0;

  const isOpen = (): boolean => toggle.getAttribute('aria-expanded') === 'true';

  const open = (): void => {
    clearTimeout(hideTimer);
    menu.hidden = false;
    // Força o layout antes da classe, para a transição de entrada acontecer.
    void menu.offsetHeight;
    menu.classList.add('is-open');
    toggle.setAttribute('aria-expanded', 'true');
    if (label) label.textContent = 'Fechar o menu';
    document.body.classList.add('menu-open');
    for (const el of outside) el.inert = true;
    menu.querySelector<HTMLElement>('a')?.focus({ preventScroll: true });
  };

  const close = (returnFocus: boolean): void => {
    if (!isOpen()) return;
    menu.classList.remove('is-open');
    toggle.setAttribute('aria-expanded', 'false');
    if (label) label.textContent = 'Abrir o menu';
    document.body.classList.remove('menu-open');
    for (const el of outside) el.inert = false;
    hideTimer = window.setTimeout(() => {
      menu.hidden = true;
    }, reduced ? 0 : 300);
    if (returnFocus) toggle.focus();
  };

  toggle.addEventListener('click', () => (isOpen() ? close(true) : open()));
  // Qualquer link interno (do menu ou da barra) leva a uma seção: o menu sai da frente.
  document.addEventListener('click', (event) => {
    const link = (event.target as Element | null)?.closest('a');
    if (link && isOpen()) close(false);
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && isOpen()) close(true);
  });
  matchMedia('(min-width: 861px)').addEventListener('change', (event) => {
    if (event.matches) close(false);
  });
}

export function setupScrollSpy(): void {
  const links = [...document.querySelectorAll<HTMLAnchorElement>('a[data-spy]')];
  const sections = links
    .map((link) => (link.hash ? document.getElementById(link.hash.slice(1)) : null))
    .filter((section): section is HTMLElement => section !== null);
  if (!sections.length) return;
  const visible = new Set<Element>();
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target);
        else visible.delete(entry.target);
      }
      const current = sections.filter((section) => visible.has(section)).at(-1);
      for (const link of links) {
        if (current && link.hash === `#${current.id}`) link.setAttribute('aria-current', 'true');
        else link.removeAttribute('aria-current');
      }
    },
    { rootMargin: '-40% 0px -55% 0px' },
  );
  for (const section of sections) observer.observe(section);
}
