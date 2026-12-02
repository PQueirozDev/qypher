import { useLayoutEffect, useRef } from 'react';
import {
  ClockCounterClockwise,
  Code,
  Command,
  FileText,
  Flask,
  GearSix,
  Info,
  MagnifyingGlass,
  Pulse,
  ShieldWarning,
  SquaresFour,
  Target,
  Terminal,
  TerminalWindow,
  Wrench,
} from '@phosphor-icons/react';
import type { Icon } from '@phosphor-icons/react';

const ICONS: Record<string, Icon> = {
  terminal: Terminal,
  home: MagnifyingGlass,
  source: Code,
  findings: ShieldWarning,
  history: ClockCounterClockwise,
  lab: Flask,
  dashboard: SquaresFour,
  new: Pulse,
  reports: FileText,
  projects: Target,
  tools: Wrench,
  settings: GearSix,
  about: Info,
};

type NavItem = { id: string; label: string; accessible?: string };

// Sidebar compacta do Workspace 2.0: navegação à esquerda com ícones.
export function Sidebar({
  primary,
  more,
  page,
  navigate,
  onPalette,
  onToggleTerminal,
  terminalOpen,
}: {
  primary: NavItem[];
  more: NavItem[];
  page: string;
  navigate: (id: string) => void;
  onPalette: () => void;
  onToggleTerminal: () => void;
  terminalOpen: boolean;
}) {
  const nav = useRef<HTMLElement>(null);
  // Pílula do item ativo: posicionada por variáveis CSS e animada entre os itens.
  useLayoutEffect(() => {
    const root = nav.current;
    if (!root) return;
    const place = () => {
      const active = root.querySelector<HTMLElement>('.sb-item.active');
      root.style.setProperty('--sb-y', `${active?.offsetTop ?? 0}px`);
      root.style.setProperty('--sb-h', `${active?.offsetHeight ?? 0}px`);
      root.dataset.indicator = active ? 'on' : 'off';
    };
    place();
    const observer = new ResizeObserver(place);
    observer.observe(root);
    return () => observer.disconnect();
  }, [page]);
  const renderItem = (nav: NavItem) => {
    const NavIcon = ICONS[nav.id] ?? Pulse;
    const active = page === nav.id;
    return (
      <button
        key={nav.id}
        className={`sb-item ${active ? 'active' : ''}`}
        aria-label={nav.accessible ?? nav.label}
        aria-current={active ? 'page' : undefined}
        onClick={() => navigate(nav.id)}
      >
        <NavIcon size={16} />
        <span>{nav.label}</span>
      </button>
    );
  };
  return (
    <aside className="sidebar" aria-label="Navegação do workspace">
      <nav className="sb-nav" ref={nav}>
        <span className="sb-indicator" aria-hidden="true" />
        <div className="sb-group">{primary.map(renderItem)}</div>
        <div className="sb-sep" />
        <div className="sb-group">{more.map(renderItem)}</div>
      </nav>
      <div className="sb-foot">
        <button className="sb-item" aria-label="Abrir paleta de comandos" onClick={onPalette}>
          <Command size={16} />
          <span>Comandos</span>
          <kbd>Ctrl+K</kbd>
        </button>
        <button
          className={`sb-item ${terminalOpen ? 'active' : ''}`}
          aria-label="Alternar terminal global"
          aria-pressed={terminalOpen}
          onClick={onToggleTerminal}
        >
          <TerminalWindow size={16} />
          <span>Terminal</span>
          <kbd>Ctrl+J</kbd>
        </button>
      </div>
    </aside>
  );
}
