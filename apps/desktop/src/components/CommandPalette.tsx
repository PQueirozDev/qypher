import { useEffect, useRef, useState } from 'react';
import { ArrowElbowDownLeft, Command, MagnifyingGlass, X } from '@phosphor-icons/react';

export type PaletteAction = {
  id: string;
  label: string;
  hint?: string;
  keywords?: string;
  run: () => void;
};

export function CommandPalette({
  close,
  actions,
  dynamic,
}: {
  close: () => void;
  actions: PaletteAction[];
  dynamic?: (query: string) => PaletteAction[];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState(0);
  const needle = query.trim().toLowerCase();
  const base = actions.filter((a) =>
    `${a.label} ${a.keywords ?? ''}`.toLowerCase().includes(needle),
  );
  const items = [...(dynamic ? dynamic(query) : []), ...base];
  const active = Math.min(selected, Math.max(0, items.length - 1));
  useEffect(() => {
    const element = dialog.current;
    // Devolve o foco a quem abriu a paleta ao fechar (antes caía no <body>).
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    element?.showModal();
    // showModal() foca o primeiro botão; a busca é o ponto de partida.
    search.current?.focus();
    return () => {
      if (element?.open) element.close();
      if (opener?.isConnected) opener.focus();
    };
  }, []);
  // A lista tem altura máxima: o item escolhido pelo teclado precisa ficar visível.
  useEffect(() => {
    list.current
      ?.querySelector<HTMLElement>(`#palette-item-${active}`)
      ?.scrollIntoView({ block: 'nearest' });
  }, [active]);
  function run(action: PaletteAction) {
    action.run();
    close();
  }
  return (
    <dialog
      ref={dialog}
      className="command-palette"
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      aria-labelledby="palette-title"
    >
      <h2 id="palette-title">
        <Command size={15} />
        Comandos
        <button className="icon-button" aria-label="Fechar paleta" onClick={close}>
          <X size={15} />
        </button>
      </h2>
      <div className="palette-search">
        <MagnifyingGlass size={16} />
        <input
          ref={search}
          autoFocus
          aria-label="Pesquisar comando"
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          aria-autocomplete="list"
          aria-activedescendant={items.length ? `palette-item-${active}` : undefined}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setSelected(0);
          }}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') {
              e.preventDefault();
              setSelected((i) => Math.min(i + 1, items.length - 1));
            }
            if (e.key === 'ArrowUp') {
              e.preventDefault();
              setSelected((i) => Math.max(0, i - 1));
            }
            if (e.key === 'Enter' && items[active]) {
              e.preventDefault();
              run(items[active]);
            }
          }}
          placeholder="Navegar, analisar, abrir terminal…"
        />
      </div>
      <div className="palette-list" id="palette-list" role="listbox" ref={list}>
        {items.map((action, i) => (
          <button
            key={action.id}
            id={`palette-item-${i}`}
            role="option"
            aria-selected={active === i}
            tabIndex={-1}
            className={active === i ? 'selected' : ''}
            onMouseEnter={() => setSelected(i)}
            onClick={() => run(action)}
          >
            <span>{action.label}</span>
            {action.hint && <kbd>{action.hint}</kbd>}
          </button>
        ))}
        {!items.length && <p>Nenhuma ação corresponde à busca.</p>}
      </div>
      <div className="palette-footer">
        <span>↑ ↓ navegar</span>
        <span>
          <ArrowElbowDownLeft size={12} /> executar
        </span>
        <span>ESC fechar</span>
      </div>
    </dialog>
  );
}
