import { motionReduced } from '../appearance';
import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { CaretDown, CaretUp, Trash } from '@phosphor-icons/react';
import { PixelLogo, PixelMark } from './PixelLogo';
import { api, native } from '../api';
import { sanitizeTechnicalText } from '../aiPrompt';
import { usableScore } from '../assessment';
import { severityLabel, severityOrder, type Severity } from '../types';
import type { Workspace } from '../useWorkspace';
import { APP_VERSION } from '../startup';
import {
  buildScanConfig,
  isPrivateHost,
  projectForScope,
  scopeLabel,
  scopePrefix,
} from '../scanPresets';
import {
  COMMANDS,
  resolveCommand,
  parseScanArgs,
  completions,
  type ScanArgs,
} from '../terminalCommands';
import { normalizeTarget } from './Home';

/** Linha do terminal: texto simples, trechos coloridos (`parts`) ou o banner em pixel art. */
type Line = {
  text: string;
  cls?: string;
  pre?: boolean;
  parts?: { text: string; cls?: string }[];
  kind?: 'banner';
};
const PROMPT = 'qypher@local:~$';
const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const severityClass: Record<Severity, string> = {
  high: 't-bad',
  medium: 't-warn',
  low: 't-low',
  info: 't-info',
  unrated: 't-muted',
};
/** Eventos do motor que só repetem o que a linha de progresso já mostra. */
const QUIET_EVENTS = new Set(['http.request', 'scan.created']);
/** Caminho do achado (sem origem), para a coluna da tabela. */
function findingPath(location: string): string {
  try {
    return new URL(location).pathname;
  } catch {
    return location;
  }
}

const reduceMotion = () => motionReduced();

export function TerminalMode({
  workspace: w,
  locked,
  navigate,
  unlock,
  lock,
  variant = 'full',
  collapsed = false,
  onToggle,
}: {
  workspace: Workspace;
  locked: boolean;
  navigate: (id: string) => void;
  unlock: () => void;
  lock: () => void;
  variant?: 'full' | 'dock';
  collapsed?: boolean;
  onToggle?: () => void;
}) {
  const isDock = variant === 'dock';
  const [lines, setLines] = useState<Line[]>([]);
  const [input, setInput] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [histIndex, setHistIndex] = useState(-1);
  const [pending, setPending] = useState<{ target: URL; args: ScanArgs } | null>(null);
  const [scanId, setScanId] = useState('');
  const [spin, setSpin] = useState(0);
  const [clock, setClock] = useState('');
  const seenLogs = useRef(0);
  const bodyRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const scan = scanId ? w.scans.find((s) => s.id === scanId) : undefined;

  function push(...entries: Line[]) {
    setLines((old) => [...old.slice(-500), ...entries]);
  }

  // Sequência de inicialização (apresentação da interface, não verificações do motor).
  useEffect(() => {
    // Sem guarda de execução única: no StrictMode o efeito roda duas vezes e a limpeza do
    // primeiro cancelava o intervalo, deixando a abertura em branco. Cada tique escreve a
    // sequência até o ponto atual, então repetir o efeito não duplica linhas.
    const hint = isDock
      ? "mesmo motor da tela cheia · digite 'ajuda' · 'lock' abre em tela cheia"
      : "digite 'ajuda' para ver os comandos · 'unlock' para abrir o workspace";
    const seq: Line[] = [
      ...(isDock ? [] : [{ text: '', kind: 'banner' as const }, { text: '' }]),
      {
        text: '',
        parts: [
          { text: `QYPHER v${APP_VERSION}`, cls: 't-accent' },
          { text: ' · local-first · sem telemetria', cls: 't-dim' },
        ],
      },
      { text: hint, cls: 't-muted' },
      { text: '' },
    ];
    if (reduceMotion()) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setLines(seq);
      return;
    }
    let i = 0;
    const id = setInterval(() => {
      if (i >= seq.length) {
        clearInterval(id);
        return;
      }
      i++;
      setLines(seq.slice(0, i));
    }, 85);
    return () => clearInterval(id);
  }, [isDock]);

  useEffect(() => {
    bodyRef.current?.scrollTo(0, bodyRef.current.scrollHeight);
  }, [lines]);

  // Relógio ao vivo do HUD (informação, não animação decorativa).
  useEffect(() => {
    const tick = () => setClock(new Date().toLocaleTimeString('pt-BR'));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  // No dock, foca o input ao expandir (sem roubar foco ao montar recolhido).
  useEffect(() => {
    if (isDock && !collapsed) inputRef.current?.focus();
  }, [isDock, collapsed]);

  const running = scan?.status === 'running';
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => setSpin((s) => s + 1), 90);
    return () => clearInterval(timer);
  }, [running]);

  function finishScan() {
    if (!scan) return;
    const id = scanId;
    setScanId('');
    const score = usableScore(scan);
    const findings = [...scan.findings].sort(
      (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity),
    );
    push({ text: '' });
    if (scan.error) push({ text: `  ! ${sanitizeTechnicalText(scan.error)}`, cls: 't-warn' });
    if (scan.blockedRedirect)
      push({
        text: `  ! redirecionamento não seguido: ${sanitizeTechnicalText(scan.blockedRedirect.reason)}`,
        cls: 't-warn',
      });
    // Resumo da execução: requisições e duração, como no fim da barra de progresso.
    const seconds = scan.finishedAt && Date.parse(scan.finishedAt) - Date.parse(scan.startedAt);
    push({
      text: '',
      parts: [
        {
          text: `  ${scan.status === 'completed' ? '✓' : '!'} `,
          cls: scan.status === 'completed' ? 't-ok' : 't-warn',
        },
        {
          text: `${String(scan.requestCount).padStart(3)}/${scan.config.maxRequests} requisições  `,
        },
        { text: '█'.repeat(30), cls: 't-accent' },
        {
          text: seconds ? `  ${(seconds / 1000).toFixed(1).replace('.', ',')} s` : '',
          cls: 't-dim',
        },
      ],
    });
    const header = findings.length
      ? `${findings.length} ${findings.length === 1 ? 'achado' : 'achados'}`
      : 'nenhum achado';
    push({
      text: '',
      parts: [
        { text: '  ┌─ ', cls: 't-muted' },
        { text: header, cls: 't-accent' },
        {
          text: ` ${'─'.repeat(Math.max(8, 52 - header.length))}  ${id.slice(0, 8)}`,
          cls: 't-muted',
        },
      ],
    });
    if (!findings.length) {
      push({
        text: '',
        parts: [
          { text: '  │ ', cls: 't-muted' },
          { text: 'nenhuma fraqueza nas verificações executadas.', cls: 't-ok' },
        ],
      });
    }
    findings.slice(0, 40).forEach((f) => {
      push({
        text: '',
        parts: [
          { text: '  │ ', cls: 't-muted' },
          {
            text: severityLabel[f.severity].toUpperCase().padEnd(7),
            cls: `${severityClass[f.severity]} t-strong`,
          },
          { text: sanitizeTechnicalText(f.title).padEnd(42) },
          { text: findingPath(f.location), cls: 't-dim' },
        ],
      });
    });
    push({
      text: '',
      parts: [
        { text: '  └─ ', cls: 't-muted' },
        { text: 'índice de postura: ' },
        {
          text: score !== null ? `${scan.risk?.grade ?? ''} ` : '',
          cls:
            score === null
              ? ''
              : score >= 75
                ? 't-ok t-strong'
                : score >= 40
                  ? 't-warn t-strong'
                  : 't-bad t-strong',
        },
        { text: `${score ?? '—'}/100`, cls: 't-accent' },
      ],
    });
    push({
      text: "  'findings' abre os achados no workspace para evidências e correções.",
      cls: 't-muted',
    });
    push({ text: '' });
  }

  // Transmite os logs do motor enquanto a análise roda, como num terminal real.
  /* eslint-disable react-hooks/set-state-in-effect */
  useEffect(() => {
    if (!scan) return;
    const fresh = scan.logs.slice(seenLogs.current);
    if (fresh.length) {
      seenLogs.current = scan.logs.length;
      push(
        ...fresh
          .filter((l) => !QUIET_EVENTS.has(l.event))
          .map((l) => ({
            text: '',
            parts: [
              {
                text: l.level === 'info' ? '  ✓ ' : '  ! ',
                cls: l.level === 'warn' ? 't-warn' : l.level === 'error' ? 't-bad' : 't-ok',
              },
              {
                text: sanitizeTechnicalText(l.message),
                cls: l.level === 'warn' ? 't-warn' : l.level === 'error' ? 't-bad' : undefined,
              },
            ],
          })),
      );
    }
    if (scan.status !== 'running' && scanId) {
      finishScan();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scan?.logs.length, scan?.status]);
  /* eslint-enable react-hooks/set-state-in-effect */

  async function runScan(target: URL, args: ScanArgs) {
    const wholeSite = !args.pathOnly;
    const prefix = scopePrefix(target, wholeSite);
    let project = projectForScope(w.projects, target, prefix);
    if (!project) {
      const name = prefix === '/' ? target.hostname : `${target.hostname}${prefix}`;
      project = await api.createProject(
        name.slice(0, 80),
        `${target.origin}${prefix === '/' ? '/' : prefix}`,
      );
      await w.refresh();
    }
    // Mesma configuração da tela inicial: orçamento, escopo e consentimentos explícitos.
    const config = buildScanConfig({
      projectId: project.id,
      target,
      mode: args.deep ? 'deep' : 'quick',
      wholeSite,
      activeChecks: args.active,
      allowPrivate: args.local,
    });
    seenLogs.current = 0;
    push({
      text: `  [+] varredura ${args.deep ? 'profunda' : 'rápida'} de ${scopeLabel(target, wholeSite)}…`,
      cls: 't-accent',
    });
    const id = await api.startScan(config);
    setScanId(id);
    // A tela inicial acompanha a mesma análise ao abrir o workspace.
    w.setFocusScanId(id);
  }

  function openGui(page: string) {
    if (locked) {
      push({ text: '  [+] abrindo workspace…', cls: 't-ok' });
      unlock();
      setTimeout(() => navigate(page), reduceMotion() ? 0 : 80);
    } else {
      navigate(page);
    }
  }

  function doUnlock() {
    if (!locked) {
      push({ text: '  workspace já está aberto.', cls: 't-muted' });
      navigate('home');
      return;
    }
    push({ text: '  [+] preparando workspace…', cls: 't-ok' });
    push({ text: '  [+] restaurando navegação…', cls: 't-ok' });
    push({ text: '  ACCESS GRANTED', cls: 't-accent' });
    setTimeout(() => unlock(), reduceMotion() ? 0 : 600);
  }

  async function handle(raw: string) {
    const line = raw.trim();
    push({ text: `${PROMPT} ${raw}`, cls: 't-prompt-echo' });
    if (!line) return;

    // Confirmação de autorização pendente.
    if (pending) {
      const yes = /^(s|sim|y|yes)$/i.test(line);
      const { target, args } = pending;
      setPending(null);
      if (!yes) {
        push({ text: '  análise cancelada.', cls: 't-muted' });
        return;
      }
      try {
        await runScan(target, args);
      } catch (e) {
        push({ text: `  erro: ${String(e).replace(/^(TypeError|Error): /, '')}`, cls: 't-bad' });
      }
      return;
    }

    const [rawCmd, ...rest] = line.split(/\s+/);
    const cmd = resolveCommand(rawCmd);

    switch (cmd) {
      case 'help':
        push({ text: 'comandos disponíveis:', cls: 't-muted' });
        COMMANDS.forEach((c) =>
          push({ text: `  ${(c.name + ' ' + (c.args ?? '')).padEnd(26)} ${c.hint}` }),
        );
        push({ text: '' });
        break;
      case 'clear':
        setLines([]);
        break;
      case 'version':
        push({ text: `  QYPHER v${APP_VERSION}`, cls: 't-accent' }, { text: '' });
        break;
      case 'about':
        push(
          { text: '  QYPHER — análise de segurança local', cls: 't-accent' },
          { text: '  Encontra arquivos expostos, falhas de HTTP/TLS e segredos vazados' },
          { text: '  em sites autorizados e em código local. Rust + Tauri + React.' },
          { text: '  De VibeCoders para VibeCoders.', cls: 't-dim' },
          { text: '  github.com/PQueirozDev/qypher', cls: 't-info' },
          { text: '' },
        );
        break;
      case 'status':
        push(
          { text: '  QYPHER / STATUS', cls: 't-accent' },
          {
            text: `  motor      ${native && w.ready ? 'conectado' : 'desconectado — abra o app desktop'}`,
            cls: native && w.ready ? 't-ok' : 't-warn',
          },
          {
            text: `  análise    ${
              w.active
                ? `em execução (${w.active.requestCount}/${w.active.config.maxRequests} requisições)`
                : w.busy
                  ? 'em execução (código ou lab)'
                  : 'ociosa'
            }`,
          },
          { text: `  interface  ${locked ? 'terminal (bloqueada)' : 'workspace (desbloqueada)'}` },
          { text: `  análises   ${w.scans.length} no histórico local` },
          { text: `  versão     ${APP_VERSION} · local-first · sem telemetria`, cls: 't-dim' },
          { text: '' },
        );
        break;
      case 'unlock':
        doUnlock();
        break;
      case 'lock':
        if (locked) push({ text: '  já está no modo terminal.', cls: 't-muted' });
        else {
          push({ text: '  [+] recolhendo interface…', cls: 't-ok' });
          setTimeout(() => lock(), reduceMotion() ? 0 : 300);
        }
        break;
      case 'findings':
        openGui('findings');
        break;
      case 'code':
        openGui('source');
        break;
      case 'report':
        openGui('reports');
        break;
      case 'lab':
        openGui('lab');
        break;
      case 'settings':
        openGui('settings');
        break;
      case 'history': {
        if (!w.scans.length) {
          push({ text: '  nenhuma análise no histórico.', cls: 't-muted' });
        } else {
          push({ text: '  ID        STATUS      ALVO', cls: 't-muted' });
          w.scans.slice(0, 12).forEach((s) => {
            const name = w.projects.find((p) => p.id === s.config.projectId)?.name ?? s.config.url;
            push({
              text: `  ${s.id.slice(0, 8)}  ${s.status.padEnd(10)} ${sanitizeTechnicalText(name)}`,
            });
          });
          push({ text: "  'unlock' abre o histórico completo no workspace.", cls: 't-muted' });
        }
        push({ text: '' });
        break;
      }
      case 'cancel': {
        // Vale também para a análise iniciada pela interface gráfica.
        const target = running && scan ? scan : w.active;
        if (!target) {
          push({
            text: w.busy
              ? '  a execução ativa é de código ou lab: cancele pela tela correspondente.'
              : '  nenhuma análise ativa.',
            cls: 't-muted',
          });
          break;
        }
        try {
          await api.cancelScan(target.id);
          push({ text: '  cancelamento solicitado.', cls: 't-warn' });
        } catch (e) {
          push({
            text: `  não foi possível cancelar: ${String(e).replace(/^(TypeError|Error): /, '')}`,
            cls: 't-bad',
          });
        }
        break;
      }
      case 'scan': {
        if (!native || !w.ready) {
          push({
            text: '  motor desconectado. abra o aplicativo desktop para executar varreduras.',
            cls: 't-bad',
          });
          break;
        }
        if (w.busy) {
          push({ text: '  já existe uma execução em andamento.', cls: 't-warn' });
          break;
        }
        // Modo: --mode quick|deep, --deep/--profundo, --quick/--rapido. Consentimentos e
        // escopo: --ativo, --local e --caminho (nunca ligados sozinhos).
        const args = parseScanArgs(rest);
        if (!args.url) {
          push({
            text: '  uso: scan <url> [--deep] [--ativo] [--local] [--caminho]',
            cls: 't-muted',
          });
          break;
        }
        try {
          const target = normalizeTarget(args.url);
          if (isPrivateHost(target.hostname) && !args.local) {
            push(
              { text: `  ${target.host} é um endereço local ou de rede privada.`, cls: 't-warn' },
              { text: '  repita com --local para permitir esse acesso.', cls: 't-muted' },
            );
            break;
          }
          const active = args.deep && args.active;
          setPending({ target, args: { ...args, active } });
          push(
            { text: '  QYPHER / AUTORIZAÇÃO DO ALVO', cls: 't-accent' },
            { text: `  escopo: ${scopeLabel(target, !args.pathOnly)}` },
            { text: `  modo:   ${args.deep ? 'varredura profunda' : 'quick scan'}` },
            {
              text: `  testes ativos: ${active ? 'sim (CORS e métodos, não destrutivos)' : 'não'}`,
            },
            { text: `  rede local:    ${args.local ? 'permitida' : 'não'}` },
            ...(args.active && !args.deep
              ? [{ text: '  --ativo só vale com --deep; ignorado.', cls: 't-muted' }]
              : []),
            {
              text: '  Analise apenas sistemas seus ou que você tem autorização explícita para testar.',
              cls: 't-dim',
            },
            { text: '  confirmar autorização? [s/N]', cls: 't-warn' },
          );
        } catch (e) {
          push({ text: `  ${String(e).replace(/^(TypeError|Error): /, '')}`, cls: 't-bad' });
        }
        break;
      }
      default:
        push(
          { text: `  comando não encontrado: ${rawCmd}`, cls: 't-bad' },
          { text: "  digite 'ajuda' para a lista de comandos.", cls: 't-muted' },
        );
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    const value = input;
    setInput('');
    if (value.trim()) {
      setHistory((h) => [...h.slice(-80), value]);
      setHistIndex(-1);
    }
    void handle(value);
  }

  function onKey(e: React.KeyboardEvent) {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      const next = histIndex < 0 ? history.length - 1 : Math.max(0, histIndex - 1);
      if (history[next] !== undefined) {
        setHistIndex(next);
        setInput(history[next]);
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (histIndex < 0) return;
      const next = histIndex + 1;
      if (next >= history.length) {
        setHistIndex(-1);
        setInput('');
      } else {
        setHistIndex(next);
        setInput(history[next]);
      }
    } else if (e.key === 'Tab') {
      e.preventDefault();
      const cur = input.trimStart();
      if (!cur || cur.includes(' ')) return;
      const matches = completions(cur);
      if (matches.length === 1) {
        setInput(matches[0] + ' ');
      } else if (matches.length > 1) {
        push({ text: `${PROMPT} ${cur}`, cls: 't-prompt-echo' });
        push({ text: '  ' + matches.join('   '), cls: 't-muted' });
      }
    }
  }

  const engineOn = native && w.ready;
  // O relógio (1 s) e o spinner (90 ms) re-renderizam o terminal o tempo todo, inclusive
  // recolhido; memorizar as linhas evita reconstruir até 500 elementos a cada tique.
  const lineElements = useMemo(
    () =>
      lines.map((l, i) =>
        l.kind === 'banner' ? (
          // Pixel art da marca (emblema em Q com o prompt >_ e "qypher" em fonte de pixels).
          <div key={i} className="tui-banner">
            <PixelLogo className="tui-banner-logo" />
            <span className="tui-banner-tagline">De VibeCoders para VibeCoders.</span>
          </div>
        ) : (
          <div key={i} className={`tui-line ${l.cls ?? ''}`}>
            {l.pre ? (
              <pre>{l.text}</pre>
            ) : l.parts ? (
              l.parts.map((p, j) => (
                <span key={j} className={p.cls}>
                  {p.text}
                </span>
              ))
            ) : l.text.startsWith(`${PROMPT} `) ? (
              <>
                <span className="t-ps">{PROMPT}</span>
                {l.text.slice(PROMPT.length)}
              </>
            ) : (
              l.text
            )}
          </div>
        ),
      ),
    [lines],
  );
  // Linha viva da execução: requisições usadas e barra de progresso, como no CLI.
  const active = running ? scan : undefined;
  const progress = active
    ? Math.min(1, active.requestCount / Math.max(1, active.config.maxRequests))
    : 0;
  const filled = Math.round(progress * 30);
  const body = (
    <div className="tui-body" ref={bodyRef}>
      {lineElements}
      {active && (
        <div className="tui-line tui-progress" aria-live="off">
          <span className="t-accent">{`  ${SPIN[spin % SPIN.length]} `}</span>
          {`${String(active.requestCount).padStart(3)}/${active.config.maxRequests} requisições  `}
          <span className="t-accent">{'█'.repeat(filled)}</span>
          <span className="t-muted">{'░'.repeat(30 - filled)}</span>
        </div>
      )}
      <form className="tui-input" onSubmit={submit}>
        <span className="tui-ps">
          <span className="ps-user">qypher</span>
          <span className="ps-at">@local</span>
          <span className="ps-path">:~$</span>
        </span>
        <input
          ref={inputRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={onKey}
          spellCheck={false}
          autoComplete="off"
          autoFocus={!isDock}
          placeholder={running ? '' : "digite 'ajuda' e pressione enter"}
          aria-label="Terminal do Qypher"
        />
      </form>
    </div>
  );

  // Variante encaixada (terminal global retrátil, Ctrl+J) — mesmo motor, outra moldura.
  if (isDock) {
    return (
      <section
        className={`term-dock ${collapsed ? 'collapsed' : ''}`}
        aria-label="Terminal Qypher"
        onClick={() => !collapsed && inputRef.current?.focus()}
      >
        <div className="term-dock-bar">
          <button className="term-dock-tab" onClick={onToggle} aria-expanded={!collapsed}>
            <span className="tui-tag">[~/qypher]</span>
            <span className="term-dock-host">qypher@local</span>
            <span className={`hud-dot ${engineOn ? 'on' : ''}`} />
            <span className="term-dock-state">{engineOn ? 'local' : 'sem ipc'}</span>
          </button>
          {running && (
            <span className="term-dock-run">
              {SPIN[spin % SPIN.length]} {scan?.requestCount}/{scan?.config.maxRequests}
            </span>
          )}
          <span className="term-dock-spacer" />
          <span className="tui-brand" aria-hidden="true">
            <PixelMark className="tui-brand-mark" />
            QYPHER CLI
          </span>
          <span className="term-dock-clock">{clock}</span>
          <button
            className="icon-button"
            onClick={(e) => {
              e.stopPropagation();
              setLines([]);
            }}
            aria-label="Limpar terminal"
          >
            <Trash size={14} />
          </button>
          <button
            className="icon-button"
            onClick={onToggle}
            aria-label={collapsed ? 'Expandir terminal' : 'Recolher terminal'}
          >
            {collapsed ? <CaretUp size={15} /> : <CaretDown size={15} />}
          </button>
        </div>
        {!collapsed && body}
      </section>
    );
  }

  return (
    <div className="tui" onClick={() => inputRef.current?.focus()}>
      {/* Uma janela de terminal com barra de título, como o CLI do Qypher. */}
      <div className="tui-win">
        <div className="tui-titlebar">
          <span>
            <span className="tui-tag">[~/qypher]</span> qypher@local
          </span>
          <span className="tui-brand" aria-hidden="true">
            <PixelMark className="tui-brand-mark" />
            QYPHER CLI
          </span>
        </div>
        {body}
        <div className="tui-foot">
          <span>
            <span className={`hud-dot ${engineOn ? 'on' : ''}`} />
            {engineOn ? 'motor conectado' : 'motor desconectado'}
          </span>
          <span>
            {running
              ? `analisando · ${scan?.requestCount}/${scan?.config.maxRequests}`
              : locked
                ? 'terminal · bloqueado'
                : 'pronto'}
          </span>
          <span>{clock}</span>
        </div>
      </div>
    </div>
  );
}
