import { useRef, useState, type CSSProperties } from 'react';
import {
  CaretDown,
  Check,
  Copy,
  FileArrowDown,
  MagnifyingGlass,
  Shield,
  Sparkle,
  Stop,
  X,
} from '@phosphor-icons/react';
import { api } from '../api';
import {
  confidenceLabel,
  elapsedSeconds,
  findingKind,
  kindLabel,
  scanCoverage,
  usableScore,
} from '../assessment';
import { copyText, findingIssues, safeLocation, sanitizeTechnicalText } from '../aiPrompt';
import { date, severityLabel, severityOrder, type Finding, type Scan } from '../types';
import type { Workspace } from '../useWorkspace';
import { Empty, PageTitle, Panel, SeverityBadge, StatusBadge } from './ui';
import { CodeView } from './CodeView';
import { AiFixStudio } from './AiFixStudio';
import { CoverageNotes } from './ScanResult';

export function FindingList({ findings }: { findings: Finding[] }) {
  if (!findings.length)
    return (
      <Empty
        icon={Shield}
        title="Nenhum achado nesta seleção"
        description="Confira a cobertura da execução. Ausência de achados não comprova ausência de vulnerabilidades."
      />
    );
  const clean = sanitizeTechnicalText;
  return (
    <div className="findings-list">
      {findings.map((finding) => (
        <details className="finding" key={finding.id}>
          <summary>
            <SeverityBadge value={finding.severity} />
            <div>
              <strong>{clean(finding.title)}</strong>
              <code>
                {finding.detectorId} · v{finding.detectorVersion}
              </code>
            </div>
            <CaretDown size={17} />
          </summary>
          <div className="finding-body">
            <div className="finding-meta">
              <span>{kindLabel[findingKind(finding)]}</span>
              <code>{clean(safeLocation(finding.location))}</code>
              <span>Confiança: {confidenceLabel(finding.confidence)}</span>
            </div>
            <h3>O que está errado?</h3>
            <p>{clean(finding.description || finding.title)}</p>
            <h3>Evidência técnica</h3>
            <pre>{clean(finding.evidence)}</pre>
            <h3>Por que isso importa?</h3>
            <p>{clean(finding.impact)}</p>
            <h3>Como corrigir?</h3>
            <p className="recommendation">{clean(finding.recommendation)}</p>
            <h3>Como verificar a correção?</h3>
            <p>
              {clean(
                finding.verification ||
                  'Repita a mesma verificação no escopo autorizado após a alteração e compare evidências e cobertura. Verificações não executadas ou incompletas são inconclusivas.',
              )}
            </p>
            <h3>Referências</h3>
            {finding.references.map((reference) => (
              <p className="reference" key={reference}>
                {clean(reference)}
              </p>
            ))}
            <small>ID: {clean(finding.id)}</small>
            <AiFixStudio context={finding.location} issues={findingIssues([finding])} />
          </div>
        </details>
      ))}
    </div>
  );
}
// Finding Inspector: lista selecionável à esquerda, detalhe completo (fixo ao rolar) à direita.

function EvidenceBlock({ text }: { text: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  async function copy() {
    try {
      await copyText(text);
      setState('copied');
    } catch {
      setState('failed');
    }
  }
  return (
    <div className="rv-evidence">
      <pre>{text}</pre>
      <button
        className="rv-copy"
        onClick={() => void copy()}
        aria-label="Copiar evidência técnica"
        title="Copiar evidência"
      >
        {state === 'copied' ? <Check size={13} /> : <Copy size={13} />}
        <span>{state === 'copied' ? 'Copiado' : state === 'failed' ? 'Falhou' : 'Copiar'}</span>
      </button>
    </div>
  );
}

export function FindingInspector({ findings }: { findings: Finding[] }) {
  const [sel, setSel] = useState(0);
  const rows = useRef<(HTMLButtonElement | null)[]>([]);
  if (!findings.length)
    return (
      <Empty
        icon={Shield}
        title="Nenhum achado nesta seleção"
        description="Confira a cobertura da execução. Ausência de achados não comprova ausência de vulnerabilidades."
      />
    );
  const clean = sanitizeTechnicalText;
  const index = Math.min(sel, findings.length - 1);
  const finding = findings[index];
  const move = (next: number) => {
    const target = Math.max(0, Math.min(next, findings.length - 1));
    setSel(target);
    rows.current[target]?.focus();
  };
  const steps = [
    { title: 'O que está errado?', body: <p>{clean(finding.description || finding.title)}</p> },
    { title: 'Evidência técnica', body: <EvidenceBlock text={clean(finding.evidence)} /> },
    { title: 'Por que isso importa?', body: <p>{clean(finding.impact)}</p> },
    {
      title: 'Como corrigir?',
      body: <p className="recommendation">{clean(finding.recommendation)}</p>,
    },
    {
      title: 'Como verificar a correção?',
      body: (
        <p>
          {clean(
            finding.verification ||
              'Repita a mesma verificação no escopo autorizado após a alteração e compare evidências e cobertura. Verificações não executadas ou incompletas são inconclusivas.',
          )}
        </p>
      ),
    },
  ];
  return (
    <div className="finding-inspector">
      <ul className="fi-list" role="listbox" aria-label="Lista de achados">
        {findings.map((item, i) => (
          <li key={item.id}>
            <button
              ref={(el) => {
                rows.current[i] = el;
              }}
              role="option"
              aria-selected={i === index}
              tabIndex={i === index ? 0 : -1}
              className={`fi-row sev-${item.severity} ${i === index ? 'active' : ''}`}
              onClick={() => setSel(i)}
              onKeyDown={(event) => {
                if (event.key === 'ArrowDown') {
                  event.preventDefault();
                  move(i + 1);
                } else if (event.key === 'ArrowUp') {
                  event.preventDefault();
                  move(i - 1);
                } else if (event.key === 'Home') {
                  event.preventDefault();
                  move(0);
                } else if (event.key === 'End') {
                  event.preventDefault();
                  move(findings.length - 1);
                }
              }}
            >
              <span className="fi-dot" aria-hidden="true" />
              <span className="fi-row-text">
                <strong>{clean(item.title)}</strong>
                <span className="fi-row-meta">
                  <span>{severityLabel[item.severity]}</span>
                  <code>{clean(safeLocation(item.location))}</code>
                </span>
              </span>
            </button>
          </li>
        ))}
      </ul>
      <article className="fi-detail" key={finding.id} aria-label="Detalhe do achado">
        <header className="fi-head">
          <div className="fi-head-top">
            <SeverityBadge value={finding.severity} />
            <span className="fi-counter">
              {index + 1} de {findings.length}
            </span>
          </div>
          <h2>{clean(finding.title)}</h2>
          <code>
            {finding.detectorId} · v{finding.detectorVersion}
          </code>
        </header>
        <dl className="fi-facts">
          <div>
            <dt>Local</dt>
            <dd>
              <code className="fi-loc">{clean(safeLocation(finding.location))}</code>
            </dd>
          </div>
          <div>
            <dt>Tipo</dt>
            <dd>{kindLabel[findingKind(finding)]}</dd>
          </div>
          <div>
            <dt>Confiança</dt>
            <dd>{confidenceLabel(finding.confidence)}</dd>
          </div>
          {finding.category && (
            <div>
              <dt>Categoria</dt>
              <dd>{clean(finding.category)}</dd>
            </div>
          )}
        </dl>
        <ol className="fi-steps">
          {steps.map((step, i) => (
            <li key={step.title}>
              <span className="fi-step-n" aria-hidden="true">
                {i + 1}
              </span>
              <div>
                <h3>{step.title}</h3>
                {step.body}
              </div>
            </li>
          ))}
        </ol>
        {finding.references.length > 0 && (
          <div className="fi-refs">
            <h3>Referências</h3>
            {finding.references.map((reference) => (
              <p className="reference" key={reference}>
                {clean(reference)}
              </p>
            ))}
          </div>
        )}
        <small>ID: {clean(finding.id)}</small>
        <AiFixStudio context={finding.location} issues={findingIssues([finding])} />
      </article>
    </div>
  );
}

// Medidor do índice de postura. Sem índice utilizável, mostra estado inconclusivo.
function ScoreDial({ score, grade }: { score: number | null; grade?: string }) {
  const radius = 44;
  const length = 2 * Math.PI * radius;
  const tone = score === null ? 'none' : score >= 80 ? 'good' : score >= 50 ? 'fair' : 'poor';
  const label =
    score === null
      ? 'Índice indisponível: execução parcial ou inconclusiva'
      : `Índice de postura ${score} de 100`;
  return (
    <div className={`rv-dial tone-${tone}`} role="img" aria-label={label}>
      <svg viewBox="0 0 104 104" aria-hidden="true">
        <circle className="rv-dial-track" cx="52" cy="52" r={radius} />
        {score !== null && (
          <circle
            className="rv-dial-value"
            cx="52"
            cy="52"
            r={radius}
            strokeDasharray={length}
            style={{ '--rv-offset': length * (1 - score / 100) } as CSSProperties}
          />
        )}
      </svg>
      <div className="rv-dial-text" aria-hidden="true">
        <strong>{score ?? '—'}</strong>
        <span>{score === null ? 'inconclusivo' : grade ? `nota ${grade}` : 'de 100'}</span>
      </div>
    </div>
  );
}

// Distribuição por severidade: barra empilhada + legenda clicável (filtra o inspetor).
function SeveritySummary({
  findings,
  active,
  onPick,
}: {
  findings: Finding[];
  active: string;
  onPick: (value: string) => void;
}) {
  if (!findings.length) return <p className="rv-clean">Nenhum achado registrado nesta execução.</p>;
  const counts = severityOrder
    .map((value) => ({ value, n: findings.filter((f) => f.severity === value).length }))
    .filter((item) => item.n > 0);
  return (
    <div className="rv-severity">
      <div className="rv-bar" aria-hidden="true">
        {counts.map(({ value, n }) => (
          <i
            key={value}
            className={`sev-${value}`}
            style={{ flexGrow: n }}
            data-dim={active !== 'all' && active !== value ? '' : undefined}
          />
        ))}
      </div>
      <div className="sev-summary" role="group" aria-label="Resumo por severidade">
        <button
          className={`sev-chip ${active === 'all' ? 'active' : ''}`}
          aria-pressed={active === 'all'}
          onClick={() => onPick('all')}
        >
          Todas <b>{findings.length}</b>
        </button>
        {counts.map(({ value, n }) => (
          <button
            key={value}
            className={`sev-chip sev-${value} ${active === value ? 'active' : ''}`}
            aria-pressed={active === value}
            onClick={() => onPick(active === value ? 'all' : value)}
          >
            {severityLabel[value]} <b>{n}</b>
          </button>
        ))}
      </div>
    </div>
  );
}
export function Results({
  workspace: w,
  selectedId,
  reports,
}: {
  workspace: Workspace;
  selectedId: string;
  reports: (id: string) => void;
}) {
  const [severity, setSeverity] = useState('all');
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('all');
  const [confidence, setConfidence] = useState('all');
  const [kind, setKind] = useState('all');
  const [tab, setTab] = useState<'findings' | 'terminal' | 'details'>('findings');
  const [current, setCurrent] = useState(selectedId);
  const scan = current ? w.scans.find((item) => item.id === current) : w.scans[0];
  const all = scan?.findings ?? [];
  const findings = all.filter(
    (finding) =>
      (severity === 'all' || finding.severity === severity) &&
      (category === 'all' || finding.category === category) &&
      (confidence === 'all' || finding.confidence === confidence) &&
      (kind === 'all' || findingKind(finding) === kind) &&
      `${finding.title} ${finding.detectorId} ${finding.location}`
        .toLocaleLowerCase('pt-BR')
        .includes(search.toLocaleLowerCase('pt-BR')),
  );
  const coverage = scan ? scanCoverage(scan) : null;
  const score = scan ? usableScore(scan) : null;
  const elapsed = scan ? elapsedSeconds(scan) : null;
  const filtered =
    severity !== 'all' ||
    category !== 'all' ||
    confidence !== 'all' ||
    kind !== 'all' ||
    search.trim() !== '';
  const tabs = [
    { key: 'findings', label: 'Resultados', count: all.length },
    { key: 'terminal', label: 'Terminal', count: scan?.logs.length ?? 0 },
    { key: 'details', label: 'Detalhes e cobertura', count: scan?.checks.length ?? 0 },
  ] as const;
  function resetFilters() {
    setSeverity('all');
    setCategory('all');
    setConfidence('all');
    setKind('all');
    setSearch('');
  }
  async function cancel() {
    if (scan)
      try {
        await api.cancelScan(scan.id);
      } catch (error) {
        w.setError(String(error));
      }
  }
  const requestRatio = scan?.config.maxRequests
    ? Math.min(1, scan.requestCount / scan.config.maxRequests)
    : 0;
  return (
    <div className="rv-page">
      <PageTitle
        tag="INTELIGÊNCIA / ACHADOS"
        title="Inspetor de evidências HTTP"
        description="Entenda a evidência, revise a classificação e verifique a correção no mesmo escopo."
        action={
          <button
            className="button secondary"
            disabled={!scan || scan.status === 'running'}
            onClick={() => scan && reports(scan.id)}
          >
            <FileArrowDown size={16} />
            Exportar relatório
          </button>
        }
      />
      {!scan ? (
        <Panel title="Resultados">
          <Empty
            title="Aguardando resultados"
            description="Execute uma auditoria autorizada para ver evidências reais."
          />
        </Panel>
      ) : (
        <>
          <div className="scan-selector">
            <label>
              Execução
              <select
                value={scan.id}
                onChange={(event) => {
                  // Filtros de outra execução ficavam ativos e invisíveis ("0 de N").
                  setCurrent(event.target.value);
                  resetFilters();
                }}
              >
                {w.scans.map((item) => (
                  <option key={item.id} value={item.id}>
                    {w.projects.find((project) => project.id === item.config.projectId)?.name} ·{' '}
                    {date(item.startedAt)} · {item.id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </label>
            <StatusBadge value={scan.status} />
            {scan.status === 'running' && (
              <button className="button danger" onClick={() => void cancel()}>
                <Stop size={13} />
                Interromper análise
              </button>
            )}
          </div>
          <section className="rv-overview" aria-label="Resumo da execução">
            <ScoreDial score={score} grade={scan.risk?.grade} />
            <div className="rv-overview-main">
              <div className="rv-target">
                <small>Alvo analisado</small>
                <code title={safeLocation(scan.config.url)}>{safeLocation(scan.config.url)}</code>
                <span>
                  Escopo {scan.config.pathPrefix} · iniciada {date(scan.startedAt)}
                  {elapsed !== null &&
                    ` · ${elapsed < 10 ? elapsed.toFixed(1) : Math.round(elapsed)} s`}
                </span>
              </div>
              <SeveritySummary findings={all} active={severity} onPick={setSeverity} />
            </div>
            <dl className="rv-stats">
              <div>
                <dt>Requisições</dt>
                <dd>
                  <strong>{scan.requestCount}</strong>
                  <span>/ {scan.config.maxRequests}</span>
                </dd>
                <div className="rv-meter" aria-hidden="true">
                  <i style={{ transform: `scaleX(${requestRatio})` }} />
                </div>
              </div>
              <div>
                <dt>Verificações</dt>
                <dd>
                  <strong>{coverage?.executed ?? 0}</strong>
                  <span>executadas</span>
                </dd>
                <p>
                  {coverage?.notRun ?? 0} não executadas · {coverage?.errors ?? 0} erros
                </p>
              </div>
            </dl>
          </section>
          {(scan.error || coverage?.partial) && (
            <div className="notice warning">
              <Shield size={18} />
              <div>
                <p>
                  <strong>Cobertura parcial ou inconclusiva</strong>
                  <br />
                  {sanitizeTechnicalText(
                    scan.error ||
                      'Parte das verificações não rodou. O índice vale só para o que foi verificado e não garante segurança.',
                  )}
                </p>
                <CoverageNotes reasons={coverage?.reasons ?? []} limit={6} />
              </div>
            </div>
          )}
          <div className="analysis-tabs" role="tablist" aria-label="Painéis da auditoria">
            {tabs.map((item, index) => (
              <button
                key={item.key}
                id={`scan-tab-${item.key}`}
                role="tab"
                aria-selected={tab === item.key}
                aria-controls={`scan-panel-${item.key}`}
                tabIndex={tab === item.key ? 0 : -1}
                onClick={() => setTab(item.key)}
                onKeyDown={(event) => {
                  if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
                    event.preventDefault();
                    const next =
                      tabs[
                        (index + (event.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length
                      ];
                    setTab(next.key);
                    document.getElementById(`scan-tab-${next.key}`)?.focus();
                  }
                }}
              >
                {item.label}
                <span className="rv-tab-count" aria-hidden="true">
                  {item.count}
                </span>
              </button>
            ))}
          </div>
          <section
            role="tabpanel"
            id={`scan-panel-${tab}`}
            aria-labelledby={`scan-tab-${tab}`}
            className="rv-panel"
          >
            {tab === 'findings' && (
              <>
                <div className="results-filters">
                  <label className="search-input">
                    <MagnifyingGlass size={15} />
                    <input
                      aria-label="Pesquisar achados"
                      value={search}
                      onChange={(event) => setSearch(event.target.value)}
                      placeholder="Regra, título ou caminho…"
                    />
                  </label>
                  <select
                    aria-label="Filtrar por severidade"
                    value={severity}
                    onChange={(event) => setSeverity(event.target.value)}
                  >
                    <option value="all">Todas as severidades</option>
                    {severityOrder.map((value) => (
                      <option key={value} value={value}>
                        {severityLabel[value]}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filtrar por categoria"
                    value={category}
                    onChange={(event) => setCategory(event.target.value)}
                  >
                    <option value="all">Todas as categorias</option>
                    {[...new Set(all.map((finding) => finding.category))].map((value) => (
                      <option key={value}>{value}</option>
                    ))}
                  </select>
                  <select
                    aria-label="Filtrar por confiança"
                    value={confidence}
                    onChange={(event) => setConfidence(event.target.value)}
                  >
                    <option value="all">Todas as confianças</option>
                    {[...new Set(all.map((finding) => finding.confidence))].map((value) => (
                      <option key={value} value={value}>
                        {confidenceLabel(value)}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filtrar por status de evidência"
                    value={kind}
                    onChange={(event) => setKind(event.target.value)}
                  >
                    <option value="all">Todos os estados</option>
                    {Object.entries(kindLabel).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                  <div className="rv-filter-status">
                    <span className="muted-text" role="status">
                      {findings.length} de {all.length} achados
                    </span>
                    {filtered && (
                      <button className="rv-clear" onClick={resetFilters}>
                        <X size={13} />
                        Limpar filtros
                      </button>
                    )}
                  </div>
                </div>
                <FindingInspector key={scan.id} findings={findings} />
                {!!all.length && (
                  <details className="rv-bulk">
                    <summary>
                      <Sparkle size={15} />
                      <span>Gerar um prompt de correção para todos os {all.length} achados</span>
                      <CaretDown size={16} />
                    </summary>
                    <AiFixStudio context={scan.config.url} issues={findingIssues(all)} />
                  </details>
                )}
              </>
            )}
            {tab === 'terminal' && (
              <Panel title="Eventos reais da execução">
                <p className="padded muted-text">
                  Eventos registrados pelo motor nesta execução, na ordem em que aconteceram. Corpos
                  de resposta e valores sensíveis nunca entram no log.
                </p>
                <div className="terminal" role="log" aria-label="Logs da execução">
                  {scan.logs.map((entry, index) => (
                    <p key={index} className={`log-${entry.level}`}>
                      <time title={entry.at}>[{entry.at.slice(11, 19)} UTC]</time>{' '}
                      {entry.level.toUpperCase()} <code>{sanitizeTechnicalText(entry.event)}</code>{' '}
                      {sanitizeTechnicalText(entry.message)}
                    </p>
                  ))}
                  {!scan.logs.length && <p>Nenhum evento registrado.</p>}
                </div>
              </Panel>
            )}
            {tab === 'details' && <Coverage scan={scan} />}
          </section>
          <p className="footnote">
            A cobertura depende do modo e dos consentimentos registrados. Configuração insegura,
            exposição e exploração confirmada têm significados diferentes. A pontuação não é CVSS.
          </p>
        </>
      )}
    </div>
  );
}
function Coverage({ scan }: { scan: Scan }) {
  return (
    <Panel title="Cobertura verificável">
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Detector / versão</th>
              <th>Recurso</th>
              <th>Resultado</th>
              <th>Detalhes</th>
            </tr>
          </thead>
          <tbody>
            {scan.checks.map((check, index) => (
              <tr key={`${check.detectorId}-${index}`}>
                <td>
                  <code>
                    {check.detectorId} / {check.detectorVersion}
                  </code>
                </td>
                <td>
                  <code>{safeLocation(check.resource)}</code>
                </td>
                <td>
                  <span
                    className={`coverage-${check.notApplicable ? 'not_applicable' : check.status}`}
                  >
                    {check.notApplicable
                      ? 'Não se aplica'
                      : {
                          passed: 'Sem achado observado',
                          finding: 'Achado observado',
                          not_run: 'Não executado',
                          error: 'Erro / inconclusivo',
                        }[check.status]}
                  </span>
                </td>
                <td>{sanitizeTechnicalText(check.reason)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!scan.checks.length && (
          <p className="padded">Nenhuma verificação concluída. Consulte os logs.</p>
        )}
      </div>
      {scan.observations.map((observation, index) => (
        <ObservationDetails key={index} observation={observation} index={index} />
      ))}
    </Panel>
  );
}

/**
 * Resposta observada, com o JSON destacado montado só ao abrir: antes cada observação
 * renderizava o CodeView (até 120 linhas destacadas) mesmo fechada, a cada evento de progresso.
 */
function ObservationDetails({
  observation,
  index,
}: {
  observation: Scan['observations'][number];
  index: number;
}) {
  const [open, setOpen] = useState(false);
  return (
    <details className="observation" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        HTTP {observation.status} · {observation.elapsedMs} ms · {safeLocation(observation.url)}
        <CaretDown size={16} />
      </summary>
      {open && (
        <CodeView
          value={{
            ...observation,
            url: safeLocation(observation.url),
            headers: Object.fromEntries(
              Object.entries(observation.headers).map(([name, value]) => [
                name,
                sanitizeTechnicalText(value),
              ]),
            ),
          }}
          label={`response-${index + 1}.json`}
        />
      )}
    </details>
  );
}
