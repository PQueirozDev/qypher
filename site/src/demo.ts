/**
 * Roteiro da demo do terminal: os mesmos ícones, verbos e formato de progresso do CLI
 * (crates/qypher-cli/src/ui.rs). Sem DOM: testável no Node.
 */

export const SPINNER = ['·', '✢', '✳', '✶', '✻', '✽', '✻', '✶', '✳', '✢'] as const;
export const VERBS = [
  'Auditando',
  'Farejando',
  'Inspecionando',
  'Varrendo',
  'Conferindo',
  'Investigando',
] as const;

/** Total de requisições do exemplo, igual ao resumo final da demo. */
export const TOTAL_REQUESTS = 118;
/** Duração da fase de progresso, em milissegundos. */
export const PROGRESS_MS = 2600;
const BAR_CELLS = 16;

/** O que o CLI consultava em cada trecho da auditoria, na ordem real das verificações. */
const LAST: ReadonlyArray<readonly [number, string]> = [
  [0, 'https://loja.example/'],
  [0.12, '/.env'],
  [0.3, '/.git/config'],
  [0.46, '/backup.sql'],
  [0.6, '/assets/index-8c41f2a9.js'],
  [0.78, '_dmarc.loja.example'],
  [0.9, '/robots.txt'],
];

/** Quando cada um dos 5 achados aparece, em fração do progresso. */
const FINDINGS_AT = [0.14, 0.62, 0.8, 0.86, 0.93] as const;

export interface ProgressFrame {
  spinner: string;
  verb: string;
  done: number;
  total: number;
  findings: number;
  barOn: number;
  barOff: number;
  elapsed: number;
  last: string;
}

/** Desaceleração suave: começa rápido e assenta no fim, como uma varredura de verdade. */
function easeOut(t: number): number {
  return 1 - (1 - t) ** 3;
}

/** Quadro do progresso em `ms` milissegundos (de 0 a PROGRESS_MS). */
export function progressAt(ms: number): ProgressFrame {
  const t = Math.min(Math.max(ms / PROGRESS_MS, 0), 1);
  const done = Math.round(easeOut(t) * TOTAL_REQUESTS);
  const barOn = Math.floor((done * BAR_CELLS) / TOTAL_REQUESTS);
  const last = LAST.filter(([at]) => t >= at).at(-1)?.[1] ?? LAST[0][1];
  return {
    spinner: SPINNER[Math.floor(ms / 90) % SPINNER.length],
    verb: VERBS[Math.min(Math.floor(t * VERBS.length), VERBS.length - 1)],
    done,
    total: TOTAL_REQUESTS,
    findings: FINDINGS_AT.filter((at) => t >= at).length,
    barOn,
    barOff: BAR_CELLS - barOn,
    elapsed: Math.floor(t * 6),
    last,
  };
}

export function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Atraso de cada tecla ao digitar: irregular, para não parecer robótico, mas determinístico. */
export function keyDelay(index: number, base: number): number {
  const jitter = [0.7, 1.25, 0.9, 1.1, 0.8, 1.35, 1][index % 7];
  return Math.round(base * jitter);
}
