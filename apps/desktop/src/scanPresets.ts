import type { Project, ScanConfig } from './types';

/**
 * Intensidades de varredura. Valem igual em todos os pontos de entrada (tela inicial,
 * formulário avançado, terminal e paleta): antes cada um tinha o próprio orçamento e a
 * varredura profunda da tela inicial (60) esgotava antes das verificações mais valiosas.
 */
export type ScanMode = 'quick' | 'deep';

/** Teto do motor por execução (`MAX_REQUESTS` em scanner-core). */
export const MAX_REQUESTS = 100;

export const SCAN_PRESETS: Record<ScanMode, { maxRequests: number; discovery: boolean }> = {
  // Página inicial e até alguns redirecionamentos (http→https→www).
  quick: { maxRequests: 5, discovery: false },
  // Catálogo de exposição, bundles, source maps, robots/sitemap e testes ativos cabem com folga.
  deep: { maxRequests: MAX_REQUESTS, discovery: true },
};

/** O link aponta para um caminho além da raiz (ex.: `https://app.com/login`). */
export function hasPath(target: URL): boolean {
  return target.pathname !== '' && target.pathname !== '/';
}

/** Prefixo autorizado: o site inteiro (`/`) ou só o caminho informado. */
export function scopePrefix(target: URL, wholeSite: boolean): string {
  return wholeSite || !hasPath(target) ? '/' : target.pathname;
}

/** Texto do escopo para a tela e para a autorização. */
export function scopeLabel(target: URL, wholeSite: boolean): string {
  const prefix = scopePrefix(target, wholeSite);
  return prefix === '/' ? `${target.origin} (site inteiro)` : `${target.origin}${prefix}`;
}

export function buildScanConfig(options: {
  projectId: string;
  target: URL;
  mode: ScanMode;
  wholeSite: boolean;
  activeChecks: boolean;
  allowPrivate: boolean;
}): ScanConfig {
  const preset = SCAN_PRESETS[options.mode];
  return {
    projectId: options.projectId,
    // A primeira requisição vai à página informada; o escopo decide o que mais pode ser sondado.
    url: `${options.target.origin}${options.target.pathname || '/'}`,
    authorized: true,
    allowPrivate: options.allowPrivate,
    pathPrefix: scopePrefix(options.target, options.wholeSite),
    maxRequests: preset.maxRequests,
    maxRedirects: 5,
    timeoutSeconds: 10,
    discovery: preset.discovery,
    activeChecks: options.mode === 'deep' && options.activeChecks,
  };
}

/**
 * Projeto cadastrado que cobre o escopo pedido: mesma origem e caminho cadastrado igual ou
 * acima do prefixo. O motor recusa ampliar o caminho de um projeto (como no Lab).
 */
export function projectForScope(
  projects: Project[],
  target: URL,
  prefix: string,
): Project | undefined {
  return projects.find((project) => {
    try {
      const url = new URL(project.url);
      if (url.origin !== target.origin) return false;
      const registered = url.pathname.replace(/\/+$/, '');
      return registered === '' || prefix === registered || prefix.startsWith(`${registered}/`);
    } catch {
      return false;
    }
  });
}

/**
 * Endereço literal de rede local. O regex antigo também casava nomes públicos como
 * `10.exemplo.com`, ligando a permissão de rede privada sem pedir.
 */
export function isPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  const v6 = host.replace(/^\[|\]$/g, '');
  if (v6 !== host) return v6 === '::1' || /^f[cd][0-9a-f]{2}:/.test(v6);
  const parts = host.split('.');
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) return false;
  const [a, b] = parts.map(Number);
  if (parts.map(Number).some((n) => n > 255)) return false;
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}
