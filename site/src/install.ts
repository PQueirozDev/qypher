/** Comandos de instalação de uma linha e escolha do sistema do visitante. Sem DOM: testável no Node. */

export type Os = 'windows' | 'unix';

/** Endereço oficial do site, usado quando a página não está num HTTPS próprio (arquivo local, dev). */
export const CANONICAL_ORIGIN = 'https://qypher.pqueirozdev.com.br';

export interface PageLocation {
  protocol: string;
  origin: string;
}

/**
 * Origem dos scripts de instalação. Servida por HTTPS, a página instala a partir dela mesma
 * (domínio próprio ou prévia da Vercel publicam os mesmos install.ps1 e install.sh); fora disso,
 * usa o endereço oficial.
 */
export function installOrigin(location: PageLocation): string {
  // Só host e porta: o valor entra num comando que a pessoa vai colar no terminal.
  if (location.protocol === 'https:' && /^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(location.origin)) {
    return location.origin;
  }
  return CANONICAL_ORIGIN;
}

export interface InstallCommands {
  windows: string;
  /** Mesmo instalador, para quem está no Prompt de Comando (CMD) em vez do PowerShell. */
  cmd: string;
  unix: string;
  uninstall: string;
}

export function installCommands(origin: string): InstallCommands {
  const base = origin.replace(/\/+$/, '');
  return {
    windows: `irm ${base}/install.ps1 | iex`,
    cmd: `powershell -ExecutionPolicy ByPass -c "irm ${base}/install.ps1 | iex"`,
    unix: `curl -fsSL ${base}/install.sh | sh`,
    uninstall: `& ([scriptblock]::Create((irm ${base}/install.ps1))) -Uninstall`,
  };
}

export interface NavigatorLike {
  userAgent?: string;
  platform?: string;
  userAgentData?: { platform?: string };
}

/**
 * Sistema mais provável do visitante. Celulares caem no Windows: quem lê no telefone costuma
 * instalar depois no computador, e o Windows é o caso mais comum.
 */
export function detectOs(nav: NavigatorLike): Os {
  const hints = [nav.userAgentData?.platform, nav.platform, nav.userAgent]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  if (/android|iphone|ipad|ipod/.test(hints)) return 'windows';
  if (/\bwin/.test(hints)) return 'windows';
  if (/mac|linux|x11|cros/.test(hints)) return 'unix';
  return 'windows';
}
