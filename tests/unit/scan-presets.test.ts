import { describe, expect, it } from 'vitest';
import {
  buildScanConfig,
  isPrivateHost,
  MAX_REQUESTS,
  projectForScope,
  scopeLabel,
} from '../../apps/desktop/src/scanPresets';
import type { Project } from '../../apps/desktop/src/types';

const target = new URL('https://app.exemplo.com/login');

describe('buildScanConfig', () => {
  it('usa o site inteiro por padrão e o mesmo orçamento em qualquer ponto de entrada', () => {
    const deep = buildScanConfig({
      projectId: 'p',
      target,
      mode: 'deep',
      wholeSite: true,
      activeChecks: false,
      allowPrivate: false,
    });
    expect(deep).toMatchObject({
      url: 'https://app.exemplo.com/login',
      pathPrefix: '/',
      maxRequests: MAX_REQUESTS,
      discovery: true,
      activeChecks: false,
    });
  });
  it('restringe ao caminho só quando pedido e nunca liga testes ativos no quick', () => {
    const quick = buildScanConfig({
      projectId: 'p',
      target,
      mode: 'quick',
      wholeSite: false,
      activeChecks: true,
      allowPrivate: false,
    });
    expect(quick).toMatchObject({ pathPrefix: '/login', discovery: false, activeChecks: false });
    expect(quick.maxRequests).toBeLessThan(MAX_REQUESTS);
  });
  it('descreve o escopo para a autorização', () => {
    expect(scopeLabel(target, true)).toBe('https://app.exemplo.com (site inteiro)');
    expect(scopeLabel(target, false)).toBe('https://app.exemplo.com/login');
  });
});

describe('projectForScope', () => {
  const project = (url: string): Project => ({ id: url, name: url, url, createdAt: 'agora' });
  it('reaproveita só projetos que cobrem o escopo pedido', () => {
    const projects = [project('https://app.exemplo.com/admin'), project('https://outro.com/')];
    expect(projectForScope(projects, target, '/')).toBeUndefined();
    expect(projectForScope(projects, target, '/admin/users')?.url).toBe(
      'https://app.exemplo.com/admin',
    );
    expect(projectForScope([project('https://app.exemplo.com/')], target, '/')).toBeDefined();
  });
});

describe('isPrivateHost', () => {
  it('reconhece só endereços literais de rede local', () => {
    for (const host of [
      'localhost',
      'api.localhost',
      '127.0.0.1',
      '10.0.0.5',
      '192.168.1.10',
      '172.20.0.1',
      '[::1]',
    ]) {
      expect(isPrivateHost(host), host).toBe(true);
    }
    for (const host of ['10.exemplo.com', '172.15.0.1', '8.8.8.8', 'exemplo.com', '192.169.0.1']) {
      expect(isPrivateHost(host), host).toBe(false);
    }
  });
});
