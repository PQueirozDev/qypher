import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig } from 'vite';
import type { Plugin } from 'vite';

const here = (name: string): string => resolve(import.meta.dirname, name);

/**
 * Monta, em cada página, um sprite SVG só com os ícones que ela usa (`<use href="#i-nome">`).
 * Os ícones são do Phosphor (MIT), copiados em icons/. O de "copiado" entra junto com o de copiar,
 * porque o script troca um pelo outro.
 */
function iconSprite(): Plugin {
  return {
    name: 'qypher-icon-sprite',
    transformIndexHtml(html) {
      const ids = new Set([...html.matchAll(/#i-([a-z0-9-]+)/g)].map((match) => match[1]));
      if (ids.has('copy')) ids.add('check');
      const symbols = [...ids].sort().map((id) => {
        const svg = readFileSync(here(`icons/${id}.svg`), 'utf8');
        const viewBox = /viewBox="([^"]+)"/.exec(svg)?.[1] ?? '0 0 256 256';
        const body = svg.replace(/^[\s\S]*?<svg[^>]*>/, '').replace(/<\/svg>\s*$/, '');
        return `<symbol id="i-${id}" viewBox="${viewBox}">${body}</symbol>`;
      });
      const sprite = `<svg class="sprite" aria-hidden="true" focusable="false">${symbols.join('')}</svg>`;
      return html.replace('<!--ICON-SPRITE-->', sprite);
    },
  };
}

// Três páginas estáticas; instaladores, fontes e imagens saem de public/ sem processamento.
export default defineConfig({
  plugins: [iconSprite()],
  build: {
    rolldownOptions: {
      input: {
        main: here('index.html'),
        privacidade: here('privacidade.html'),
        notFound: here('404.html'),
      },
    },
  },
});
