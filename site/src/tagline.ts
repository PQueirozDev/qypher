/** Quantas palavras da frase de destaque já acenderam, conforme a rolagem. Sem DOM: testável. */

export interface Box {
  top: number;
  height: number;
}

/**
 * A frase começa a acender quando o topo cruza 85% da altura da janela e termina quando a base
 * passa de 40%. No meio, as palavras acendem uma a uma, na ordem de leitura.
 */
export function litWords(box: Box, viewportHeight: number, words: number): number {
  const start = viewportHeight * 0.85;
  const end = viewportHeight * 0.4;
  const span = box.height + start - end;
  if (span <= 0) return words;
  const progress = Math.min(Math.max((start - box.top) / span, 0), 1);
  return Math.round(progress * words);
}
