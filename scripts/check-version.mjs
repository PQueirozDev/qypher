// Confere que a versão do app é a mesma em todos os manifestos e, numa tag, que a tag
// corresponde a ela. Sem isso uma release podia sair com versões divergentes (o instalador
// e o atualizador leem arquivos diferentes) ou com o nome do branch como tag.
//
// Uso: node scripts/check-version.mjs [vX.Y.Z]
import { readFile } from 'node:fs/promises';

const root = new URL('../', import.meta.url);
const read = (path) => readFile(new URL(path, root), 'utf8');

const lock = JSON.parse(await read('package-lock.json'));
const cargo = await read('Cargo.toml');
const found = {
  'package.json': JSON.parse(await read('package.json')).version,
  'package-lock.json': lock.packages?.['']?.version ?? lock.version,
  'Cargo.toml [workspace.package]': /\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/.exec(
    cargo,
  )?.[1],
  'apps/desktop/src-tauri/tauri.conf.json': JSON.parse(
    await read('apps/desktop/src-tauri/tauri.conf.json'),
  ).version,
};

const versions = new Set(Object.values(found));
const problems = [];
if (versions.size !== 1 || versions.has(undefined)) {
  problems.push('As versões divergem entre os manifestos:');
  for (const [file, version] of Object.entries(found))
    problems.push(`  ${file}: ${version ?? '(ausente)'}`);
}
const version = found['package.json'];
const tag =
  process.argv[2] ?? (process.env.GITHUB_REF_TYPE === 'tag' ? process.env.GITHUB_REF_NAME : '');
if (tag && tag !== `v${version}`) {
  problems.push(`A tag ${tag} não corresponde à versão v${version}.`);
}

if (problems.length) {
  console.error(problems.join('\n'));
  console.error(
    '\nAtualize package.json, tauri.conf.json e Cargo.toml juntos (e rode `npm install --package-lock-only` e `cargo update --workspace --offline`).',
  );
  process.exit(1);
}
console.log(`Versão consistente: v${version}${tag ? ` (tag ${tag})` : ''}.`);
