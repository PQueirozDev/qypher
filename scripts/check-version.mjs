// Confere que a versão é a mesma em todos os manifestos e, numa tag, que a tag corresponde a
// ela. Sem isso uma release podia sair com versões divergentes ou com o nome do branch como tag.
// O Cargo.toml (versão do CLI) é a referência; os outros manifestos só entram se existirem.
//
// Uso: node scripts/check-version.mjs [vX.Y.Z]
// No GitHub Actions, grava `version=X.Y.Z` em $GITHUB_OUTPUT para os próximos passos.
import { appendFile, readFile } from 'node:fs/promises';

const root = new URL('../', import.meta.url);
const read = (path) => readFile(new URL(path, root), 'utf8');
const optional = async (path) => {
  try {
    return await read(path);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
};

const cargo = await read('Cargo.toml');
const version = /\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/.exec(cargo)?.[1];
const found = { 'Cargo.toml [workspace.package]': version };
const manifests = {
  'package.json': (json) => json.version,
  'package-lock.json': (json) => json.packages?.['']?.version ?? json.version,
};
for (const [path, pick] of Object.entries(manifests)) {
  const text = await optional(path);
  if (text !== null) found[path] = pick(JSON.parse(text));
}

const problems = [];
if (!version) problems.push('Cargo.toml não tem version em [workspace.package].');
if (new Set(Object.values(found)).size !== 1 || Object.values(found).includes(undefined)) {
  problems.push('As versões divergem entre os manifestos:');
  for (const [file, value] of Object.entries(found)) {
    problems.push(`  ${file}: ${value ?? '(ausente)'}`);
  }
}
const tag =
  process.argv[2] ?? (process.env.GITHUB_REF_TYPE === 'tag' ? process.env.GITHUB_REF_NAME : '');
if (tag && tag !== `v${version}`) {
  problems.push(`A tag ${tag} não corresponde à versão v${version}.`);
}

if (problems.length) {
  console.error(problems.join('\n'));
  console.error(
    '\nAtualize as versões juntas (e rode `npm install --package-lock-only` e `cargo update --workspace --offline`).',
  );
  process.exit(1);
}
if (process.env.GITHUB_OUTPUT) await appendFile(process.env.GITHUB_OUTPUT, `version=${version}\n`);
console.log(`Versão consistente: v${version}${tag ? ` (tag ${tag})` : ''}.`);
