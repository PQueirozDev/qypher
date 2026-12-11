#!/bin/sh
# Qypher: instalador de uma linha para Linux (x64) e macOS (Intel e Apple Silicon).
#
#   curl -fsSL https://qypher.pqueirozdev.com.br/install.sh | sh
#
# O que faz: baixa o qypher da release mais recente no GitHub
# (github.com/PQueirozDev/qypher), confere o SHA-256 publicado junto e instala em
# ~/.local/bin. Não usa sudo e não altera arquivos do seu shell. Leia antes de rodar:
# é este arquivo inteiro.
#
# Opções, em variáveis de ambiente:
#   QYPHER_VERSION=0.1.8          instala uma versão específica
#   QYPHER_INSTALL_DIR=~/bin      outra pasta de instalação
#
# Para remover: rm ~/.local/bin/qypher
set -eu

REPO="https://github.com/PQueirozDev/qypher/releases"

say() { printf '%s\n' "$*"; }
step() { printf '  %s\n' "$*"; }
fail() { printf 'qypher: %s\n' "$*" >&2; exit 1; }

fetch() {
    if command -v curl >/dev/null 2>&1; then
        if [ -n "${QYPHER_DOWNLOAD_URL:-}" ]; then
            curl -fsSL "$1" -o "$2"
        else
            curl -fsSL --proto '=https' --tlsv1.2 "$1" -o "$2"
        fi
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$1" -O "$2"
    else
        fail "precisa do curl ou do wget para baixar."
    fi
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        fail "precisa do sha256sum ou do shasum para conferir o download."
    fi
}

main() {
    # QYPHER_ASSET e QYPHER_DOWNLOAD_URL servem para espelhos e testes.
    asset="${QYPHER_ASSET:-}"
    if [ -z "$asset" ]; then
        os="$(uname -s)"
        arch="$(uname -m)"
        case "$os" in
            Linux)
                case "$arch" in
                    x86_64 | amd64) asset="qypher-linux-x64" ;;
                    *) fail "ainda não há binário pronto para Linux $arch. Compile com: cargo install --git https://github.com/PQueirozDev/qypher qypher-cli" ;;
                esac
                ;;
            Darwin) asset="qypher-macos-universal" ;;
            *) fail "sistema $os não suportado por este instalador. No Windows, use no PowerShell: irm https://qypher.pqueirozdev.com.br/install.ps1 | iex" ;;
        esac
    fi

    source_url="${QYPHER_DOWNLOAD_URL:-$REPO}"
    source_url="${source_url%/}"
    if [ -n "${QYPHER_VERSION:-}" ]; then
        version="${QYPHER_VERSION#v}"
        base="$source_url/download/v$version"
        label="v$version"
    else
        base="$source_url/latest/download"
        label="mais recente"
    fi
    dir="${QYPHER_INSTALL_DIR:-$HOME/.local/bin}"

    say ""
    say "Instalando o qypher ($label)"
    tmp="$(mktemp -d 2>/dev/null || mktemp -d -t qypher)"
    trap 'rm -rf "$tmp"' EXIT INT TERM

    fetch "$base/$asset" "$tmp/qypher" || fail "não deu para baixar $base/$asset. Se for erro 404, essa versão ainda não tem o qypher para este sistema; veja $REPO"
    fetch "$base/$asset.sha256" "$tmp/qypher.sha256" || fail "não deu para baixar $base/$asset.sha256"
    step "Download concluído."

    expected="$(awk '{print $1; exit}' "$tmp/qypher.sha256" | tr 'A-F' 'a-f')"
    actual="$(sha256 "$tmp/qypher")"
    case "$expected" in
        *[!0-9a-f]* | "") fail "o arquivo .sha256 da release não tem um SHA-256 válido. Nada foi instalado." ;;
    esac
    [ "${#expected}" -eq 64 ] || fail "o arquivo .sha256 da release não tem um SHA-256 válido. Nada foi instalado."
    [ "$expected" = "$actual" ] || fail "o SHA-256 do arquivo baixado não confere com o publicado (esperado $expected, recebido $actual). Nada foi instalado."
    step "SHA-256 conferido: $actual"

    mkdir -p "$dir"
    chmod +x "$tmp/qypher"
    mv -f "$tmp/qypher" "$dir/qypher"
    if [ "$(uname -s)" = "Darwin" ]; then
        # Arquivo baixado pelo curl não costuma ter quarentena, mas um espelho pode ter.
        xattr -d com.apple.quarantine "$dir/qypher" 2>/dev/null || true
    fi
    step "Instalado em $dir/qypher"

    say ""
    "$dir/qypher" version || true
    say ""
    case ":$PATH:" in
        *":$dir:"*) say "Pronto. Digite qypher para começar." ;;
        *)
            say "Pronto. A pasta $dir ainda não está no seu PATH. Adicione no fim do ~/.bashrc ou do ~/.zshrc:"
            say "  export PATH=\"$dir:\$PATH\""
            say "e abra um terminal novo. Enquanto isso, rode com: $dir/qypher"
            ;;
    esac
}

main "$@"
