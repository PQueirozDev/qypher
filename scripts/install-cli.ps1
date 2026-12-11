<#
.SYNOPSIS
    Instala o comando `qypher` para o seu usuário (sem administrador).

.DESCRIPTION
    Copia qypher.exe para %LOCALAPPDATA%\Programs\Qypher\bin, coloca essa pasta no PATH do
    usuário e ativa a completação com Tab no seu perfil do PowerShell. Funciona no
    PowerShell 7 e no Windows PowerShell 5.1. Tudo é reversível com -Uninstall.

.PARAMETER Binary
    Caminho de um qypher.exe já baixado da página de releases. Sem ele, o script compila o
    CLI a partir deste repositório (precisa do Rust).

.PARAMETER InstallDir
    Pasta de instalação. Padrão: %LOCALAPPDATA%\Programs\Qypher\bin.

.PARAMETER NoPath
    Não altera o PATH do usuário.

.PARAMETER NoCompletion
    Não altera o perfil do PowerShell.

.PARAMETER Uninstall
    Remove o qypher.exe, a entrada do PATH e a linha do perfil.

.EXAMPLE
    .\scripts\install-cli.ps1

.EXAMPLE
    .\scripts\install-cli.ps1 -Binary "$HOME\Downloads\qypher-windows-x64.exe"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Binary,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Qypher\bin'),
    [switch]$NoPath,
    [switch]$NoCompletion,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$ProfileLine = 'if (Get-Command qypher -ErrorAction SilentlyContinue) { qypher completion powershell | Out-String | Invoke-Expression }'
$ProfileComment = '# qypher: Tab completion'
$ProfilePath = $PROFILE.CurrentUserAllHosts

function Get-UserPath {
    # Lê o valor bruto: entradas como %USERPROFILE%\bin continuam sem expandir.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
    try {
        return [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } finally {
        $key.Close()
    }
}

function Set-UserPath([string]$Value) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $key.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally {
        $key.Close()
    }
    # Avisa o Windows (e terminais novos) que o ambiente mudou.
    [Environment]::SetEnvironmentVariable('QYPHER_INSTALL_REFRESH', '1', 'User')
    [Environment]::SetEnvironmentVariable('QYPHER_INSTALL_REFRESH', $null, 'User')
}

function Get-PathEntries([string]$Value) {
    return @($Value -split ';' | Where-Object { $_ -ne '' })
}

function Test-SamePath([string]$A, [string]$B) {
    $expanded = [Environment]::ExpandEnvironmentVariables($A).TrimEnd('\')
    return [string]::Equals($expanded, $B.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)
}

if ($Uninstall) {
    $target = Join-Path $InstallDir 'qypher.exe'
    if ((Test-Path -LiteralPath $target) -and $PSCmdlet.ShouldProcess($target, 'Remover')) {
        Remove-Item -LiteralPath $target -Force
    }
    if (-not $NoPath) {
        $entries = Get-PathEntries (Get-UserPath)
        $kept = @($entries | Where-Object { -not (Test-SamePath $_ $InstallDir) })
        if ($kept.Count -ne $entries.Count -and $PSCmdlet.ShouldProcess('PATH do usuário', "Remover $InstallDir")) {
            Set-UserPath ($kept -join ';')
        }
    }
    if (-not $NoCompletion -and (Test-Path -LiteralPath $ProfilePath)) {
        $lines = @(Get-Content -LiteralPath $ProfilePath)
        $kept = @($lines | Where-Object { $_ -ne $ProfileLine -and $_ -ne $ProfileComment })
        if ($kept.Count -ne $lines.Count -and $PSCmdlet.ShouldProcess($ProfilePath, 'Remover a completação do qypher')) {
            Set-Content -LiteralPath $ProfilePath -Value $kept -Encoding UTF8
        }
    }
    Write-Host 'qypher removido.'
    return
}

if (-not $Binary) {
    $root = Split-Path -Parent $PSScriptRoot
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Rust (cargo) não encontrado. Baixe o qypher.exe da página de releases e use -Binary <caminho>.'
    }
    Write-Host 'Compilando o qypher (release)...'
    & cargo build --release --locked -p qypher-cli --manifest-path (Join-Path $root 'Cargo.toml')
    if ($LASTEXITCODE -ne 0) { throw 'Falha ao compilar o qypher.' }
    $Binary = Join-Path $root 'target\release\qypher.exe'
}
if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    throw "Executável não encontrado: $Binary"
}

$target = Join-Path $InstallDir 'qypher.exe'
if ($PSCmdlet.ShouldProcess($target, 'Instalar qypher.exe')) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -LiteralPath $Binary -Destination $target -Force
    # Arquivo baixado da internet: tira a marca que faz o Windows pedir confirmação.
    Unblock-File -LiteralPath $target
}

if (-not $NoPath) {
    $entries = Get-PathEntries (Get-UserPath)
    if (-not ($entries | Where-Object { Test-SamePath $_ $InstallDir })) {
        if ($PSCmdlet.ShouldProcess('PATH do usuário', "Adicionar $InstallDir")) {
            Set-UserPath (($entries + $InstallDir) -join ';')
        }
    }
    if (-not (Get-PathEntries $env:Path | Where-Object { Test-SamePath $_ $InstallDir })) {
        $env:Path = "$env:Path;$InstallDir"
    }
}

# Política que vale ao abrir um terminal novo (ignora -ExecutionPolicy deste processo).
function Get-PersistentPolicy {
    $list = Get-ExecutionPolicy -List
    foreach ($scope in 'MachinePolicy', 'UserPolicy', 'CurrentUser', 'LocalMachine') {
        $value = [string]($list | Where-Object { [string]$_.Scope -eq $scope }).ExecutionPolicy
        if ($value -and $value -ne 'Undefined') { return $value }
    }
    if ($PSVersionTable.PSEdition -eq 'Core') { return 'RemoteSigned' }
    return 'Restricted'
}
$policy = Get-PersistentPolicy
if (-not $NoCompletion -and $policy -in @('Restricted', 'AllSigned')) {
    Write-Warning "A política de execução ($policy) não carrega o perfil; a completação com Tab não foi ativada. Rode este script no PowerShell 7 ou ajuste com: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned"
    $NoCompletion = $true
}
if (-not $NoCompletion) {
    $present = (Test-Path -LiteralPath $ProfilePath) -and
        (Select-String -LiteralPath $ProfilePath -SimpleMatch $ProfileLine -Quiet)
    if (-not $present -and $PSCmdlet.ShouldProcess($ProfilePath, 'Ativar a completação com Tab')) {
        $folder = Split-Path -Parent $ProfilePath
        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
        Add-Content -LiteralPath $ProfilePath -Value @('', $ProfileComment, $ProfileLine) -Encoding UTF8
    }
}

if (-not $WhatIfPreference) {
    & $target version
    Write-Host "Pronto. Abra um terminal novo e rode: qypher help"
}
