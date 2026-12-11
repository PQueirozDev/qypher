# Qypher: instalador de uma linha para Windows (PowerShell 5.1 e 7), sem administrador.
#
#   irm https://qypher.pqueirozdev.com.br/install.ps1 | iex
#
# O que faz: baixa o qypher.exe da release mais recente no GitHub
# (github.com/PQueirozDev/qypher), confere o SHA-256 publicado junto, instala em
# %LOCALAPPDATA%\Programs\Qypher\bin, coloca essa pasta no PATH do usuário e ativa a
# completação com Tab no perfil do PowerShell. Leia antes de rodar: é este arquivo inteiro.
#
# Opções, em variáveis de ambiente antes do comando:
#   $env:QYPHER_VERSION = '0.1.8'        instala uma versão específica
#   $env:QYPHER_INSTALL_DIR = 'D:\bin'   outra pasta de instalação
#   $env:QYPHER_NO_PATH = '1'            não altera o PATH do usuário
#   $env:QYPHER_NO_COMPLETION = '1'      não altera o perfil do PowerShell
#
# Para remover tudo (arquivo, PATH e linha do perfil):
#   & ([scriptblock]::Create((irm https://qypher.pqueirozdev.com.br/install.ps1))) -Uninstall
#
# Tudo roda num escopo próprio: nenhuma variável ou preferência fica na sua sessão.
& {
    param(
        [string]$Version = $env:QYPHER_VERSION,
        [string]$InstallDir = $env:QYPHER_INSTALL_DIR,
        [switch]$NoPath,
        [switch]$NoCompletion,
        [switch]$Uninstall,
        # Outra origem com a mesma estrutura das releases do GitHub (espelhos e testes).
        [string]$Source = $env:QYPHER_DOWNLOAD_URL
    )

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $Repo = 'https://github.com/PQueirozDev/qypher/releases'
    $Asset = 'qypher-windows-x64.exe'
    $ProfileLine = 'if (Get-Command qypher -ErrorAction SilentlyContinue) { qypher completion powershell | Out-String | Invoke-Expression }'
    $ProfileComment = '# qypher: Tab completion'

    function Test-Flag([string]$Value) {
        return [bool]$Value -and $Value -ne '0' -and $Value -ne 'false'
    }

    function Write-Step([string]$Text) {
        Write-Host "  $Text"
    }

    function Get-UserPath {
        # Valor bruto: entradas como %USERPROFILE%\bin continuam sem expandir.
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
        # Avisa o Windows (e os terminais abertos depois) que o ambiente mudou.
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

    # Política que vale ao abrir um terminal novo (a deste processo não importa).
    function Get-PersistentPolicy {
        $list = Get-ExecutionPolicy -List
        foreach ($scope in 'MachinePolicy', 'UserPolicy', 'CurrentUser', 'LocalMachine') {
            $value = [string]($list | Where-Object { [string]$_.Scope -eq $scope }).ExecutionPolicy
            if ($value -and $value -ne 'Undefined') { return $value }
        }
        if ($PSVersionTable.PSEdition -eq 'Core') { return 'RemoteSigned' }
        return 'Restricted'
    }

    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        Write-Host 'Este instalador é para Windows. No Linux e no macOS, rode:'
        Write-Host '  curl -fsSL https://qypher.pqueirozdev.com.br/install.sh | sh'
        return
    }
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'O qypher precisa do Windows de 64 bits.'
    }

    if (Test-Flag $env:QYPHER_NO_PATH) { $NoPath = $true }
    if (Test-Flag $env:QYPHER_NO_COMPLETION) { $NoCompletion = $true }
    if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\Qypher\bin' }
    if (-not $Source) { $Source = $Repo }
    $Source = $Source.TrimEnd('/')
    $Target = Join-Path $InstallDir 'qypher.exe'
    $ProfilePath = $PROFILE.CurrentUserAllHosts

    if ($Uninstall) {
        if (Test-Path -LiteralPath $Target) {
            try {
                Remove-Item -LiteralPath $Target -Force
            } catch {
                throw 'Não deu para apagar o qypher.exe: feche os terminais que estão com o qypher aberto e rode de novo.'
            }
            Write-Step "Removido: $Target"
        }
        # Pastas vazias: a de instalação e, no caminho padrão, a "Qypher" acima dela.
        $folders = @($InstallDir)
        $parent = Split-Path -Parent $InstallDir
        if ((Split-Path -Leaf $parent) -eq 'Qypher') { $folders += $parent }
        foreach ($folder in $folders) {
            if ((Test-Path -LiteralPath $folder) -and -not (Get-ChildItem -LiteralPath $folder -Force | Select-Object -First 1)) {
                Remove-Item -LiteralPath $folder -Force
            }
        }
        if (-not $NoPath) {
            $entries = Get-PathEntries (Get-UserPath)
            $kept = @($entries | Where-Object { -not (Test-SamePath $_ $InstallDir) })
            if ($kept.Count -ne $entries.Count) {
                Set-UserPath ($kept -join ';')
                Write-Step 'Pasta retirada do PATH do usuário.'
            }
        }
        if (-not $NoCompletion -and (Test-Path -LiteralPath $ProfilePath)) {
            $lines = @(Get-Content -LiteralPath $ProfilePath)
            $kept = @($lines | Where-Object { $_ -ne $ProfileLine -and $_ -ne $ProfileComment })
            if ($kept.Count -ne $lines.Count) {
                Set-Content -LiteralPath $ProfilePath -Value $kept -Encoding UTF8
                Write-Step 'Completação com Tab retirada do perfil.'
            }
        }
        Write-Host 'qypher removido.'
        return
    }

    if ($PSVersionTable.PSEdition -ne 'Core') {
        # Windows PowerShell 5.1 em sistemas antigos não liga o TLS 1.2 sozinho.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    if ($Version) {
        $Version = $Version.TrimStart('v', 'V')
        $base = "$Source/download/v$Version"
        $label = "v$Version"
    } else {
        $base = "$Source/latest/download"
        $label = 'mais recente'
    }

    Write-Host ''
    Write-Host "Instalando o qypher ($label)"
    $temp = Join-Path ([IO.Path]::GetTempPath()) ('qypher-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null
    try {
        $download = Join-Path $temp 'qypher.exe'
        $checksum = Join-Path $temp 'qypher.exe.sha256'
        foreach ($pair in @(@("$base/$Asset", $download), @("$base/$Asset.sha256", $checksum))) {
            try {
                Invoke-WebRequest -UseBasicParsing -Uri $pair[0] -OutFile $pair[1]
            } catch {
                $status = $null
                if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
                if ($status -eq 404) {
                    throw "Arquivo não encontrado: $($pair[0]). Essa versão ainda não tem o qypher para Windows; veja as versões em $Repo"
                }
                throw "Falha ao baixar $($pair[0]): $($_.Exception.Message)"
            }
        }
        Write-Step 'Download concluído.'

        $expected = ((Get-Content -LiteralPath $checksum -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
        $actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expected -notmatch '^[0-9a-f]{64}$' -or $expected -ne $actual) {
            throw "O SHA-256 do arquivo baixado não confere com o publicado na release (esperado $expected, recebido $actual). Nada foi instalado."
        }
        Write-Step "SHA-256 conferido: $actual"

        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        try {
            Copy-Item -LiteralPath $download -Destination $Target -Force
        } catch {
            throw 'Não deu para substituir o qypher.exe: feche os terminais que estão com o qypher aberto e rode de novo.'
        }
        # Arquivo baixado da internet: tira a marca que faz o Windows pedir confirmação.
        Unblock-File -LiteralPath $Target
        Write-Step "Instalado em $Target"
    } finally {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }

    if (-not $NoPath) {
        $entries = Get-PathEntries (Get-UserPath)
        if (-not ($entries | Where-Object { Test-SamePath $_ $InstallDir })) {
            Set-UserPath (($entries + $InstallDir) -join ';')
            Write-Step 'Pasta adicionada ao PATH do usuário.'
        }
        # Vale já neste terminal (o PATH do processo é compartilhado com a sua sessão).
        if (-not (Get-PathEntries $env:Path | Where-Object { Test-SamePath $_ $InstallDir })) {
            $env:Path = "$env:Path;$InstallDir"
        }
    }

    if (-not $NoCompletion) {
        $policy = Get-PersistentPolicy
        if ($policy -in @('Restricted', 'AllSigned')) {
            Write-Warning "A política de execução ($policy) não carrega o perfil, então a completação com Tab não foi ativada. Para ativar: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned e rode o instalador de novo."
        } else {
            $present = (Test-Path -LiteralPath $ProfilePath) -and
                (Select-String -LiteralPath $ProfilePath -SimpleMatch $ProfileLine -Quiet)
            if (-not $present) {
                $folder = Split-Path -Parent $ProfilePath
                if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
                Add-Content -LiteralPath $ProfilePath -Value @('', $ProfileComment, $ProfileLine) -Encoding UTF8
                Write-Step 'Completação com Tab ativada para os próximos terminais.'
            }
        }
    }

    Write-Host ''
    & $Target version
    Write-Host ''
    if ($NoPath) {
        Write-Host "Pronto. Rode com: & '$Target'"
    } else {
        Write-Host 'Pronto. Digite qypher para começar.'
    }
} @args
