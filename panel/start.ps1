[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "start", "down", "stop", "status", "ps")]
    [string]$Action = "up",

    [ValidateSet("all", "none", "juice-shop", "crapi", "dvwa", "webgoat", "pygoat")]
    [string]$Target = "all",

    [Parameter(Position = 1)]
    [string]$CrapiDir = ""
)

$ErrorActionPreference = "Stop"

$PanelDir = $PSScriptRoot
$RootDir = Split-Path -Parent $PanelDir

if ([string]::IsNullOrWhiteSpace($CrapiDir)) {
    if ($env:CRAPI_DIR) {
        $CrapiDir = $env:CRAPI_DIR
    } else {
        $CrapiDir = Join-Path $RootDir "crAPI-main"
    }
}

$CrapiDockerDir = Join-Path $CrapiDir "deploy\docker"
$SpecsDir = Join-Path $PanelDir "api-specs"
$ReportsDir = Join-Path $PanelDir "reports"
$BaseServices = @("panel", "scanner-nuclei", "scanner-nikto", "scanner-zap", "scanner-wapiti", "scanner-strix")

$CrapiContainers = @(
    "postgresdb",
    "mongodb",
    "chromadb",
    "mailhog",
    "api.mypremiumdealership.com",
    "crapi-identity",
    "crapi-community",
    "crapi-workshop",
    "crapi-chatbot",
    "crapi-web"
)

function Get-ContainerEngine {
    if (Get-Command podman -ErrorAction SilentlyContinue) {
        return "podman"
    }
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        return "docker"
    }
    throw "Nie znaleziono ani 'podman', ani 'docker' w PATH."
}

function Initialize-PodmanEnvironment {
    try {
        $machineInfo = podman machine list --format "{{.Name}}|{{.Running}}" 2>$null
        if ($LASTEXITCODE -eq 0 -and $machineInfo) {
            $running = $machineInfo | Where-Object { $_ -match "\|true$" }
            if (-not $running) {
                Write-Host "Uruchamianie maszyny Podman..." -ForegroundColor Yellow
                podman machine start
                if ($LASTEXITCODE -ne 0) {
                    Write-Warning "Nie udalo sie uruchomic maszyny Podman automatycznie. Sprawdz: podman machine list"
                }
            }
        }
    } catch {
        Write-Warning "Nie udalo sie sprawdzic statusu podman machine: $($_.Exception.Message)"
    }

    if (-not $env:PODMAN_SOCK) {
        $sock = $null
        try {
            $rawSock = podman info --format "{{.Host.RemoteSocket.Path}}" 2>$null
            if ($LASTEXITCODE -eq 0 -and $rawSock) {
                $candidate = ($rawSock | Select-Object -First 1).Trim()
                if ($candidate -and ($candidate -notmatch "^npipe://") -and ($candidate -match "^/")) {
                    $sock = $candidate
                }
            }
        } catch {}

        if (-not $sock) {
            $sock = "/run/podman/podman.sock"
            try {
                $rootless = podman info --format "{{.Host.Security.Rootless}}" 2>$null
                if ($LASTEXITCODE -eq 0 -and ($rootless -match "true")) {
                    $sock = "/run/user/1000/podman/podman.sock"
                }
            } catch {}
        }

        $env:PODMAN_SOCK = $sock
    }
    Write-Host "Gniazdo kontenerow (PODMAN_SOCK): $env:PODMAN_SOCK" -ForegroundColor DarkGray
}

function Sync-CrapiSpecs {
    New-Item -ItemType Directory -Force -Path $SpecsDir | Out-Null
    New-Item -ItemType Directory -Force -Path $ReportsDir | Out-Null

    if (Test-Path $CrapiDir) {
        $spec1 = Join-Path $CrapiDir "openapi-spec\crapi-openapi-spec.json"
        $spec2 = Join-Path $CrapiDir "openapi-spec\crapi-openapi-spec-original.json"
        $postman = Join-Path $CrapiDir "postman_collections\crAPI.postman_collection.json"

        if (Test-Path $spec1) { Copy-Item -Force $spec1 $SpecsDir }
        if (Test-Path $spec2) { Copy-Item -Force $spec2 $SpecsDir }
        if (Test-Path $postman) { Copy-Item -Force $postman $SpecsDir }
    } else {
        Write-Warning "Nie znaleziono katalogu crAPI pod '$CrapiDir' - pomijam kopiowanie specyfikacji."
    }
}

function Remove-ForeignCrapiContainers {
    param([string]$Engine)

    foreach ($name in $CrapiContainers) {
        $exists = $false
        if ($Engine -eq "podman") {
            podman container exists $name 2>$null
            $exists = ($LASTEXITCODE -eq 0)
        } else {
            $id = docker ps -aq -f "name=^$name$" 2>$null
            $exists = -not [string]::IsNullOrWhiteSpace($id)
        }

        if ($exists) {
            $proj = ""
            try {
                if ($Engine -eq "podman") {
                    $proj = (podman inspect --format '{{index .Config.Labels "io.podman.compose.project"}}' $name 2>$null)
                } else {
                    $proj = (docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' $name 2>$null)
                }
            } catch {}

            if ($proj -ne "crapi") {
                Write-Host "Usuwanie starego kontenera '$name' (projekt: '$proj') przed startem crAPI..." -ForegroundColor Yellow
                & $Engine rm -f $name | Out-Null
            }
        }
    }
}

function Ensure-DastNetwork {
    param([string]$Engine)

    if ($Engine -eq "podman") {
        podman network exists dast-net 2>$null
        if ($LASTEXITCODE -ne 0) {
            podman network create dast-net | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Nie udalo sie utworzyc sieci dast-net." }
        }
    } else {
        $net = docker network ls --filter "name=^dast-net$" --format "{{.Name}}" 2>$null
        if ($net -ne "dast-net") {
            docker network create dast-net | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Nie udalo sie utworzyc sieci dast-net." }
        }
    }
}

function Invoke-Compose {
    param(
        [string]$Engine,
        [string]$WorkingDir,
        [string[]]$ComposeArgs
    )

    Push-Location $WorkingDir
    try {
        & $Engine compose @ComposeArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Polecenie '$Engine compose $($ComposeArgs -join ' ')' zakonczylo sie kodem $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
}

$Engine = Get-ContainerEngine
if ($Engine -eq "podman") {
    Initialize-PodmanEnvironment
} else {
    if (-not $env:PODMAN_SOCK) {
        $env:PODMAN_SOCK = "//var/run/docker.sock"
    }
}

$NormalizedAction = switch ($Action) {
    "start" { "up" }
    "stop"  { "down" }
    "ps"    { "status" }
    default { $Action }
}

switch ($NormalizedAction) {
    "up" {
        Sync-CrapiSpecs
        Ensure-DastNetwork -Engine $Engine

        if ($Target -eq "none") {
            Write-Host "[1/1] Uruchamianie panelu oraz skanerow (bez aplikacji docelowych)..." -ForegroundColor Cyan
            $upArgs = @("up", "-d", "--build") + $BaseServices
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs $upArgs
        } elseif ($Target -eq "juice-shop") {
            Write-Host "[1/1] Uruchamianie panelu, skanerow oraz samego Juice Shop..." -ForegroundColor Cyan
            $upArgs = @("up", "-d", "--build") + $BaseServices + @("target-juice-shop")
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs $upArgs
        } elseif ($Target -eq "dvwa") {
            Write-Host "[1/1] Uruchamianie panelu, skanerow oraz samego DVWA..." -ForegroundColor Cyan
            $upArgs = @("up", "-d", "--build") + $BaseServices + @("target-dvwa-db", "target-dvwa")
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs $upArgs
        } elseif ($Target -eq "webgoat") {
            Write-Host "[1/1] Uruchamianie panelu, skanerow oraz samego WebGoat..." -ForegroundColor Cyan
            $upArgs = @("up", "-d", "--build") + $BaseServices + @("target-webgoat")
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs $upArgs
        } elseif ($Target -eq "pygoat") {
            Write-Host "[1/1] Uruchamianie panelu, skanerow oraz samego PyGoat..." -ForegroundColor Cyan
            $upArgs = @("up", "-d", "--build") + $BaseServices + @("target-pygoat")
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs $upArgs
        } elseif ($Target -eq "crapi") {
            Write-Host "[1/2] Uruchamianie panelu oraz skanerow (bez innych celow)..." -ForegroundColor Cyan
            $upArgs = @("up", "-d", "--build") + $BaseServices
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs $upArgs

            $crapiCompose = Join-Path $CrapiDockerDir "docker-compose.yml"
            if (Test-Path $crapiCompose) {
                Remove-ForeignCrapiContainers -Engine $Engine
                Write-Host "[2/2] Uruchamianie crAPI i podlaczanie do sieci dast-net..." -ForegroundColor Cyan
                $env:TLS_ENABLED = "false"
                Invoke-Compose -Engine $Engine -WorkingDir $CrapiDockerDir -ComposeArgs @("-p", "crapi", "up", "-d")
            } else {
                throw "Nie znaleziono pliku '$crapiCompose'."
            }
        } else {
            Write-Host "[1/2] Uruchamianie panelu, aplikacji webowych oraz skanerow..." -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("up", "-d", "--build")

            $crapiCompose = Join-Path $CrapiDockerDir "docker-compose.yml"
            if (Test-Path $crapiCompose) {
                Remove-ForeignCrapiContainers -Engine $Engine
                Write-Host "[2/2] Uruchamianie crAPI i podlaczanie do sieci dast-net..." -ForegroundColor Cyan
                $env:TLS_ENABLED = "false"
                Invoke-Compose -Engine $Engine -WorkingDir $CrapiDockerDir -ComposeArgs @("-p", "crapi", "up", "-d")
            } else {
                throw "Nie znaleziono pliku '$crapiCompose'."
            }
        }

        Write-Host ""
        Write-Host "Uruchomiono (tryb celu: $Target):" -ForegroundColor Green
        Write-Host "  Panel DAST:  http://127.0.0.1:8000"
        Write-Host "  OWASP ZAP:   http://127.0.0.1:8000/zap/ (lub http://127.0.0.1:8080/zap/)"
        if ($Target -eq "all" -or $Target -eq "dvwa") {
            Write-Host "  DVWA:        http://127.0.0.1:4280"
        }
        if ($Target -eq "all" -or $Target -eq "webgoat") {
            Write-Host "  WebGoat:     http://127.0.0.1:8081/WebGoat"
            Write-Host "  WebWolf:     http://127.0.0.1:9090/WebWolf"
        }
        if ($Target -eq "all" -or $Target -eq "pygoat") {
            Write-Host "  PyGoat:      http://127.0.0.1:8001"
        }
        if ($Target -eq "all" -or $Target -eq "crapi") {
            Write-Host "  crAPI Web:   http://127.0.0.1:8888"
            Write-Host "  MailHog:     http://127.0.0.1:8025"
        }
        Write-Host ""
        Write-Host "Uwaga: ZAP (Webswing) oraz mikroserwisy crAPI potrzebuja ok. 15-60s na pelny start."
    }

    "down" {
        $crapiCompose = Join-Path $CrapiDockerDir "docker-compose.yml"
        if ($Target -eq "juice-shop") {
            Write-Host "Zatrzymywanie samego Juice Shop..." -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("stop", "target-juice-shop")
        } elseif ($Target -eq "dvwa") {
            Write-Host "Zatrzymywanie samego DVWA..." -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("stop", "target-dvwa", "target-dvwa-db")
        } elseif ($Target -eq "webgoat") {
            Write-Host "Zatrzymywanie samego WebGoat..." -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("stop", "target-webgoat")
        } elseif ($Target -eq "pygoat") {
            Write-Host "Zatrzymywanie samego PyGoat..." -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("stop", "target-pygoat")
        } elseif ($Target -eq "crapi") {
            if (Test-Path $crapiCompose) {
                Write-Host "Zatrzymywanie samego crAPI..." -ForegroundColor Cyan
                Invoke-Compose -Engine $Engine -WorkingDir $CrapiDockerDir -ComposeArgs @("-p", "crapi", "down")
            }
        } else {
            if (Test-Path $crapiCompose) {
                Write-Host "[1/2] Zatrzymywanie crAPI..." -ForegroundColor Cyan
                Invoke-Compose -Engine $Engine -WorkingDir $CrapiDockerDir -ComposeArgs @("-p", "crapi", "down")
            }
            Write-Host "[2/2] Zatrzymywanie panelu i skanerow..." -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("down")
        }
    }

    "status" {
        Write-Host "=== Panel i skanery ===" -ForegroundColor Cyan
        Invoke-Compose -Engine $Engine -WorkingDir $PanelDir -ComposeArgs @("ps")
        $crapiCompose = Join-Path $CrapiDockerDir "docker-compose.yml"
        if (Test-Path $crapiCompose) {
            Write-Host ""
            Write-Host "=== crAPI ===" -ForegroundColor Cyan
            Invoke-Compose -Engine $Engine -WorkingDir $CrapiDockerDir -ComposeArgs @("-p", "crapi", "ps")
        }
    }
}
