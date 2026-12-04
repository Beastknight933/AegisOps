<#
.SYNOPSIS
  Launch the complete AegisOps stack locally on Windows (or WSL TrueForge):
    1. Initialize synthetic payment-service 4-commit repo + 6,800-line logs
    2. Start observability-mcp (:8792), git-deploy-mcp (:8793), local_zep_memory (:8794)
    3. Start TrueForge server (:8790) with OUTBOUND_URL_ALLOWED_HOSTS configured for localhost
    4. Bootstrap models, MCP servers, memory, skills, and `aegisops-sre` agent
    5. Start AegisOps Web UI (:5173)
#>

param(
  [switch]$NoWeb,
  [switch]$Reset
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# Load .env if present
if (Test-Path ".env") {
  Get-Content ".env" | ForEach-Object {
    $line = $_.Trim()
    if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
      $idx = $line.IndexOf("=")
      $k = $line.Substring(0, $idx).Trim()
      $v = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
      if (-not (Test-Path "env:$k") -or -not (Get-Item "env:$k").Value) {
        Set-Item -Path "env:$k" -Value $v
      }
    }
  }
}

Write-Host "[1/5] Initializing synthetic payment-service repo & 6,800-line logs..." -ForegroundColor Cyan
if ($Reset) {
  python scripts/init_demo_repo.py
} else {
  python scripts/init_demo_repo.py --no-reset
}

$logDir = Join-Path $Root ".aegisops\logs"
New-Item -ItemType Directory -Force $logDir | Out-Null

$procs = @()
try {
  Write-Host "[2/5] Starting observability-mcp (:8792), git-deploy-mcp (:8793), local_zep_memory (:8794)..." -ForegroundColor Cyan
  $procs += Start-Process python -ArgumentList "mcp_servers/observability_mcp/server.py" -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $logDir "obs-mcp.log") -RedirectStandardError (Join-Path $logDir "obs-mcp.err.log") -PassThru -NoNewWindow
  $procs += Start-Process python -ArgumentList "mcp_servers/git_deploy_mcp/server.py" -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $logDir "git-mcp.log") -RedirectStandardError (Join-Path $logDir "git-mcp.err.log") -PassThru -NoNewWindow
  $procs += Start-Process python -ArgumentList "services/local_zep_memory/server.py" -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $logDir "zep-mem.log") -RedirectStandardError (Join-Path $logDir "zep-mem.err.log") -PassThru -NoNewWindow

  Write-Host "[3/5] Starting TrueForge server (:8790)..." -ForegroundColor Cyan
  $env:HOST = "127.0.0.1"
  $env:OUTBOUND_URL_ALLOWED_HOSTS = '["localhost","127.0.0.1"]'
  $procs += Start-Process cmd.exe -ArgumentList "/c", "npx @truefoundry/trueforge@latest --port 8790" -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $logDir "trueforge.log") -RedirectStandardError (Join-Path $logDir "trueforge.err.log") -PassThru -NoNewWindow

  Write-Host "[4/5] Bootstrapping TrueForge providers, MCPs, Memory, Skills & aegisops-sre agent..." -ForegroundColor Cyan
  node scripts/bootstrap_trueforge.mjs

  if (-not $NoWeb) {
    Write-Host "[5/5] Starting AegisOps Web Command Center (:5173)..." -ForegroundColor Cyan
    $procs += Start-Process cmd.exe -ArgumentList "/c", "npm --workspace=apps/web run dev" -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $logDir "web.log") -RedirectStandardError (Join-Path $logDir "web.err.log") -PassThru -NoNewWindow
    Write-Host "`nAegisOps Ready:" -ForegroundColor Green
    Write-Host "  Command Center UI : http://localhost:5173"
    Write-Host "  TrueForge Chat UI : http://localhost:8790"
    Write-Host "  Run SDK CLI Demo  : npm run demo"
    Write-Host "  Press Ctrl+C or Enter to stop all background services."
    Read-Host "Press Enter to shut down AegisOps services" | Out-Null
  } else {
    Write-Host "`nBackend stack ready (TrueForge :8790, MCPs :8792/:8793, Zep :8794)." -ForegroundColor Green
    Read-Host "Press Enter to shut down AegisOps services" | Out-Null
  }
} finally {
  Write-Host "`nStopping AegisOps background processes..." -ForegroundColor Yellow
  foreach ($p in $procs) {
    if ($p -and -not $p.HasExited) {
      cmd.exe /c "taskkill /F /T /PID $($p.Id) >nul 2>&1"
    }
  }
}
