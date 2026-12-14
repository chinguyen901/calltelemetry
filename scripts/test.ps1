# Windows entry point for the tests. See docs/testing.md.
#
#   .\scripts\test.ps1              unit: gofmt, go vet, Go tests without services, coverage
#   .\scripts\test.ps1 integration  every Go test against throwaway PostgreSQL + Redis
#   .\scripts\test.ps1 e2e          dashboard build + Playwright smoke tests
#   .\scripts\test.ps1 all          unit, then integration, then e2e
#
# integration runs scripts/test.sh inside WSL (distro from $env:WSL_DISTRO,
# default Ubuntu), because Docker lives there and Windows cannot reach the
# containers' ports directly.
param([ValidateSet('unit', 'integration', 'e2e', 'all')][string]$Mode = 'unit')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
New-Item -ItemType Directory -Force .cache | Out-Null

function Invoke-Checked([scriptblock]$Command) {
    # Judge native tools by exit code only: Windows PowerShell 5.1 turns any
    # line they write to stderr into a terminating error under 'Stop' when
    # the output is captured (CI logs, redirection).
    $ErrorActionPreference = 'Continue'
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "command failed with exit code $LASTEXITCODE" }
}

function Invoke-Unit {
    Write-Host '== gofmt'
    $unformatted = gofmt -l cmd internal examples
    if ($unformatted) { $unformatted; throw 'files are not gofmt-formatted' }
    Write-Host '== go vet'
    Invoke-Checked { go vet ./... }
    Write-Host '== go test (unit)'
    Invoke-Checked { go test -count=1 '-coverprofile=.cache/coverage.out' ./... }
    go tool cover '-func=.cache/coverage.out' | Select-Object -Last 1
}

function Invoke-Integration {
    $distro = if ($env:WSL_DISTRO) { $env:WSL_DISTRO } else { 'Ubuntu' }
    $path = (wsl -d $distro -- wslpath -a $root.Replace([char]92, [char]47)).Trim()
    Invoke-Checked { wsl -d $distro -- bash -lc "cd '$path' && bash scripts/test.sh integration" }
}

function Invoke-E2E {
    Push-Location dashboard
    try {
        Invoke-Checked { pnpm install --frozen-lockfile }
        Invoke-Checked { pnpm exec playwright install chromium }
        Invoke-Checked { pnpm e2e }
    } finally { Pop-Location }
}

switch ($Mode) {
    'unit' { Invoke-Unit }
    'integration' { Invoke-Integration }
    'e2e' { Invoke-E2E }
    'all' { Invoke-Unit; Invoke-Integration; Invoke-E2E }
}
