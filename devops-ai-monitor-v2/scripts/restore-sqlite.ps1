param(
    [Parameter(Mandatory=$true)]
    [string]$BackupFile,
    [string]$ComposeService = "devops-ai-monitor"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $BackupFile)) {
    throw "Backup file not found: $BackupFile"
}

$resolved = (Resolve-Path $BackupFile).Path
$wasRunning = (docker inspect -f "{{.State.Running}}" $ComposeService 2>$null) -eq "true"

if ($wasRunning) {
    Write-Output "Stopping $ComposeService before SQLite restore..."
    docker compose stop $ComposeService | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to stop $ComposeService" }
}

try {
    docker compose run --rm --no-deps -T --entrypoint python -v "${resolved}:/tmp/incidents-restore.db:ro" $ComposeService -c "import os, sqlite3; [os.remove(p) for p in ('/data/incidents.db-wal', '/data/incidents.db-shm') if os.path.exists(p)]; source=sqlite3.connect('file:/tmp/incidents-restore.db?mode=ro', uri=True); target=sqlite3.connect('/data/incidents.db'); source.backup(target); target.close(); source.close(); db=sqlite3.connect('/data/incidents.db'); result=db.execute('PRAGMA integrity_check').fetchone()[0]; db.close(); print(result); raise SystemExit(0 if result == 'ok' else 1)"
    if ($LASTEXITCODE -ne 0) { throw "SQLite restore or integrity check failed" }
} finally {
    if ($wasRunning) {
        Write-Output "Restarting $ComposeService..."
        docker compose start $ComposeService | Out-Null
    }
}

Write-Output "SQLite database restored safely from $resolved"
