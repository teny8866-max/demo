$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
$exe = Join-Path $base 'RoxyAutomation.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw 'RoxyAutomation.exe was not found. Extract and keep the entire folder together.'
}
$runtimeData = Join-Path $base 'data'
New-Item -ItemType Directory -Path $runtimeData -Force | Out-Null
$env:ROXY_DATA_DIR = $runtimeData
$env:ROXY_BRIDGE_DIR = Join-Path $runtimeData 'bridge'
$env:TEMP = $runtimeData
$env:TMP = $runtimeData
$agent = Start-Process -FilePath $exe -ArgumentList '--guest-agent' -WorkingDirectory $base -WindowStyle Hidden -PassThru
$deadline = [DateTime]::UtcNow.AddSeconds(20)
$heartbeatFile = Join-Path $env:ROXY_BRIDGE_DIR 'heartbeat.json'
do {
    Start-Sleep -Milliseconds 300
    if (Test-Path -LiteralPath $heartbeatFile) {
        try {
            $heartbeat = Get-Content -LiteralPath $heartbeatFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $age = ([DateTime]::UtcNow - (Get-Item -LiteralPath $heartbeatFile).LastWriteTimeUtc).TotalSeconds
            if ($age -lt 8 -and $heartbeat.body.pid -eq $agent.Id) { exit 0 }
        } catch {}
    }
    $agent.Refresh()
} while (-not $agent.HasExited -and [DateTime]::UtcNow -lt $deadline)
if (Test-Path -LiteralPath $heartbeatFile) {
    $age = ([DateTime]::UtcNow - (Get-Item -LiteralPath $heartbeatFile).LastWriteTimeUtc).TotalSeconds
    if ($age -lt 8) { exit 0 }
}
$message = 'The agent did not become ready. If another helper agent is running, stop it using its own installation first. Existing tasks have not been stopped.'
$message | Set-Content -LiteralPath (Join-Path $runtimeData 'guest-startup-error.txt') -Encoding UTF8
throw $message
