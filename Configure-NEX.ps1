param([int]$Port = 0, [string]$Workspace = '')
$ErrorActionPreference = 'Stop'
Write-Host 'Run this on the same Windows computer as NEX. Enable OpenAPI on the NEX API MCP page first.'
Write-Host 'This saves a local encrypted connection only. It does not connect, open windows, or start workflows.'
$secret = Read-Host 'NEX API key (hidden)' -AsSecureString
$pointer = [IntPtr]::Zero
$raw = $null
try {
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
    $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    if ([string]::IsNullOrWhiteSpace($key) -or $key.Length -lt 8 -or $key.Length -gt 8192 -or $key -match '[\r\n\x00]') {
        throw 'The API key format is invalid.'
    }
    if ($Port -eq 0) {
        $portText = Read-Host 'NEX API port shown on the API MCP page'
        if (-not [int]::TryParse($portText, [ref]$Port)) { throw 'The API port must be a number.' }
    }
    if ($Port -lt 1 -or $Port -gt 65535) { throw 'The API port must be between 1 and 65535.' }
    if (-not $Workspace) { $Workspace = Read-Host 'Workspace ID (Enter for the current workspace)' }
    if ($Workspace -and $Workspace -notmatch '^[A-Za-z0-9._-]{1,128}$') { throw 'The workspace ID is invalid.' }
    Add-Type -AssemblyName System.Security
    $plain = @{ key=$key; port=$Port; team_id=$Workspace; owner_hash=''; store_root='guest-local' } | ConvertTo-Json -Compress
    $raw = [Text.Encoding]::UTF8.GetBytes($plain)
    $encrypted = [Security.Cryptography.ProtectedData]::Protect($raw, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $localRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'NexBrowserHelper'
    New-Item -ItemType Directory -Path $localRoot -Force | Out-Null
    $path = Join-Path $localRoot 'connection.bin'
    if (Test-Path -LiteralPath $path) {
        Copy-Item -LiteralPath $path -Destination ($path + '.previous-' + [DateTime]::Now.ToString('yyyyMMddHHmmssfff'))
    }
    [IO.File]::WriteAllBytes($path, $encrypted)
    Write-Host 'Saved. Set the same API port in the helper, or use auto. No browser or workflow has been started.'
} finally {
    if ($raw) { [Array]::Clear($raw, 0, $raw.Length) }
    $key = $null
    $plain = $null
    if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
    if ($secret) { $secret.Dispose() }
}
