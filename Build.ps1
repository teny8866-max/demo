param(
    [string]$PythonExe = 'D:\.codex\deps\roxy-helper-venv\Scripts\python.exe',
    [string]$OutputRoot = 'D:\.codex\work\20261206-zhikeai-api-integration\build-output-310',
    [string]$McpRuntime = ''
)
$ErrorActionPreference = 'Stop'
$taskDir = $PSScriptRoot
$env:TEMP = 'D:\.codex\tmp'
$env:TMP = $env:TEMP
$env:PYTHONUTF8 = '1'
$env:PYINSTALLER_CONFIG_DIR = 'D:\.codex\cache\pyinstaller-nex-complete'
if (-not $McpRuntime) { $McpRuntime = Join-Path $taskDir 'nex-mcp-runtime' }
if (-not (Test-Path -LiteralPath $mcpRuntime)) {
    $mcpRuntime = Join-Path $taskDir '..\_internal\nex-mcp-runtime'
}
if (-not (Test-Path -LiteralPath (Join-Path $mcpRuntime 'node.exe'))) {
    throw 'Bundled NEX MCP runtime is missing.'
}
$arguments = @(
    '-m', 'PyInstaller', '--noconfirm', '--onedir', '--windowed',
    '--name', 'RoxyAutomation', '--distpath', $OutputRoot,
    '--workpath', (Join-Path $taskDir 'build'), '--specpath', $taskDir,
    '--version-file', (Join-Path $taskDir 'version-info.txt'),
    '--add-data', ($mcpRuntime + ';nex-mcp-runtime'),
    '--paths', $taskDir, '--runtime-hook', (Join-Path $taskDir 'runtime_paths.py'),
    '--collect-all', 'rapidocr', '--collect-all', 'onnxruntime',
    '--collect-all', 'omegaconf', '--collect-all', 'shapely',
    '--copy-metadata', 'rapidocr', '--copy-metadata', 'onnxruntime',
    '--copy-metadata', 'websocket-client'
)
foreach ($module in @('direct_steps', 'completed_window', 'nex_mcp', 'window_reset',
    'nex_backend', 'nex_check', 'cryptography.hazmat.primitives.ciphers.aead',
    'browser_backend', 'simprint_smoke', 'automation_gui', 'roxy_helper',
    'browser_pickup', 'github_signup', 'account_records', 'flow_progress',
    'secret_store', 'vm_bridge', 'vm_link', 'websocket', 'workbuddy_oauth',
    'mailbox_costs', 'oauth_config', 'get_oauth_url', 'usage_history',
    'pickup_annotations', 'mailbox_source', 'pickup_source', 'multi_window',
    'mailbox_annotations', 'mailbox_invalid', 'window_layout', 'zhike_api', 'zhike_ui')) {
    $arguments += @('--hidden-import', $module)
}
foreach ($module in @('playwright', 'greenlet', 'matplotlib', 'scipy', 'pandas', 'torch', 'tensorflow')) {
    $arguments += @('--exclude-module', $module)
}
$arguments += (Join-Path $taskDir 'roxy_helper.py')
& $PythonExe @arguments
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }
