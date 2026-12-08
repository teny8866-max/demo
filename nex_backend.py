"""NexBrowser adapter for existing windows, with local-only credentials and CDP.

Uses the published /browser management contract. It never creates profiles,
changes fingerprints/proxies, clears storage, or runs an account workflow.
"""
from __future__ import annotations

import base64
import ctypes as C
from ctypes import wintypes as W
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlencode, urlsplit
import urllib.error
import urllib.request

from roxy_helper import (DATA, Gate, WorkflowError, process_path, user32,
                         window_text, windows, write_json)

MAX_RESPONSE = 4 * 1024 * 1024
ID_RE = re.compile(r'[A-Za-z0-9._-]{1,128}')


class NexApiError(WorkflowError):
    def __init__(self, message, *, kind, http_status=None, code=None):
        super().__init__(message)
        self.kind, self.http_status, self.code = kind, http_status, code


def _safe_api_text(value, key):
    text = str(value or '').replace(key, '[secret]')
    text = re.sub(r'(?i)Bearer\s+\S+', 'Bearer [secret]', text)
    text = re.sub(r'(?i)(token|api[_-]?key|password|secret|authorization)\s*[:=]\s*[^\s,;]+',
        r'\1=[secret]', text)
    text = re.sub(r'https?://\S+|[\w.+-]+@[\w.-]+|[A-Za-z0-9_-]{24,}', '[redacted]', text)
    return re.sub(r'[\x00-\x1f\x7f]', ' ', text)[:240]


def identifier(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise WorkflowError('NEX 返回的工作空间参数无效，已停止。')
    value = str(value)
    if not ID_RE.fullmatch(value):
        raise WorkflowError('NEX 返回的工作空间参数无效，已停止。')
    return value


def window_route(row):
    """Use an opaque API route from this name lookup, without ID matching."""
    value = row.get('id')
    if isinstance(value, bool) or not isinstance(value, (str, int)) or value == '':
        raise WorkflowError('NEX 未提供同名窗口的接口路由参数，无法调用窗口接口。')
    return str(value)


def parse_api_port(value):
    """None selects live discovery; a number is an authoritative user choice."""
    text = str(value if value is not None else '').strip()
    if text.casefold() in ('', 'auto', '自动'):
        return None
    if not re.fullmatch(r'[0-9]{1,5}', text) or not 1 <= int(text) <= 65535:
        raise ValueError('NEX API 端口请填写 1–65535 的数字，或填写 auto 自动识别。')
    return int(text)


def _read_json(path):
    if path.stat().st_size > MAX_RESPONSE:
        raise ValueError('size')
    return json.loads(path.read_text(encoding='utf-8-sig'))


def _decode_store(path):
    """Read the current user's NEX store without modifying or exporting it."""
    from secret_store import transform
    value = _read_json(path)
    if not isinstance(value, dict):
        raise ValueError('store')
    if value.get('version') != 2:
        if 'algorithm' in value:
            raise ValueError('envelope')
        return value
    raw = base64.b64decode(value['data'], validate=True)
    if value.get('algorithm') == 'electron-safe-storage':
        raw = transform(raw[5:] if raw.startswith(b'DPAPI') else raw, decrypt=True)
    elif value.get('algorithm') == 'device-aes-256-gcm':
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = base64.b64decode(path.with_suffix('.key').read_text().strip(), validate=True)
        raw = AESGCM(key).decrypt(base64.b64decode(value['iv'], validate=True),
            raw + base64.b64decode(value['authTag'], validate=True), None)
    else:
        raise ValueError('envelope')
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError('store')
    return result


def _config_from_store(value, root):
    session = value.get('session') or {}
    api = value.get('openapi') or {}
    if not isinstance(session, dict) or not isinstance(api, dict):
        raise ValueError('store')
    user = session.get('userId') or value.get('userId') or ''
    team = session.get('teamId') or value.get('teamId') or ''
    enabled = api.get('enabled', value.get('openApiEnabled'))
    if enabled is not True:
        raise WorkflowError('请先在 NEX 的“API MCP”页开启本地 OpenAPI。')
    key = api.get('apiKey') or api.get('token') or value.get('openApiToken')
    keys = api.get('apiKeysByUserId') or {}
    if keys:
        if not isinstance(keys, dict) or not user or not isinstance(keys.get(str(user)), str):
            raise ValueError('owner')
        key = keys[str(user)]
    port = api.get('port', value.get('openApiPort', 50000))
    return {'key': key, 'port': port, 'team_id': str(team), 'store_root': str(root),
        'owner_hash': hashlib.sha256(str(user).encode()).hexdigest() if user else ''}


def connection_config(settings):
    """Only the guest obtains the key. Host settings carry no credential."""
    try:
        explicit_port = parse_api_port(settings.get('nex_api_port'))
    except ValueError as exc:
        raise WorkflowError(str(exc)) from None
    raw = str(settings.get('nex_user_data_dir') or 'auto').strip()
    if raw.casefold() == 'auto':
        root = Path(os.environ.get('APPDATA') or Path.home() / 'AppData' / 'Roaming') / 'NexBrowser'
        candidates = [root / 'main-store.json', root / 'config.json',
                      root / 'nex-runtime' / 'main-store.json', root / 'nex-runtime' / 'config.json']
    else:
        root = Path(os.path.expandvars(raw)).expanduser()
        if not root.is_absolute():
            raise WorkflowError('NEX 用户目录请填写 auto 或虚拟机内的完整路径。')
        candidates = [root / 'main-store.json', root / 'config.json']
    current = [p for p in candidates if p.name == 'main-store.json' and p.is_file()]
    existing = current or [p for p in candidates if p.is_file()]
    config = None
    source = 'nex_store'
    if len(existing) > 1:
        raise WorkflowError('发现多份 NEX 配置，请在浏览器设置填写正在使用的 NEX 用户目录。')
    if existing:
        try:
            config = _config_from_store(_decode_store(existing[0]), existing[0].parent)
        except WorkflowError:
            raise
        except Exception:
            # An optional explicitly saved guest connection can cover a newer
            # upstream store format; it is never written by ordinary runs.
            config = None
    if config is None:
        source = 'saved_connection'
        local_root = Path(os.environ.get('NEX_HELPER_LOCAL_DATA') or
            (Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local') / 'NexBrowserHelper'))
        try:
            from secret_store import transform
            path = local_root / 'connection.bin'
            if path.stat().st_size > MAX_RESPONSE:
                raise ValueError('size')
            config = json.loads(transform(path.read_bytes(), decrypt=True))
        except Exception:
            raise WorkflowError('无法读取当前虚拟机用户的 NEX 接口配置。请运行本版“接入 NEX”脚本；密钥只在虚拟机保存。') from None
    try:
        key = config['key']
        port = config['port'] if explicit_port is None else explicit_port
        if not isinstance(key, str) or not 8 <= len(key) <= 8192 or re.search(r'[\r\n\x00]', key):
            raise ValueError('key')
        if type(port) is not int or not 0 < port < 65536:
            raise ValueError('port')
        team = str(settings.get('nex_team_id') or 'auto').strip()
        config['team_id'] = config.get('team_id', '') if team.casefold() == 'auto' else identifier(team)
        config['port'] = port
        config['port_selection'] = 'auto' if explicit_port is None else 'custom'
        config['config_source'] = source
        return config
    except (TypeError, ValueError, KeyError):
        raise WorkflowError('NEX 本地接口的端口或密钥格式无效，请在 NEX 的“API MCP”页核对。') from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise WorkflowError('NEX 本地接口返回重定向，已停止连接。')


def _runtime_api_ports():
    """Read only listening sockets owned by the installed NexBrowser process."""
    script = (
        '[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);'
        '$ErrorActionPreference="Stop";'
        '$nexPids=@(Get-CimInstance Win32_Process -Filter "Name=\'NexBrowser.exe\'" | '
        'Where-Object {$_.ExecutablePath} | Select-Object -ExpandProperty ProcessId);'
        '$apiPorts=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | '
        'Where-Object {$_.OwningProcess -in $nexPids -and $_.LocalAddress -in '
        '@("127.0.0.1","0.0.0.0","::1","::")} | '
        'Select-Object -ExpandProperty LocalPort -Unique);'
        '@{ports=$apiPorts} | ConvertTo-Json -Compress')
    env = dict(os.environ)
    env['PSModulePath'] = str(Path(os.environ.get('SystemRoot', r'C:\Windows')) /
        'System32' / 'WindowsPowerShell' / 'v1.0' / 'Modules')
    try:
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
            capture_output=True, timeout=12, creationflags=subprocess.CREATE_NO_WINDOW, env=env)
        if result.returncode:
            return None
        values = json.loads(result.stdout.decode('utf-8-sig'))['ports']
        if not isinstance(values, list) or any(type(p) is not int or not 1 <= p <= 65535 for p in values):
            return None
        return sorted(set(values))
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        return None


class NexClient:
    def __init__(self, settings=None, gate=None):
        self.settings = dict(settings or {})
        self.gate = gate or Gate()
        self.config = connection_config(self.settings)
        self.port = self.config['port']
        self.team_id = self.config['team_id']
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        if self.config['port_selection'] == 'auto':
            self._select_live_port()

    def _select_live_port(self):
        ports = _runtime_api_ports()
        if ports is None:
            raise WorkflowError('无法自动读取 NEX 当前监听端口，请在“浏览器”页的 API 端口填写 NEX 实际端口。')
        if not ports:
            raise WorkflowError('NEX 尚无可用的本地监听端口，请启动 NEX 并开启 OpenAPI，或自定义 API 端口。')
        configured = self.port
        # A decoded current store is authoritative while its port is listening.
        # A saved connection is only a credential source, never proof of a port.
        if self.config['config_source'] == 'nex_store' and configured in ports:
            return
        ordered = sorted(ports, key=lambda port: (port != configured, port != 45536, port))
        found, failures = [], []
        for port in ordered[:16]:
            self.gate.check()
            self.port = port
            try:
                value = self._call_once('/browser/connection_info', timeout=4)
                if isinstance(value, list):
                    found.append(port)
            except NexApiError as exc:
                failures.append((port, exc))
        if len(found) == 1:
            self.port = found[0]
            self.config['port'] = self.port
            return
        self.port = configured
        if len(found) > 1:
            raise WorkflowError('发现多个可用 NEX API 端口，请在“浏览器”页自定义要使用的端口。')
        meaningful = [exc for port, exc in failures if exc.http_status in (401, 403)
            or exc.kind in ('timeout', 'api')]
        if meaningful:
            raise meaningful[0]
        raise WorkflowError('未能在当前 NEX 监听端口中识别 OpenAPI，请在“浏览器”页填写实际 API 端口。')

    def call(self, route, payload=None, *, query=None, timeout=15):
        if route not in ('/browser/list', '/browser/connection_info', '/browser/open', '/browser/close', '/team/list'):
            raise ValueError('Unsupported NEX operation')
        # Only read-only requests may be repeated. An uncertain open/close must
        # retain its existing checkpoint rather than submit another mutation.
        for attempt in range(2 if payload is None else 1):
            try:
                return self._call_once(route, payload, query=query, timeout=timeout)
            except NexApiError as exc:
                retryable = exc.kind in ('timeout', 'disconnected') or exc.http_status in (429, 502, 503, 504)
                if payload is not None or attempt or not retryable:
                    self._save_api_error(route, payload, exc)
                    raise
                self.gate.wait(1)

    def _save_api_error(self, route, payload, exc):
        try:
            from browser_backend import _directory
            write_json(Path(_directory) / 'nex-api-last-error.json', {
                'version': 1, 'checked_at_unix': time.time(), 'route': route,
                'method': 'GET' if payload is None else 'POST', 'port': self.port,
                'kind': exc.kind, 'http_status': exc.http_status, 'code': exc.code,
                'message': str(exc), 'window_selection': 'name'})
        except (OSError, ValueError, TypeError):
            pass

    def _call_once(self, route, payload=None, *, query=None, timeout=15):
        self.gate.check()
        url = 'http://127.0.0.1:' + str(self.port) + route
        if query:
            url += '?' + urlencode(query)
        request = urllib.request.Request(url, method='GET' if payload is None else 'POST',
            data=None if payload is None else json.dumps(payload).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'token': self.config['key'],
                'Authorization': 'Bearer ' + self.config['key']})
        try:
            with self.opener.open(request, timeout=timeout) as response:
                raw = response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
            hint = ('API 密钥被拒绝，请核对当前用户的 NEX API 密钥' if status in (401, 403) else
                '请求过于频繁' if status == 429 else 'NEX 本地服务返回错误')
            raise NexApiError(f'NEX 本地接口 {route}（端口 {self.port}）返回 HTTP {status}：{hint}。',
                kind='http', http_status=status) from None
        except http.client.HTTPException:
            raise NexApiError(f'NEX 本地接口 {route}（端口 {self.port}）连接中断，未收到完整响应。',
                kind='disconnected') from None
        except (OSError, urllib.error.URLError) as exc:
            reason = getattr(exc, 'reason', exc)
            number = getattr(reason, 'winerror', None) or getattr(reason, 'errno', None)
            if isinstance(reason, TimeoutError) or number in (10060,):
                kind, hint = 'timeout', '请求超时'
            elif number in (10061, 111, 61):
                kind, hint = 'refused', '该端口没有接受连接，请核对 NEX 的 OpenAPI 开关和当前端口'
            else:
                kind, hint = 'disconnected', '连接中断，请核对 NEX 本地服务'
            raise NexApiError(f'NEX 本地接口 {route}（端口 {self.port}）{hint}。', kind=kind) from None
        if len(raw) > MAX_RESPONSE:
            raise NexApiError(f'NEX 本地接口 {route} 返回内容超过大小限制。', kind='response_size')
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError):
            raise NexApiError(f'NEX 本地接口 {route}（端口 {self.port}）返回的不是有效 JSON，请核对当前 API 端口。',
                kind='response_format') from None
        if not isinstance(value, dict) or type(value.get('code')) not in (int, str):
            raise NexApiError(f'NEX 本地接口 {route} 返回格式缺少有效状态码。', kind='response_format')
        code = _safe_api_text(value['code'], self.config['key']) if value['code'] != 0 else '0'
        if value['code'] not in (0, '0'):
            message = _safe_api_text(value.get('msg') or value.get('message'), self.config['key']) or 'NEX 未提供错误说明'
            raise NexApiError(f'NEX 本地接口 {route}（端口 {self.port}）返回错误 {code}：{message}。',
                kind='api', code=code)
        self.gate.check()
        return value.get('data')

    def list_windows(self):
        rows, page = [], 1
        while page <= 100:
            query = {'page': page, 'size': 100}
            if self.team_id:
                query['teamId'] = self.team_id
            value = self.call('/browser/list', query=query, timeout=30)
            if not isinstance(value, dict) or not isinstance(value.get('data'), list):
                raise WorkflowError('NEX 列窗格式不符合正式接口，未尝试打开其他窗口。')
            batch = value['data']
            rows.extend(batch)
            total = value.get('count', value.get('total', len(rows)))
            if type(total) is not int or total < 0 or total > 10000:
                raise WorkflowError('NEX 窗口数量格式异常，已停止。')
            if len(rows) >= total:
                if len(rows) != total:
                    raise WorkflowError('NEX 窗口列表在查询期间变化，请重试连接。')
                break
            if not batch:
                raise WorkflowError('NEX 窗口列表不完整，已停止。')
            page += 1
        if any(not isinstance(row, dict) for row in rows):
            raise WorkflowError('NEX 窗口列表格式无效，已停止。')
        return rows

    def connection(self, name, resolved=None):
        target, team_id = resolved if resolved is not None else resolve_window(self, name)
        # The API requires its current route reference. It is resolved from the
        # name for this request, never compared with a saved browser ID.
        rows = self.call('/browser/connection_info', query={'teamId': team_id,
            'windowId': window_route(target)})
        if not isinstance(rows, list):
            raise WorkflowError('NEX 运行信息格式无效，已停止。')
        if any(not isinstance(row, dict) for row in rows):
            raise WorkflowError('NEX 运行信息格式无效，已停止。')
        found = [row for row in rows if window_name(row) == name]
        if not found and len(rows) == 1 and window_name(rows[0]) is None:
            found = rows
        if len(found) > 1:
            raise WorkflowError('NEX 返回多个同名运行窗口，请使用唯一名称。')
        if rows and not found:
            raise WorkflowError('NEX 运行窗口名称不符或无法唯一确定，请核对窗口名称。')
        return found[0] if found else None


def binding_path(directory):
    return Path(directory) / 'nex-binding.json'


def read_binding(settings, directory):
    path = binding_path(directory)
    if not path.is_file():
        return None
    try:
        value = _read_json(path)
        if not isinstance(value, dict) or type(value.get('version')) is not int or value['version'] not in (1, 2):
            raise ValueError('schema')
        if value.get('profile') != settings.get('profile') or value.get('provider') != 'nex':
            raise ValueError('profile')
        if value['version'] == 2 and value.get('window_name') != settings['profile']:
            raise ValueError('name')
        # Version 1 stored a fixed window_id. It is intentionally ignored when
        # upgrading; only the logical name and original round remain binding.
        return value
    except (OSError, ValueError, TypeError, KeyError, WorkflowError):
        raise WorkflowError('NEX 窗口绑定记录损坏，已保留原窗口；请勿删除 data。') from None


def window_name(row):
    for key in ('windowName', 'name'):
        if isinstance(row.get(key), str) and row[key]:
            return row[key]
    return None


def resolve_window(client, profile, binding=None):
    rows = client.list_windows()
    found = [row for row in rows if window_name(row) == profile]
    if len(found) != 1:
        raise WorkflowError('NEX 找不到唯一的同名窗口，请填写准确且不重复的窗口名称。')
    row = found[0]
    team = row.get('teamId') or client.team_id
    if not team:
        teams = client.call('/team/list')
        if isinstance(teams, dict):
            teams = teams.get('data', teams.get('rows'))
        if isinstance(teams, list) and len(teams) == 1 and isinstance(teams[0], dict):
            team = teams[0].get('id') or teams[0].get('teamId')
    if not team:
        raise WorkflowError('无法核对 NEX 工作空间，请在浏览器设置填写工作空间 ID。')
    team = identifier(team)
    if client.team_id and team != client.team_id:
        raise WorkflowError('NEX 窗口不属于所选工作空间，已停止。')
    if row.get('runtimeState') == 'occupied_by_other':
        raise WorkflowError('NEX 目标窗口正由其他用户占用，已停止。')
    return row, team


def claim_window(binding, directory):
    """Serialize the same logical window name; no fixed-ID claim is used."""
    from account_records import account_file_lock
    directory = Path(directory)
    root = directory.parent.parent if directory.parent.name == 'profiles' else directory.parent
    path = root / 'nex-name-claims.json'
    identity = hashlib.sha256(json.dumps([binding['api_port'], binding['team_id'],
        binding['window_name']], ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
    with account_file_lock(root / 'nex-window-claims.lock'):
        try:
            value = _read_json(path) if path.is_file() else {'version': 2, 'claims': {}}
            if not isinstance(value, dict) or value.get('version') != 2 or not isinstance(value.get('claims'), dict):
                raise ValueError('claims')
            owner = value['claims'].get(identity)
            if owner is not None and owner != binding['profile']:
                raise WorkflowError('该 NEX 窗口名称已由另一个任务占用，请核对重复配置。')
            value['claims'][identity] = binding['profile']
            write_json(path, value)
        except (OSError, ValueError, TypeError):
            raise WorkflowError('NEX 窗口分配记录异常，已停止；请保留 data。') from None


def _local_endpoint(value, scheme):
    try:
        parsed = urlsplit(str(value or ''))
        port = parsed.port
    except ValueError:
        raise WorkflowError('NEX 调试接口地址格式无效，已停止。') from None
    if (parsed.scheme != scheme or parsed.hostname not in ('127.0.0.1', 'localhost', '::1')
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or not port or not 0 < port < 65536):
        raise WorkflowError('NEX 调试接口不是有效的本机地址，已停止。')
    if scheme == 'ws' and not re.fullmatch(r'/devtools/browser/[A-Za-z0-9._-]+', parsed.path):
        raise WorkflowError('NEX 调试接口类型无效，已停止。')
    return parsed


def _process_details(pid):
    script = ('[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);'
        f"Get-CimInstance Win32_Process -Filter 'ProcessId={pid}' | "
        'Select-Object ExecutablePath | ConvertTo-Json -Compress')
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
        capture_output=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise WorkflowError('无法核对 NEX 浏览器进程，已停止。')
    try:
        return json.loads(result.stdout.decode('utf-8-sig'))
    except (ValueError, UnicodeError):
        raise WorkflowError('无法核对 NEX 浏览器进程，已停止。') from None


def bind_running(client, binding, directory, resolved=None):
    from browser_pickup import BrowserNotOpen, CDP, local_json
    from browser_backend import _process_stamp
    row = client.connection(binding['profile'], resolved)
    if row is None:
        return None
    endpoint = _local_endpoint(row.get('ws') or row.get('cdpEndpoint') or row.get('cdpUrl'), 'ws')
    version = local_json(endpoint.port, '/json/version')
    live_endpoint = _local_endpoint(version.get('webSocketDebuggerUrl'), 'ws')
    if live_endpoint.port != endpoint.port or live_endpoint.path != endpoint.path:
        raise WorkflowError('NEX 窗口 API 与实际调试接口不符，已停止。')
    cdp = CDP(version['webSocketDebuggerUrl'], client.gate, endpoint.port)
    try:
        processes = cdp.call('SystemInfo.getProcessInfo').get('processInfo', [])
    finally:
        cdp.close()
    pids = [int(item['id']) for item in processes if item.get('type') == 'browser']
    if len(pids) != 1 or pids[0] <= 0 or row.get('pid') is not None and str(row['pid']) != str(pids[0]):
        raise WorkflowError('NEX 管理接口与浏览器进程不符，已停止。')
    pid = pids[0]
    detail = _process_details(pid)
    executable = Path(detail.get('ExecutablePath') or '')
    created = _process_stamp(pid)
    if not executable.is_absolute() or not executable.is_file() or not created:
        raise WorkflowError('无法核对 NEX 浏览器文件与进程创建时间，已停止。')
    binding.update(pid=pid, process_created=created, executable=str(executable.resolve()),
        port=endpoint.port, browser_id=hashlib.sha256(version['webSocketDebuggerUrl'].encode()).hexdigest(),
        open_pending=False)
    write_json(binding_path(directory), binding)
    try:
        return _bound_info(binding['profile'], client.gate, client.settings, directory)
    except BrowserNotOpen:
        return None


def matches_window(hwnd, profile, settings, directory):
    from browser_backend import _process_stamp
    binding = read_binding({**settings, 'profile': profile}, directory)
    if not binding or not user32.IsWindow(hwnd) or not user32.IsWindowVisible(hwnd):
        return False
    pid = W.DWORD()
    user32.GetWindowThreadProcessId(hwnd, C.byref(pid))
    return bool(pid.value == binding.get('pid') and binding.get('process_created')
        and _process_stamp(pid.value) == binding['process_created']
        and window_text(hwnd, True) == 'Chrome_WidgetWin_1'
        and Path(process_path(hwnd)).resolve() == Path(binding.get('executable', '')).resolve())


def _find_bound_window(profile, gate, settings, directory):
    from browser_pickup import BrowserNotOpen
    gate.check()
    found = [hwnd for hwnd in windows() if matches_window(hwnd, profile, settings, directory)]
    if not found:
        raise BrowserNotOpen('NEX 目标窗口尚未打开或原进程已退出。')
    if len(found) != 1:
        raise WorkflowError('NEX 目标进程有多个顶层窗口，无法唯一绑定，已停止。')
    return found[0]


def _bound_info(profile, gate, settings, directory, hwnd=None):
    from browser_pickup import BrowserNotOpen, local_json
    binding = read_binding({**settings, 'profile': profile}, directory)
    if not binding or 'port' not in binding:
        raise BrowserNotOpen('NEX 尚无与当前窗口匹配的运行绑定。')
    hwnd = _find_bound_window(profile, gate, settings, directory) if hwnd is None else hwnd
    if not matches_window(hwnd, profile, settings, directory):
        raise BrowserNotOpen('NEX 原浏览器进程已退出，未连接其他窗口。')
    gate.check()
    version = local_json(binding['port'], '/json/version')
    if hashlib.sha256(version.get('webSocketDebuggerUrl', '').encode()).hexdigest() != binding.get('browser_id'):
        raise WorkflowError('NEX 调试接口已变化，未连接其他环境。')
    return {'hwnd': hwnd, 'pid': binding['pid'], 'port': binding['port'], 'version': version}


def update_name_binding(client, profile, binding, team):
    value = dict(binding or {})
    value.pop('window_id', None)
    value.pop('owner_hash', None)
    value.update(version=2, provider='nex', profile=profile, window_name=profile,
        selection='name', team_id=team, api_port=client.port)
    return value


def browser_info(profile, gate, settings, directory, hwnd=None):
    from browser_pickup import BrowserNotOpen
    binding = read_binding({**settings, 'profile': profile}, directory)
    if not binding:
        raise BrowserNotOpen('NEX 尚无本轮窗口名称记录。')
    client = NexClient(settings, gate)
    row, team = resolve_window(client, profile)
    binding = update_name_binding(client, profile, binding, team)
    info = bind_running(client, binding, directory, (row, team))
    if info is None:
        raise BrowserNotOpen('NEX 同名窗口尚未打开。')
    if hwnd is not None and hwnd != info['hwnd']:
        raise BrowserNotOpen('NEX 当前同名窗口的进程已变化，请重新连接该名称。')
    return info


def find_window(profile, gate, settings, directory):
    return browser_info(profile, gate, settings, directory)['hwnd']


def close_browser(profile, gate, settings, directory):
    binding = read_binding({**settings, 'profile': profile}, directory)
    if not binding:
        return
    client = NexClient(settings, gate)
    target, team = resolve_window(client, profile)
    binding = update_name_binding(client, profile, binding, team)
    if bind_running(client, binding, directory, (target, team)) is None:
        return
    target, team = resolve_window(client, profile)
    client.call('/browser/close', {'teamId': team, 'ids': [window_route(target)]}, timeout=30)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        gate.check()
        if client.connection(profile) is None:
            return
        gate.wait(2)
    raise WorkflowError('NEX 目标窗口尚未关闭，已保留本轮资料。')


class NexWorkflow:
    def __init__(self, gate, log, settings):
        self.gate, self.log, self.settings = gate, log, dict(settings)
        self.actions = []

    def run(self, start_step='browser_open'):
        from browser_backend import _directory
        directory = _directory
        self.gate.step('browser_open')
        profile = self.settings['profile']
        round_id = self.settings.get('workflow_round_id')
        if not isinstance(round_id, str) or not re.fullmatch('[0-9a-f]{32}', round_id):
            raise WorkflowError('NEX 缺少本轮任务标识，未打开窗口。')
        client = NexClient(self.settings, self.gate)
        binding = read_binding(self.settings, directory)
        if self.settings.get('run_intent') != 'new' and (not binding or binding.get('round_id') != round_id):
            raise WorkflowError('找不到原轮 NEX 窗口绑定，未替换窗口或换用其他邮箱。')
        row, team = resolve_window(client, profile)
        binding = update_name_binding(client, profile, binding, team)
        claim_window(binding, directory)
        binding['round_id'] = round_id
        write_json(binding_path(directory), binding)
        info = bind_running(client, binding, directory, (row, team))
        if info is None and client.connection(profile) is None:
            if binding.get('open_pending') and row.get('runtimeState') != 'closed':
                raise WorkflowError('NEX 上次启动的结果尚未确认，请稍后续办或在 NEX 核对；未重复启动。')
            binding['open_pending'] = True
            write_json(binding_path(directory), binding)
            target, team = resolve_window(client, profile)
            result = client.call('/browser/open', {'teamId': team,
                'ids': [window_route(target)]}, timeout=90)
            rows = result.get('rows') if isinstance(result, dict) else None
            if rows is not None:
                if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
                        or rows[0].get('success') is False
                        or window_name(rows[0]) not in (None, profile)):
                    raise WorkflowError('NEX 未确认目标窗口启动成功，已保留进度。')
            self.actions.append('打开已有NEX窗口')
        if info is None:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                self.gate.check()
                info = bind_running(client, binding, directory)
                if info:
                    break
                self.gate.wait(2)
        if info is None:
            raise WorkflowError('NEX 已请求启动，但窗口、进程和调试端口未能唯一确认。')
        self.log('已按窗口名称连接 NEX，并核对当前进程和调试端口。')
        return {'status': 'completed', 'profile': profile, **info, 'render_hwnd': 0,
            'actions': self.actions, 'proof': 'NEX窗口名称匹配，当前进程及CDP已连接'}
