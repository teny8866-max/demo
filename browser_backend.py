"""Browser selection and exact Simprint environment/CDP binding.

Only the guest reads its own Simprint API credential. It never enters the host
settings, signed request queue, user-facing logs, or an exception message.
"""
from __future__ import annotations

import ctypes as C
from contextlib import closing
from ctypes import wintypes as W
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import time
from urllib.parse import urlsplit
import urllib.error
import urllib.request
import uuid

from roxy_helper import DATA, Gate, WorkflowError, process_path, user32, windows, window_text, write_json

DEFAULT_ROOT = 'auto'
LEGACY_ROOT = r'D:\.codex\Simprint'
_settings = {}
_directory = DATA


def resolve_root(settings=None):
    """Resolve on the browser's computer; host drive letters are never assumed.

    Explicit paths stay authoritative. Automatic discovery uses the current
    guest's environment/profile, with the former D: default kept compatible.
    Merely resolving a location never creates a directory.
    """
    values = _settings if settings is None else settings
    raw = str(values.get('simprint_root') or DEFAULT_ROOT).strip()
    if raw.casefold() not in ('auto', '自动'):
        path = Path(os.path.expandvars(raw)).expanduser()
        if not path.is_absolute():
            raise WorkflowError('Simprint 目录请填写 auto 或目标电脑的完整绝对路径。')
        resolved = path.resolve()
        if raw.casefold() != LEGACY_ROOT.casefold() or (resolved / 'portable.mode').is_file():
            return resolved
        # Migrate only the exact old default when it does not exist here.
    local = Path(os.environ.get('LOCALAPPDATA') or (Path.home() / 'AppData' / 'Local')) / 'SimprintPortable'
    candidates = []
    if os.environ.get('SIMPRINT_INSTALL_ROOT'):
        candidates.append(Path(os.environ['SIMPRINT_INSTALL_ROOT']))
    candidates.extend((local, Path(LEGACY_ROOT)))
    for candidate in candidates:
        if candidate.is_absolute() and (candidate / 'portable.mode').is_file():
            return candidate.resolve()
    return local.resolve()


def configure(settings, directory=None):
    global _settings, _directory
    provider = settings.get('browser_provider', 'roxy')
    if provider not in ('roxy', 'simprint', 'nex'):
        raise WorkflowError('浏览器类型无效，请重新保存设置。')
    _settings = dict(settings)
    _directory = Path(directory) if directory is not None else DATA


def selected(profile=None):
    return _settings.get('browser_provider', 'roxy') in ('simprint', 'nex') and (
        profile is None or _settings.get('profile') == profile)


def checkpoint_provider(checkpoint):
    return checkpoint.get('browser_provider', 'roxy')


def _read_binding():
    path = _directory / 'simprint-binding.json'
    if not path.is_file():
        return None
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))
        uuid.UUID(value['env_uuid'])
        if (type(value.get('version')) is not int or value['version'] != 1 or value.get('profile') != _settings.get('profile')
                or Path(value['root']).resolve() != resolve_root()):
            raise ValueError('mismatch')
        return value
    except (ValueError, OSError, KeyError, TypeError):
        raise WorkflowError('Simprint 窗口绑定记录损坏，已保留原环境，请勿删除 data。') from None


def _save_binding(value):
    write_json(_directory / 'simprint-binding.json', value)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise WorkflowError('Simprint 本地接口返回了重定向，已停止连接。')


class SimprintClient:
    def __init__(self, settings=None, gate=None):
        self.settings = dict(_settings if settings is None else settings)
        self.gate = gate or Gate()
        self.root = resolve_root(self.settings)
        if not self.root.is_absolute() or not (self.root / 'portable.mode').is_file():
            raise WorkflowError('找不到 Simprint 独立适配版，请先在虚拟机执行部署脚本。')
        database = self.root / 'runtime' / 'data' / 'simprint.db'
        try:
            # Read only the default local user's enabled, loopback-only API.
            with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=3)) as connection:
                rows = connection.execute('''SELECT s.port, k.api_key FROM user_local_api_settings s
                    JOIN users u ON u.uuid=s.user_uuid
                    JOIN user_local_api_keys k ON k.user_uuid=u.uuid
                    WHERE u.id='LOCAL' AND s.enabled=1 AND s.remote_access=0
                    AND s.deleted_at IS NULL AND u.deleted_at IS NULL
                    AND k.is_active=1 AND k.deleted_at IS NULL ORDER BY k.id DESC LIMIT 1''').fetchall()
            if len(rows) != 1 or type(rows[0][0]) is not int or not 0 < rows[0][0] < 65536:
                raise ValueError('API unavailable')
            self.port, self._key = rows[0]
            if not isinstance(self._key, str) or not self._key or '\n' in self._key or '\r' in self._key:
                raise ValueError('key unavailable')
        except (sqlite3.Error, OSError, ValueError):
            raise WorkflowError('Simprint 本地接口尚未就绪，请先启动独立客户端；不会读取其他用户的凭据。') from None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def call(self, route, payload=None, timeout=40):
        self.gate.check()
        if re.fullmatch(r'[a-z-]+(?:/[a-z-]+)+', route) is None:
            raise ValueError('Invalid local API route')
        request = urllib.request.Request('http://127.0.0.1:' + str(self.port) + '/api/local/' + route,
            data=json.dumps(payload or {}, ensure_ascii=False).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'sp-api-key': self._key}, method='POST')
        try:
            with self.opener.open(request, timeout=timeout) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError('Response too large')
            value = json.loads(raw)
            if not isinstance(value, dict) or value.get('code') != 1:
                raise ValueError('Operation rejected')
            self.gate.check()
            return value.get('data')
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            raise WorkflowError(f'Simprint 本地操作 {route} 被拒绝（HTTP {status}），已保留进度。') from None
        except (OSError, ValueError, TimeoutError):
            raise WorkflowError(f'Simprint 本地操作 {route} 未完成，请核对客户端及接口状态后续办。') from None

    def proxy_template(self):
        name = self.settings.get('simprint_proxy_name', '').strip()
        if not name:
            if self.settings.get('simprint_require_proxy', True):
                raise WorkflowError('请先在 Simprint“代理管理”添加代理，并在助手填写准确的代理名称。')
            return None
        items, page = [], 1
        while page <= 100:
            response = self.call('proxies/list', {'page': page, 'page_size': 100, 'filters': {'keyword': name}})
            batch = response.get('items', [])
            items.extend(item for item in batch if item.get('name') == name)
            if page * 100 >= response.get('total', 0):
                break
            page += 1
        if len(items) != 1:
            raise WorkflowError('代理名称不存在或不唯一，请在 Simprint 中核对，未使用直连替代。')
        # The public API deliberately omits passwords. Read the single selected
        # local record, then use authenticated API writes for managed clones.
        try:
            database = self.root / 'runtime' / 'data' / 'simprint.db'
            with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=3)) as connection:
                connection.row_factory = sqlite3.Row
                # SQLx's SQLite UUID representation is BLOB. Compare normalized
                # hexadecimal UUIDs, never interpolate a user-supplied value.
                row = connection.execute('''SELECT name,host,port,proxy_type,username,password
                    FROM proxies WHERE lower(hex(uuid))=? AND deleted_at IS NULL''',
                    (uuid.UUID(items[0]['uuid']).hex,)).fetchone()
            if row is None:
                raise ValueError('Missing proxy')
            value = dict(row)
        except (OSError, ValueError, sqlite3.Error, KeyError):
            raise WorkflowError('无法读取所选本地代理配置，未启动浏览器或发送账号资料。') from None
        if value['proxy_type'] not in ('http', 'https', 'socks5'):
            raise WorkflowError('当前适配支持 HTTP、HTTPS 或 SOCKS5 代理。')
        return value


def environment_config(settings):
    # The kernel owns the JS-visible fingerprint. Do not inject a second UA,
    # timezone, canvas, or hardware implementation from an extension.
    return {
        'window_info': {'system': 'Windows', 'kernel': 'Chrome 144',
            'userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                         '(KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36'},
        'basic_settings': {'language': 'ip', 'interfaceLanguage': 'zh-CN', 'timezone': 'ip',
            'geolocationPrompt': 'block', 'geolocation': 'ip', 'sound': True, 'images': True, 'video': True,
            'windowSize': 'custom', 'windowWidth': 800, 'windowHeight': 600, 'windowPosition': 'top-left'},
        'fingerprint_settings': {'resolution': {'width': 1920, 'height': 1080}, 'colorDepth': 24,
            'devicePixelRatio': 1, 'maxTouchPoints': 0, 'canvas': 'random', 'webglImage': 'random',
            'webglInfo': 'random', 'webgpu': 'webgl-match', 'fontFingerprint': 'random',
            'audioContext': 'random', 'speechVoices': 'random', 'clientRects': 'random',
            'mediaDevices': 'random', 'webrtc': 'disable', 'doNotTrack': True},
        'device_settings': {'deviceNameRandom': True, 'macAddressMode': 'random',
            'hardwareConcurrency': 8, 'deviceMemory': 8, 'sslFingerprint': True,
            'portScanProtection': True, 'hardwareAcceleration': True, 'disableSandbox': False},
        'preference_settings': {'randomFingerprintOnLaunch': True, 'syncCookies': False,
            'syncLocalStorage': False, 'syncIndexedDB': False, 'syncSavedPasswords': False,
            'deleteCookiesBeforeLaunch': False, 'deleteLocalStorageBeforeLaunch': False,
            'deleteCacheBeforeLaunch': False, 'openWorkbench': False,
            'showSavePasswordPrompt': False},
        'project_metadata': {'managed_by': 'browser-helper-3.7', 'logical_profile': settings['profile']},
    }


def refresh_device_config(client, binding):
    """Refresh supported native device fields and preserve one coherent config.

    The upstream random-on-launch flag did not change our Canvas fixture. Do
    not manufacture a claim that its opaque kernel implements TDC or new noise.
    CPU/memory are public configuration fields whose runtime values are tested.
    """
    from account_records import account_file_lock
    root = client.root / 'runtime'
    state_path = root / 'helper-device-config.json'
    with account_file_lock(root / 'helper-device-config.lock'):
        state = json.loads(state_path.read_text(encoding='utf-8')) if state_path.is_file() else {}
        previous = state.get(binding['profile'])
        used = {tuple(row) for row in state.values()}
        pool = [(cpu, memory) for cpu in (2, 4, 6, 8, 12, 16, 24, 32) for memory in (4, 8)]
        choices = [row for row in pool if row not in used]
        if not choices:
            choices = [row for row in pool if list(row) != previous]
        cpu, memory = secrets.choice(choices)
        config = environment_config(client.settings)
        config['device_settings'].update(hardwareConcurrency=cpu, deviceMemory=memory,
            deviceNameRandom=False, deviceName='DESKTOP-' + secrets.token_hex(4).upper()[:7])
        # A single native update is applied before starting the browser. Existing
        # running continuations return before this path and keep their identity.
        client.call('environments/update', {'uuid': binding['env_uuid'], 'config': config})
        state[binding['profile']] = [cpu, memory]
        write_json(state_path, state)
        binding['device_configuration'] = {'hardwareConcurrency': cpu, 'deviceMemory': memory}
        _save_binding(binding)


def _process_stamp(pid):
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    kernel.OpenProcess.restype = W.HANDLE
    kernel.GetProcessTimes.argtypes = [W.HANDLE] + [C.POINTER(W.FILETIME)] * 4
    kernel.CloseHandle.argtypes = [W.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        times = [W.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *(C.byref(value) for value in times)):
            return None
        return times[0].dwLowDateTime + (times[0].dwHighDateTime << 32)
    finally:
        kernel.CloseHandle(handle)


def matches_window(hwnd, profile):
    if _settings.get('browser_provider') == 'nex':
        from nex_backend import matches_window as nex_matches
        return nex_matches(hwnd, profile, _settings, _directory)
    binding = _read_binding()
    if not binding or binding.get('profile') != profile or not user32.IsWindow(hwnd) or not user32.IsWindowVisible(hwnd):
        return False
    pid = W.DWORD()
    user32.GetWindowThreadProcessId(hwnd, C.byref(pid))
    executable = Path(process_path(hwnd))
    return bool(pid.value == binding.get('pid') and binding.get('process_created')
        and _process_stamp(pid.value) == binding['process_created']
        and window_text(hwnd, True) == 'Chrome_WidgetWin_1'
        and executable.name.lower() == 'simprint.exe'
        and executable.is_relative_to(Path(binding['root']) / 'runtime' / 'data' / 'profiles'))


def find_window(profile, gate):
    if _settings.get('browser_provider') == 'nex':
        from nex_backend import find_window as nex_find
        return nex_find(profile, gate, _settings, _directory)
    from browser_pickup import BrowserNotOpen
    gate.check()
    found = [hwnd for hwnd in windows() if matches_window(hwnd, profile)]
    if not found:
        raise BrowserNotOpen('Simprint 的目标环境尚未打开或原进程已退出。')
    if len(found) != 1:
        raise WorkflowError('Simprint 目标进程存在多个顶层窗口，无法唯一绑定，已停止。')
    return found[0]


def browser_info(profile, gate, hwnd=None):
    if _settings.get('browser_provider') == 'nex':
        from nex_backend import browser_info as nex_info
        return nex_info(profile, gate, _settings, _directory, hwnd)
    from browser_pickup import BrowserNotOpen, local_json
    binding = _read_binding()
    if not binding or binding.get('profile') != profile:
        raise BrowserNotOpen('Simprint 尚无与该窗口匹配的绑定。')
    hwnd = find_window(profile, gate) if hwnd is None else hwnd
    if not matches_window(hwnd, profile):
        raise BrowserNotOpen('Simprint 原浏览器进程已退出，未连接其他窗口。')
    gate.check()
    version = local_json(binding['port'], '/json/version')
    if hashlib.sha256(version.get('webSocketDebuggerUrl', '').encode()).hexdigest() != binding.get('browser_id'):
        raise WorkflowError('Simprint 调试接口已变化，未连接其他环境。')
    return {'hwnd': hwnd, 'pid': binding['pid'], 'port': binding['port'], 'version': version}


def _bind_running(client, binding):
    from browser_pickup import CDP, local_json
    endpoint = client.call('environments/cdp-endpoint', {'envUuid': binding['env_uuid']})
    if not isinstance(endpoint, dict) or endpoint.get('env_uuid') != binding['env_uuid']:
        return None
    if endpoint.get('host') not in ('127.0.0.1', 'localhost', '::1') or type(endpoint.get('port')) is not int:
        raise WorkflowError('Simprint 调试接口没有绑定到本机，已停止。')
    port = endpoint['port']
    version = local_json(port, '/json/version')
    cdp = CDP(version['webSocketDebuggerUrl'], client.gate, port)
    try:
        processes = cdp.call('SystemInfo.getProcessInfo').get('processInfo', [])
    finally:
        cdp.close()
    pids = [int(row['id']) for row in processes if row.get('type') == 'browser']
    if len(pids) != 1 or pids[0] <= 0:
        raise WorkflowError('无法唯一核对 Simprint 浏览器进程。')
    pid = pids[0]
    script = '[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);' + (
        f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine")
    process = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
        capture_output=True, timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
    command = process.stdout.decode('utf-8', errors='replace')
    if process.returncode or ('--simprint-env-id=' + binding['env_uuid']) not in command.split():
        raise WorkflowError('Simprint 进程与环境 UUID 不符，已停止绑定。')
    binding.update(pid=pid, process_created=_process_stamp(pid), port=port,
        browser_id=hashlib.sha256(version['webSocketDebuggerUrl'].encode()).hexdigest())
    if not binding['process_created']:
        raise WorkflowError('无法核对 Simprint 进程创建时间。')
    _save_binding(binding)
    try:
        return browser_info(binding['profile'], client.gate)
    except WorkflowError:
        return None


def close_browser(profile, gate):
    if _settings.get('browser_provider') == 'nex':
        from nex_backend import close_browser as nex_close
        return nex_close(profile, gate, _settings, _directory)
    client = SimprintClient(gate=gate)
    binding = _read_binding()
    if not binding:
        return
    # UUID comes only from the durable, exact profile/root binding.
    status = client.call('environments/status', {'envUuid': binding['env_uuid']})
    if status is None or str(status).lower() in ('stopped', 'closed', 'failed'):
        return
    client.call('environments/stop', {'envUuid': binding['env_uuid']})
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        gate.check()
        status = client.call('environments/status', {'envUuid': binding['env_uuid']})
        if status is None or str(status).lower() in ('stopped', 'closed', 'failed'):
            return
        gate.wait(.2)
    raise WorkflowError('Simprint 原环境尚未关闭，已保留资料。')


class SimprintWorkflow:
    def __init__(self, gate, log, settings):
        self.gate, self.log, self.settings = gate, log, dict(settings)
        configure(self.settings)
        self.actions = []

    def run(self, start_step='browser_open'):
        self.gate.step('browser_open')
        client = SimprintClient(self.settings, self.gate)
        template = client.proxy_template()  # Fail before opening or consuming an email.
        binding = _read_binding()
        round_id = self.settings.get('workflow_round_id')
        if not round_id:
            raise WorkflowError('Simprint 缺少本轮任务标识，未创建环境。')
        if binding and binding.get('round_id') == round_id:
            existing = _bind_running(client, binding)
            if existing:
                if template and binding.get('verified_process_created') != binding.get('process_created'):
                    try:
                        verify_exit_ip(existing, binding, self.gate)
                    except BaseException:
                        try:
                            SimprintClient(self.settings, Gate()).call('environments/stop', {'envUuid': binding['env_uuid']})
                        except Exception:
                            pass
                        raise
                self.log('已核对本轮 Simprint 环境，沿用当前会话。')
                return {'status': 'completed', 'profile': binding['profile'], **existing, 'actions': self.actions}
        else:
            if self.settings.get('run_intent') != 'new':
                raise WorkflowError('找不到原轮 Simprint 环境绑定，未创建替代环境或换用其他邮箱。')
            if binding:
                close_browser(self.settings['profile'], self.gate)
            name = self.settings['profile'] + ' · ' + round_id[:12]
            created = client.call('environments/create', {'name': name,
                'description': '浏览器流程助手管理的独立环境；原环境保留供恢复。',
                'config': environment_config(self.settings), 'urls': [{'url': 'about:blank'}]})
            env_uuid = str(uuid.UUID(created['uuid']))
            binding = {'version': 1, 'profile': self.settings['profile'], 'round_id': round_id,
                'root': str(client.root), 'env_uuid': env_uuid, 'environment_name': name}
            _save_binding(binding)  # Persist before launch so interrupted startup can resume.
            self.actions.append('创建独立Simprint环境')
        if template:
            session = secrets.token_hex(8)
            proxy = {key: template.get(key) for key in ('host', 'port', 'proxy_type', 'username', 'password')}
            for key in ('host', 'username', 'password'):
                if proxy.get(key):
                    proxy[key] = proxy[key].replace('{session}', session)
            proxy['name'] = 'Helper-' + binding['env_uuid'] + '-' + session
            imported = client.call('proxies/batch-import', {'proxies': [proxy]})
            # Read back only the exact generated name; never log the credential.
            result = client.call('proxies/list', {'page': 1, 'page_size': 100,
                'filters': {'keyword': proxy['name']}})
            found = [row for row in result['items'] if row['name'] == proxy['name']]
            if len(found) != 1:
                raise WorkflowError('轮换代理未能唯一读回，未打开浏览器。')
            client.call('environments/set-proxy', {'uuid': binding['env_uuid'], 'proxy_uuid': found[0]['uuid']})
            binding['proxy_uuid'] = found[0]['uuid']
            _save_binding(binding)
        refresh_device_config(client, binding)
        client.call('environments/start', {'envUuid': binding['env_uuid']}, timeout=100)
        self.actions.append('打开Simprint环境')
        deadline = time.monotonic() + 25
        info = None
        while time.monotonic() < deadline:
            self.gate.check()
            info = _bind_running(client, binding)
            if info:
                break
            self.gate.wait(.3)
        if not info:
            raise WorkflowError('Simprint 环境已请求启动，但窗口与调试接口未能唯一确认。')
        if template:
            try:
                verify_exit_ip(info, binding, self.gate)
            except BaseException:
                # A failed exit check must never proceed with account traffic.
                try:
                    cleanup = SimprintClient(self.settings, Gate())
                    cleanup.call('environments/stop', {'envUuid': binding['env_uuid']})
                except Exception:
                    pass
                raise
        self.log('Simprint 独立环境及本地调试接口已核对。' + ('实际代理出口已验证。' if template else '当前为空白直连测试配置。'))
        return {'status': 'completed', 'profile': binding['profile'], **info,
            'render_hwnd': 0, 'actions': self.actions, 'proof': 'Simprint UUID、进程、CDP已核对'}


def verify_exit_ip(info, binding, gate):
    """Use browser traffic through the configured proxy, never a host HTTP probe."""
    from browser_pickup import CDP, local_json
    browser = CDP(info['version']['webSocketDebuggerUrl'], gate, info['port'])
    target = None
    page = None
    try:
        target = browser.call('Target.createTarget', {'url': 'https://api.ipify.org?format=json',
            'background': True})['targetId']
        deadline = time.monotonic() + 25
        address = None
        while time.monotonic() < deadline:
            gate.check()
            targets = local_json(info['port'], '/json/list')
            matches = [row for row in targets if row.get('id') == target and row.get('type') == 'page'
                and urlsplit(row.get('url', '')).hostname == 'api.ipify.org']
            if matches and page is None:
                page = CDP(matches[0]['webSocketDebuggerUrl'], gate, info['port'])
            if page:
                response = page.call('Runtime.evaluate', {'expression': 'document.body?.innerText||""', 'returnByValue': True})
                try:
                    value = json.loads(response['result']['value'])
                    address = str(ipaddress.ip_address(value['ip']))
                    break
                except (KeyError, ValueError, TypeError):
                    pass
            gate.wait(.25)
        if not address:
            raise WorkflowError('未能通过浏览器核对代理出口，已停止，不发送账号资料。')
        digest = hashlib.sha256(address.encode()).hexdigest()
        from account_records import account_file_lock
        root = Path(binding['root']) / 'runtime'
        state_path = root / 'helper-egress.json'
        with account_file_lock(root / 'helper-egress.lock'):
            state = json.loads(state_path.read_text(encoding='utf-8')) if state_path.is_file() else {}
            previous = state.get(binding['profile'])
            other = {value.get('ip_hash') for key, value in state.items() if key != binding['profile']}
            if (previous and previous.get('ip_hash') == digest) or digest in other:
                raise WorkflowError('代理实际出口与上次或其他窗口重复，已关闭本次环境；请检查住宅代理轮换设置。')
            state[binding['profile']] = {'ip_hash': digest, 'env_uuid': binding['env_uuid']}
            write_json(state_path, state)
        binding['verified_ip_hash'] = digest
        binding['verified_process_created'] = binding['process_created']
        _save_binding(binding)
    finally:
        if page:
            page.close()
        if target:
            try:
                # Cleanup owns only this neutral probe tab and survives stop.
                cleanup = CDP(info['version']['webSocketDebuggerUrl'], Gate(), info['port'])
                try:
                    cleanup.call('Target.closeTarget', {'targetId': target})
                finally:
                    cleanup.close()
            except Exception:
                pass
        browser.close()
