"""Fixed NEX management operations over the official MCP stdio server."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import threading
import time

from roxy_helper import BASE, Gate, WorkflowError, write_json
from account_records import account_file_lock
from nex_backend import NexClient, MAX_RESPONSE, _safe_api_text

MAX_CREATE_WINDOWS = 50
TOOLS = frozenset(('nex_browser_list', 'nex_proxy_list', 'nex_browser_create'))


def window_names(values, count=None):
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_CREATE_WINDOWS:
        raise WorkflowError('请填写1–50个窗口名称，每行一个。')
    names = []
    for value in values:
        if (not isinstance(value, str) or not value.strip() or len(value.strip()) > 120
                or re.search(r'[\x00-\x1f\x7f]', value)):
            raise WorkflowError('窗口名称不能留空或包含控制字符，最长120个字符。')
        names.append(value.strip())
    if len(set(name.casefold() for name in names)) != len(names):
        raise WorkflowError('创建窗口名称不能重复，请逐行填写不同名称。')
    if count is not None and (type(count) is not int or len(names) != count):
        raise WorkflowError('创建数量必须与填写的窗口名称行数一致。')
    return names


def _runtime():
    candidates = [BASE / 'nex-mcp-runtime', BASE / '_internal' / 'nex-mcp-runtime',
                  Path(os.environ.get('LOCALAPPDATA', '')) /
                  'NexWorkflowSkill' / 'runtime']
    for root in candidates:
        node = root / 'node.exe'
        cli = root / 'node_modules' / '@nexbrowser' / 'mcp' / 'lib' / 'cli.cjs'
        if node.is_file() and cli.is_file():
            return node, cli
    raise WorkflowError('缺少本版NEX MCP运行目录，请保留完整软件目录中的nex-mcp-runtime。')


class NexMcp:
    def __init__(self, settings, gate):
        self.gate = gate
        connection = NexClient(settings, gate)
        self.port, self.key = connection.port, connection.config['key']
        node, cli = _runtime()
        env = dict(os.environ)
        env.update(NEX_API_KEY=self.key, NEX_API_HOST='http://127.0.0.1:' + str(self.port),
                   NEX_TIMEOUT='90000', NEX_EXPOSE_CDP='0')
        self.process = subprocess.Popen([str(node), str(cli)], cwd=str(cli.parent), env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.messages = queue.Queue()
        self.sequence = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        try:
            self.request('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {},
                'clientInfo': {'name': 'browser-workflow-helper', 'version': '3.9.2'}}, timeout=20)
            self._send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            catalog = self.request('tools/list', timeout=20)
            available = {tool.get('name') for tool in catalog.get('tools', [])}
            if not TOOLS <= available:
                raise WorkflowError('NEX MCP版本缺少创建窗口或读取代理工具，请使用随版运行目录。')
        except BaseException:
            self.close()
            raise

    def _read(self):
        try:
            while True:
                raw = self.process.stdout.readline(MAX_RESPONSE + 1)
                if not raw:
                    break
                if len(raw) > MAX_RESPONSE:
                    self.messages.put(None)
                    return
                try:
                    self.messages.put(json.loads(raw))
                except (ValueError, UnicodeError):
                    self.messages.put(None)
                    return
        finally:
            self.messages.put(None)

    def _send(self, message):
        self.process.stdin.write(json.dumps(message, ensure_ascii=False).encode('utf-8') + b'\n')
        self.process.stdin.flush()

    def request(self, method, params=None, *, timeout=100):
        self.gate.check()
        self.sequence += 1
        ident = self.sequence
        try:
            self._send({'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params or {}})
        except (OSError, ValueError):
            raise WorkflowError('NEX MCP连接已结束，请保留创建记录后重试连接。') from None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.gate.check()
            try:
                message = self.messages.get(timeout=.2)
            except queue.Empty:
                continue
            if message is None:
                raise WorkflowError('NEX MCP未返回完整结果，已保留创建意图，未重复创建。')
            if not isinstance(message,dict):
                raise WorkflowError('NEX MCP返回的消息格式无效，已保留操作记录。')
            if message.get('id') != ident:
                continue
            if message.get('error'):
                raise WorkflowError('NEX MCP拒绝本次固定管理请求，未切换到其他接口。')
            result = message.get('result')
            if not isinstance(result, dict):
                raise WorkflowError('NEX MCP返回格式无效，创建进度已保留。')
            return result
        raise WorkflowError('NEX MCP请求超时，已保存待核对状态，不会重复提交创建。')

    def tool(self, name, arguments):
        if name not in TOOLS:
            raise ValueError('Unsupported NEX MCP operation')
        result = self.request('tools/call', {'name': name, 'arguments': arguments})
        if result.get('isError'):
            message = ' '.join(item.get('text', '') for item in result.get('content', []) if item.get('type') == 'text')
            raise WorkflowError('NEX MCP操作失败：' + _safe_api_text(message, self.key))
        data = result.get('structuredContent')
        if not isinstance(data, dict):
            raise WorkflowError('NEX MCP缺少结构化管理结果，未重复提交。')
        return data

    def close(self):
        try:
            self.process.stdin.close()
        except (OSError,ValueError):
            pass
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                self.process.kill()
                self.process.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):
                pass
        try:
            self.process.stdout.close()
        except (OSError,ValueError):
            pass


def _all_rows(mcp, tool):
    rows = []
    for page in range(1, 1001):
        value = mcp.tool(tool, {'page': page, 'size': 10})
        batch, total = value.get('rows'), value.get('total')
        if (not isinstance(batch, list) or any(not isinstance(row, dict) for row in batch)
                or type(total) is not int or not 0 <= total <= 10000):
            raise WorkflowError('NEX MCP列表不完整，未创建窗口。')
        rows.extend(batch)
        if len(rows) == total:
            return rows
        if not batch or len(rows) > total:
            break
    raise WorkflowError('NEX MCP列表查询期间变化或超出范围，请重新读取。')


def _eligible_proxy(row):
    if (type(row.get('id')) not in (int, str) or row.get('id') in (None, '', 0, '0')
            or type(row.get('state')) is not int or row.get('state') not in (0, 1)):
        return False
    expiry = row.get('expireTime')
    if expiry:
        try:
            timestamp = datetime.fromisoformat(str(expiry).replace('Z', '+00:00'))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            if timestamp <= datetime.now(timezone.utc):
                return False
        except ValueError:
            return False
    return True


def create_windows(settings, names, root, request_id, gate=None, log=None):
    names = window_names(names)
    if not isinstance(request_id, str) or not re.fullmatch(r'[0-9a-f]{32}', request_id):
        raise WorkflowError('创建窗口缺少本次请求标识。')
    if str(settings.get('nex_team_id') or 'auto').strip().casefold() not in ('auto', ''):
        raise WorkflowError('NEX MCP创建使用当前工作空间，请先把工作空间设置为auto并在NEX选好团队。')
    root, gate, log = Path(root), gate or Gate(), log or (lambda _: None)
    path = root / 'nex-window-create' / (request_id + '.json')
    with account_file_lock(root / 'nex-window-create.lock'):
        if path.exists():
            plan = json.loads(path.read_text(encoding='utf-8-sig'))
            if plan.get('names') != names or plan.get('version') != 1:
                raise WorkflowError('创建请求与已保存记录不同，未重复创建。')
            if plan.get('status') == 'completed':
                return {'status':'completed','names':names,'rows':plan['rows'],
                        'api_port':plan['api_port'],'request_id':request_id,
                        'created':sum(row['status']=='created' for row in plan['rows'])}
        else:
            plan = {'version': 1, 'request_id': request_id, 'names': names, 'rows': [], 'status': 'preparing'}
        mcp = NexMcp(settings, gate)
        try:
            existing = _all_rows(mcp, 'nex_browser_list')
            known = {}
            for row in existing:
                name = row.get('windowName') or row.get('name')
                known.setdefault(name, []).append(row)
            if any(len(known.get(name, [])) > 1 for name in names):
                raise WorkflowError('NEX中有重复的目标名称，请先保留唯一名称，再创建或接入。')
            missing = [name for name in names if not known.get(name)]
            proxies = _all_rows(mcp, 'nex_proxy_list') if missing else []
            proxies = list({str(row['id']):row for row in proxies if _eligible_proxy(row)}.values())
            if missing and not proxies:
                raise WorkflowError('已有代理中没有未过期且可选的代理，未创建无代理窗口。')
            pool = []
            previous = {row['name']: row for row in plan['rows']}
            rows = []
            for name in names:
                gate.check()
                claim = root / 'nex-window-create-claims' / (hashlib.sha256(name.encode()).hexdigest() + '.json')
                if known.get(name):
                    row = {'name': name, 'status': 'existing'}
                    rows.append(row)
                    write_json(claim, {'version': 1, 'name': name, 'status': 'confirmed', 'request_id': request_id})
                else:
                    old_claim = json.loads(claim.read_text(encoding='utf-8-sig')) if claim.exists() else {}
                    if old_claim.get('status') == 'pending' or previous.get(name, {}).get('status') == 'pending':
                        raise WorkflowError('窗口“' + name + '”上次创建结果仍待核对；未重复提交。')
                    if not pool:
                        pool = list(proxies)
                        secrets.SystemRandom().shuffle(pool)
                    proxy = pool.pop()
                    row = {'name': name, 'status': 'pending', 'proxy_id': str(proxy['id'])}
                    rows.append(row)
                    plan.update(rows=rows, status='creating')
                    write_json(path, plan)
                    write_json(claim, {'version': 1, 'name': name, 'status': 'pending', 'request_id': request_id})
                    # count=1 preserves every exact custom name; batching would
                    # make the official server append -01/-02 automatically.
                    result = mcp.tool('nex_browser_create', {
                        'name': name, 'count': 1, 'proxyId': proxy['id'],
                        'startupUrl': '',
                        'screen': {'audioSwitch': 'OFF', 'videoSwitch': 'OFF', 'pictureSwitch': 'OFF'},
                    })
                    created = result.get('rows')
                    if (not isinstance(created, list) or len(created) != 1 or not isinstance(created[0],dict)
                            or created[0].get('success') is not True or created[0].get('name') != name):
                        raise WorkflowError('NEX未确认窗口“' + name + '”按原名称创建成功，已保留记录。')
                    row['status'] = 'created'
                    write_json(claim, {'version': 1, 'name': name, 'status': 'confirmed', 'request_id': request_id})
                    log('已通过NEX MCP创建窗口“' + name + '”，随机绑定已有代理。')
                plan.update(rows=rows)
                write_json(path, plan)
            plan.update(status='completed', rows=rows, api_port=mcp.port)
            write_json(path, plan)
            return {'status': 'completed', 'names': names, 'rows': rows, 'api_port': mcp.port,
                    'created': sum(row['status'] == 'created' for row in rows), 'request_id': request_id}
        finally:
            mcp.close()
