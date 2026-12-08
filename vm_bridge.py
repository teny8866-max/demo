"""Signed file messages between the host controller and an invisible Windows VM worker."""
from __future__ import annotations
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import threading
import time
import uuid
from urllib.parse import urlsplit
import urllib.request

from roxy_helper import BASE, DATA, Gate, Hotkeys, Logger, WorkflowError, kernel32, write_json

PROTOCOL = 3
AGENT_CAPABILITIES = ('independent_resume', 'isolated_mailbox_annotations', 'terminal_checkpoints',
                      'inspect_browser', 'simprint_backend', 'nex_backend', 'nex_name_selection',
                      'nex_configurable_port', 'window_task_reset', 'nex_mcp_create', 'profile_stop',
                      'direct_step_entry', 'pickup_backfill_async', 'ten_windows', 'close_completed_window',
                      'four_window_fixes_392')
PICKUP_PENDING_ACCOUNT = '待关联'


BROWSER_INSPECTION_JS = r'''(() => {
 const url = new URL(location.href), topDocument = globalThis.document;
 const visible = e => { const r=e.getBoundingClientRect(),s=e.ownerDocument.defaultView.getComputedStyle(e);
   return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'; };
 const frames = [...topDocument.querySelectorAll('iframe')].filter(visible).filter(e=>{
   try { const u=new URL(e.src,location.href); return u.origin===url.origin&&
     ['workbuddy.ai','www.workbuddy.ai'].includes(u.hostname)&&
     u.pathname==='/auth/realms/copilot/protocol/openid-connect/auth'&&e.contentDocument;
   } catch (_) { return false; }
 });
 const document = frames.length===1 ? frames[0].contentDocument : topDocument;
 const body = [topDocument.body?.innerText||'',document.body?.innerText||''].join(' ');
 const categories = text => ({terms:/terms|service agreement|服务|条款/i.test(text),
   privacy:/privacy|隐私/i.test(text),marketing:/marketing|promotion|营销|推广/i.test(text),
   provider:/sign (?:up|in) with github|continue with github|使用\s*github\s*(?:注册|登录)|github\s*(?:登录|注册)/i.test(text),
   authorize:/^authorize\b|授权/i.test(text),close:/^(?:close|dismiss|关闭|×)$/i.test(text.trim())});
 const controls = [...document.querySelectorAll('input[type=checkbox],[role=checkbox],button,[role=button],a')]
   .slice(0,128).filter(e=>visible(e)||(e.matches('input[type=checkbox]')&&[...(e.labels||[])].some(visible))).map(e=>{
     const text = [e.getAttribute('aria-label')||'',e.innerText||'',
       ...(e.labels?[...e.labels].filter(visible).map(l=>l.innerText||''):[])].join(' ');
     return {tag:e.tagName.toLowerCase(),checkbox:e.matches('input[type=checkbox],[role=checkbox]'),
       checked:typeof e.checked==='boolean'?e.checked:null,
       aria_checked:['true','false','mixed'].includes(e.getAttribute('aria-checked'))?e.getAttribute('aria-checked'):null,
       disabled:Boolean(e.disabled||e.closest('[aria-disabled=true]')),...categories(text)};
   }).slice(0,32);
 return {origin:url.origin,path:['/','/signup','/join','/login','/login/started','/account_verifications'].includes(url.pathname)?url.pathname:'/[other]',
   ready:document.readyState,checkbox_count:document.querySelectorAll('input[type=checkbox],[role=checkbox]').length,
   iframe_count:topDocument.querySelectorAll('iframe').length,
   ui_frame_count:frames.length,ui_frame_ambiguous:frames.length>1,
   captcha:Boolean(document.querySelector('iframe[src*=captcha],iframe[src*=arkoselabs]')),
   account_restricted:/account access restricted|security policy restrictions/i.test(body),
   github_restricted:/access is temporarily restricted/i.test(body),
   login_successful:/\bLogin\s+Successful\b/i.test(body),controls};
})()'''


def _inspection_request(body, agent_id):
    if (not isinstance(body, dict) or set(body) != {'protocol', 'id', 'command', 'agent_id',
                                                       'profile', 'workflow_round_id', 'scope'}
            or body.get('protocol') != PROTOCOL or body.get('command') != 'inspect_browser'
            or body.get('agent_id') != agent_id or not agent_id
            or re.fullmatch('[0-9a-f]{32}', str(body.get('id'))) is None
            or re.fullmatch('[0-9a-f]{32}', str(body.get('workflow_round_id'))) is None
            or body.get('scope') not in ('signup', 'oauth')
            or not isinstance(body.get('profile'), str) or not body['profile'].strip()
            or body['profile'] != body['profile'].strip() or len(body['profile']) > 120
            or re.search(r'[\x00-\x1f\x7f]', body['profile'])):
        raise ValueError('Read-only browser inspection binding is invalid.')
    return body


def _sanitize_browser_inspection(value, allowed_hosts):
    if not isinstance(value, dict):
        raise ValueError('Invalid browser observation.')
    origin = urlsplit(value.get('origin', ''))
    if origin.scheme != 'https' or origin.hostname not in allowed_hosts or origin.path or origin.query or origin.fragment:
        raise ValueError('Browser observation origin mismatch.')
    result = {'origin': 'https://' + origin.hostname,
              'path': value.get('path') if value.get('path') in
              ('/', '/signup', '/join', '/login', '/login/started', '/account_verifications', '/[other]') else '/[other]',
              'ready': value.get('ready') if value.get('ready') in ('loading', 'interactive', 'complete') else 'unknown'}
    for key in ('checkbox_count', 'iframe_count', 'ui_frame_count'):
        result[key] = min(max(value.get(key), 0), 10000) if type(value.get(key)) is int else 0
    for key in ('captcha', 'account_restricted', 'github_restricted', 'login_successful', 'ui_frame_ambiguous'):
        result[key] = value.get(key) is True
    controls = value.get('controls')
    result['controls'] = []
    for item in controls[:32] if isinstance(controls, list) else []:
        if not isinstance(item, dict):
            continue
        clean = {'tag': item.get('tag') if item.get('tag') in ('input', 'button', 'div', 'span', 'a', 'label') else 'other',
                 'checked': item.get('checked') if type(item.get('checked')) is bool else None,
                 'aria_checked': item.get('aria_checked') if item.get('aria_checked') in ('true', 'false', 'mixed') else None}
        for key in ('checkbox', 'disabled', 'terms', 'privacy', 'marketing', 'provider', 'authorize', 'close'):
            clean[key] = item.get(key) is True
        result['controls'].append(clean)
    return result


def inspect_browser_snapshot(bridge, body, agent_id):
    """Observe one saved exact browser target. No arbitrary code/input/navigation."""
    from browser_pickup import CDP, find_browser_window, _matches_browser_window
    from multi_window import profile_data_directory
    _inspection_request(body, agent_id)
    deadline = time.monotonic() + 8
    class InspectionGate(Gate):
        def check(self):
            super().check()
            if time.monotonic() >= deadline:
                raise TimeoutError('Read-only browser inspection timed out.')
    gate = InspectionGate()
    profile, round_id = body['profile'], body['workflow_round_id']
    directory = profile_data_directory(bridge.root.parent, profile)
    from browser_backend import configure
    saved_workflow = json.loads((directory / 'workflow-progress.json').read_text(encoding='utf-8-sig'))
    binding_path = directory / 'simprint-binding.json'
    inspection_settings = {'profile': profile, 'browser_provider': saved_workflow.get('browser_provider', 'roxy')}
    if inspection_settings['browser_provider'] == 'simprint':
        binding = json.loads(binding_path.read_text(encoding='utf-8-sig'))
        inspection_settings['simprint_root'] = binding['root']
    elif inspection_settings['browser_provider'] == 'nex':
        binding = json.loads((directory / 'nex-binding.json').read_text(encoding='utf-8-sig'))
        inspection_settings.update(nex_api_port=binding['api_port'], nex_team_id=binding['team_id'])
    configure(inspection_settings, directory)
    def read_record(name):
        value = json.loads((directory / name).read_text(encoding='utf-8-sig'))
        if not isinstance(value, dict) or value.get('profile') != profile:
            raise ValueError('Inspection profile changed.')
        return value
    workflow = read_record('workflow-progress.json')
    session = read_record('github-session.json')
    preparation = read_record('github-preparation.json')
    if (workflow.get('round_id') != round_id or session.get('workflow_round_id') != round_id
            or preparation.get('workflow_round_id') != round_id
            or session.get('pickup_code_hash') != preparation.get('pickup_code_hash')):
        raise ValueError('Inspection round changed.')
    port = preparation.get('port')
    if type(port) is not int or not 0 < port < 65536:
        raise ValueError('Inspection port unavailable.')
    hwnd = find_browser_window(profile, gate)
    def get_local(path):
        gate.check()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open('http://127.0.0.1:' + str(port) + path,
                         timeout=max(.1, min(2, deadline-time.monotonic()))) as response:
            payload = response.read(262145)
            if len(payload) > 262144:
                raise ValueError('Inspection response exceeded bound.')
            return json.loads(payload)
    version = get_local('/json/version')
    if hashlib.sha256(version['webSocketDebuggerUrl'].encode()).hexdigest() != preparation.get('browser_id'):
        raise ValueError('Inspection browser changed.')
    key = session.get('pickup_code_hash')
    if re.fullmatch('[0-9a-f]{64}', str(key)) is None:
        raise ValueError('Inspection account binding unavailable.')
    if body['scope'] == 'oauth':
        state = read_record('workbuddy-progress/' + key + '.json')
        if state.get('email_hash') != key:
            raise ValueError('Inspection account changed.')
        target_id, allowed_hosts = state.get('target_id'), {'workbuddy.ai', 'www.workbuddy.ai', 'github.com'}
    else:
        target_id, allowed_hosts = session.get('target_id'), {'github.com'}
    targets = get_local('/json/list')
    if not isinstance(targets, list):
        raise ValueError('Inspection target unavailable.')
    candidates = [page for page in targets if isinstance(page, dict) and page.get('id') == target_id
                  and page.get('type') == 'page' and urlsplit(page.get('url', '')).hostname in allowed_hosts]
    if len(candidates) != 1:
        raise ValueError('Inspection saved target unavailable.')
    client = CDP(candidates[0]['webSocketDebuggerUrl'], gate, port)
    try:
        value = client.call('Runtime.evaluate', {'expression': BROWSER_INSPECTION_JS,
                         'returnByValue': True}, timeout=max(.1, deadline-time.monotonic()))
        if value.get('exceptionDetails'):
            raise ValueError('Inspection page could not be observed.')
        result = _sanitize_browser_inspection(value.get('result', {}).get('value'), allowed_hosts)
    finally:
        client.close()
    if read_record('workflow-progress.json').get('round_id') != round_id or not _matches_browser_window(hwnd, profile):
        raise ValueError('Inspection target changed while observing.')
    return {'status': 'observed', 'profile': profile, 'workflow_round_id': round_id,
            'scope': body['scope'], 'read_only': True, 'snapshot': result}


def _pickup_source_id(path):
    return hashlib.sha256(os.path.normcase(str(Path(path).absolute())).encode('utf-8')).hexdigest()


def _pickup_annotation_fields(code_hash, account, source_id):
    if (not isinstance(code_hash, str) or re.fullmatch('[0-9a-f]{64}', code_hash) is None
            or not isinstance(source_id, str) or re.fullmatch('[0-9a-f]{64}', source_id) is None):
        raise ValueError('Invalid pickup annotation fingerprint.')
    if account == PICKUP_PENDING_ACCOUNT:
        phase = 0
    elif (isinstance(account, str) and len(account) <= 39
          and re.fullmatch('[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*', account) is not None):
        phase = 1
    else:
        raise ValueError('Invalid pickup annotation account.')
    ident = hashlib.sha256(json.dumps([source_id, code_hash, phase, account],
                                     ensure_ascii=False, separators=(',', ':')).encode('utf-8')).hexdigest()
    return {'id': ident, 'source_id': source_id, 'code_hash': code_hash, 'account': account, 'phase': phase}


def _pickup_annotation_request(value, ident):
    if not isinstance(value, dict) or set(value) != {
            'version', 'id', 'source_id', 'code_hash', 'account', 'phase', 'created_ns'}:
        raise ValueError('Invalid pickup annotation request.')
    fields = _pickup_annotation_fields(value.get('code_hash'), value.get('account'), value.get('source_id'))
    if (value.get('version') != 1 or type(value.get('version')) is not int
            or any(value.get(key) != expected for key, expected in fields.items())
            or type(value.get('phase')) is not int or fields['id'] != ident
            or type(value.get('created_ns')) is not int or not 0 < value['created_ns'] < 10 ** 22):
        raise ValueError('Invalid pickup annotation correlation.')
    return value


def _pickup_receipt_matches(receipt, fields):
    return (isinstance(receipt, dict) and receipt.get('version') == 1
            and all(receipt.get(key) == value for key, value in fields.items()))


def _mailbox_annotation_fields(code_hash, source_id, *, legacy=False, phase='registered'):
    if any(not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None
           for value in (code_hash, source_id)):
        raise ValueError('Invalid mailbox annotation identity.')
    if phase not in ('registered', 'workbuddy_failed', 'already_registered') or legacy and phase != 'registered':
        raise ValueError('Invalid mailbox annotation phase.')
    namespace = ('mailbox\0' if legacy else 'mailbox-invalid\0' if phase == 'already_registered' else
                 'mailbox-workbuddy-failed\0' if phase == 'workbuddy_failed' else 'mailbox-registered\0')
    ident = hashlib.sha256((namespace + source_id + '\0' + code_hash).encode()).hexdigest()
    fields = {'id': ident, 'source_id': source_id, 'code_hash': code_hash}
    if not legacy:
        fields['phase'] = phase
    return fields


def _mailbox_annotation_request(value, ident):
    if not isinstance(value, dict):
        raise ValueError('Invalid mailbox annotation request.')
    legacy = value.get('version') == 1
    expected = {'version', 'id', 'source_id', 'code_hash', 'created_ns'} | (set() if legacy else {'phase'})
    if (set(value) != expected
            or type(value.get('version')) is not int or value['version'] not in (1, 2, 3, 4)
            or value['version'] == 2 and value.get('phase') != 'registered'
            or value['version'] == 3 and value.get('phase') != 'workbuddy_failed'
            or value['version'] == 4 and value.get('phase') != 'already_registered'
            or type(value.get('created_ns')) is not int or not 0 < value['created_ns'] < 10 ** 22):
        raise ValueError('Invalid mailbox annotation request.')
    fields = _mailbox_annotation_fields(value.get('code_hash'), value.get('source_id'), legacy=legacy,
                                        phase='registered' if legacy else value.get('phase'))
    if fields['id'] != ident or any(value.get(key) != expected for key, expected in fields.items()):
        raise ValueError('Invalid mailbox annotation correlation.')
    return value


def _gateway_receipt(value):
    """Validate the public confirmation attached to an authorized-file export."""
    from get_oauth_url import validate_request_id
    if not isinstance(value, dict) or value.get('status') != 'ok' or value.get('realm') != 'intl':
        raise ValueError('Missing gateway account confirmation.')
    request_id = validate_request_id(value.get('request_id'))
    uid = value.get('uid')
    if not isinstance(uid, str) or not uid.strip() or len(uid) > 512:
        raise ValueError('Missing gateway account identity.')
    return {'request_id': request_id, 'uid': uid, 'realm': 'intl', 'status': 'ok'}


def _account_export_id(username, email, authorized=False, gateway_receipt=None):
    suffix = '\0oauth\0' + gateway_receipt['request_id'] if authorized else ''
    return hashlib.sha256((email.lower() + '\0' + username.lower() + suffix).encode('utf-8')).hexdigest()


class Bridge:
    def __init__(self, root=None):
        self.capabilities = ()
        self.root = Path(root if root is not None else os.environ.get('ROXY_BRIDGE_DIR', str(DATA / 'bridge')))
        self.requests = self.root / 'requests'
        self.results = self.root / 'results'
        self.requests.mkdir(parents=True, exist_ok=True)
        self.results.mkdir(parents=True, exist_ok=True)
        key = self.root / 'channel.key'
        if not key.exists():
            try:
                with key.open('xb') as stream:
                    stream.write(secrets.token_bytes(32))
            except FileExistsError:
                pass
        deadline = time.monotonic() + .5
        while True:
            self.key = key.read_bytes()
            if len(self.key) == 32:
                break
            # Another controller can observe the exclusive-create file before
            # its creator finishes writing. Never replace a pre-existing key.
            if time.monotonic() >= deadline:
                raise RuntimeError('虚拟机连接密钥文件损坏，请保留 data 目录后重新配置连接。')
            time.sleep(.01)

    def sign(self, body):
        raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
        return hmac.new(self.key, raw, hashlib.sha256).hexdigest()

    def save(self, path, body):
        write_json(path, {'body': body, 'signature': self.sign(body)})

    def read(self, path):
        envelope = json.loads(Path(path).read_text(encoding='utf-8-sig'))
        body = envelope['body']
        if not hmac.compare_digest(envelope.get('signature', ''), self.sign(body)):
            raise ValueError('虚拟机消息校验失败。')
        return body

    def send(self, command, **values):
        ident = uuid.uuid4().hex
        body = {'protocol': PROTOCOL, 'id': ident, 'command': command, **values}
        self.save(self.requests / (ident + '.json'), body)
        return ident

    def response(self, ident):
        path = self.results / (ident + '.json')
        try:
            return self.read(path) if path.exists() else None
        except (ValueError, KeyError, OSError):
            return None

    def queue_account_export(self, username, password, email, created_at, authorized=False, gateway_receipt=None):
        if authorized:
            try:
                gateway_receipt = _gateway_receipt(gateway_receipt)
            except ValueError:
                raise WorkflowError('缺少本次网关入库成功回执，未提交授权成功标记。') from None
        ident = _account_export_id(username, email, authorized, gateway_receipt)
        record_hash = hashlib.sha256(json.dumps([username, password, email], ensure_ascii=False).encode('utf-8')).hexdigest()
        receipt = self.root / 'account-export-receipts' / (ident + '.json')
        if receipt.exists():
            saved = self.read(receipt)
            correlated = (not authorized or (saved.get('request_id') == gateway_receipt['request_id']
                          and saved.get('gateway_uid') == gateway_receipt['uid']))
            if saved.get('status') == 'saved' and saved.get('record_hash') == record_hash and correlated:
                return 'saved'
        path = self.root / 'account-exports' / (ident + '.json')
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {'id': ident, 'username': username, 'password': password, 'email': email,
                  'created_at': created_at, 'record_hash': record_hash, 'authorized': authorized}
        if authorized:
            record['gateway_receipt'] = gateway_receipt
        self.save(path, record)
        return 'queued'

    def queue_pickup_annotation(self, code_hash, account, source_id):
        """Queue one stage of a host-source annotation without sending the raw code/path."""
        try:
            fields = _pickup_annotation_fields(code_hash, account, source_id)
            receipt = self.root / 'pickup-annotation-receipts' / (fields['id'] + '.json')
            if receipt.exists():
                saved = self.read(receipt)
                if not _pickup_receipt_matches(saved, fields):
                    raise ValueError('Pickup annotation receipt mismatch.')
                if saved.get('status') == 'saved':
                    return 'saved'
                if saved.get('status') == 'error':
                    if saved.get('retryable') is not True:
                        raise ValueError('Non-retryable pickup annotation receipt.')
                else:
                    raise ValueError('Unexpected pickup annotation receipt.')
            path = self.root / 'pickup-annotations' / (fields['id'] + '.json')
            if path.exists():
                try:
                    _pickup_annotation_request(self.read(path), fields['id'])
                except FileNotFoundError:
                    # A different host controller may finish this exact queue
                    # item after exists(); its correlated receipt precedes unlink.
                    saved = self.read(receipt)
                    if not _pickup_receipt_matches(saved, fields):
                        raise ValueError('Pickup annotation receipt mismatch.')
                    if saved.get('status') == 'saved':
                        return 'saved'
                return 'queued'
            path.parent.mkdir(parents=True, exist_ok=True)
            self.save(path, {'version': 1, **fields, 'created_ns': time.time_ns()})
            return 'queued'
        except (OSError, UnicodeError, ValueError, KeyError, TypeError):
            raise WorkflowError('提货码标记的持久请求或回执无法校验，已保留现场，请重新连接后检查。') from None

    def queue_mailbox_annotation(self, code_hash, source_id, phase='registered'):
        """Queue only hashes; the guest cannot supply a host destination path."""
        try:
            fields = _mailbox_annotation_fields(code_hash, source_id, phase=phase)
            version = 4 if phase == 'already_registered' else 3 if phase == 'workbuddy_failed' else 2
            receipt = self.root / 'mailbox-annotation-receipts' / (fields['id'] + '.json')

            def saved_status():
                try:
                    saved = self.read(receipt)
                except FileNotFoundError:
                    return None
                if (not isinstance(saved, dict) or type(saved.get('version')) is not int or saved['version'] != version
                        or any(saved.get(key) != value for key, value in fields.items())):
                    raise ValueError('Mailbox annotation receipt mismatch.')
                if saved.get('status') == 'saved':
                    return 'saved'
                if saved.get('status') == 'error':
                    if saved.get('category') == 'receipt_write':
                        raise WorkflowError('原邮箱 TXT 的标记回执尚未保存；邮箱占用和待写请求已保留，请重新连接后续办。')
                    raise WorkflowError('宿主机原邮箱 TXT 标记未完成；邮箱占用和待写请求已保留，请恢复文件访问后重新连接。')
                raise ValueError('Invalid mailbox receipt status.')

            path = self.root / 'mailbox-annotations' / (fields['id'] + '.json')
            for attempt in range(3):
                if saved_status() == 'saved':
                    return 'saved'
                try:
                    request = self.read(path)
                except FileNotFoundError:
                    # The host may have acknowledged and removed this request
                    # after our first receipt read. Only a strictly correlated,
                    # signed receipt can turn that disappearance into success.
                    if saved_status() == 'saved':
                        return 'saved'
                    try:
                        self.save(path, {'version': version, **fields, 'created_ns': time.time_ns()})
                    except FileNotFoundError:
                        continue
                else:
                    _mailbox_annotation_request(request, fields['id'])
                return 'saved' if saved_status() == 'saved' else 'queued'
            raise WorkflowError('邮箱 TXT 标记队列正在更新；邮箱占用已保留，请稍后继续原任务。')
        except (OSError, UnicodeError, ValueError, KeyError, TypeError):
            raise WorkflowError('邮箱 TXT 标记请求或回执无法校验，邮箱占用已保留，请重新连接后检查。') from None

    def request_oauth_link(self, gate, request_tag, realm='intl'):
        ident = uuid.uuid4().hex
        request = self.root / 'oauth-url-requests' / (ident + '.json')
        response = self.root / 'oauth-url-results' / (ident + '.json')
        request.parent.mkdir(parents=True, exist_ok=True)
        self.save(request, {'id': ident, 'request_tag': request_tag, 'realm': realm})
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            gate.check()
            if response.exists():
                result = self.read(response)
                if result.get('status') != 'ok':
                    raise WorkflowError(result.get('message', '获取 WorkBuddy 授权链接失败。'))
                return result['response']
            gate.wait(.2)
        raise WorkflowError('等待 WorkBuddy 授权链接超时，请从获取链接步骤继续。')

    def request_oauth_status(self, gate, request_tag, request_id):
        """Ask the host for one correlated gateway query, without sending its key."""
        from get_oauth_url import sanitize_oauth_status, validate_request_id
        gate.check()
        validate_request_id(request_id)
        if not isinstance(request_tag, str) or not request_tag or len(request_tag) > 128:
            raise WorkflowError('缺少本轮宿主机授权查询标识，请重新连接后继续。')
        ident = uuid.uuid4().hex
        request = self.root / 'oauth-status-requests' / (ident + '.json')
        response = self.root / 'oauth-status-results' / (ident + '.json')
        request.parent.mkdir(parents=True, exist_ok=True)
        self.save(request, {'id': ident, 'request_tag': request_tag, 'request_id': request_id, 'realm': 'intl'})
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            gate.check()
            if response.exists():
                result = self.read(response)
                if result.get('id') != ident:
                    raise WorkflowError('宿主机授权查询响应与本次请求不一致。')
                if result.get('status') != 'ok':
                    raise WorkflowError(result.get('message', '查询网关授权状态失败。'))
                try:
                    status = sanitize_oauth_status(result.get('response'), request_id)
                except (ValueError, RuntimeError):
                    raise WorkflowError('宿主机未返回本次授权的有效网关确认。') from None
                if status['realm'] != 'intl':
                    raise WorkflowError('网关授权状态与本轮国际版配置不一致。')
                return status
            gate.wait(.2)
        raise WorkflowError('等待宿主机查询网关授权状态超时，已保留本次授权记录，可继续查询。')

    def ping(self, timeout=5):
        ident = self.send('ping')
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            response = self.response(ident)
            if response:
                self.agent_id = response.get('agent_id')
                self.capabilities = tuple(response.get('capabilities') or ())
                return response.get('status') == 'ready'
            time.sleep(.15)
        return False


class HostController:
    def __init__(self, log, on_profile_progress=None):
        self.log = log
        self.bridge = Bridge()
        self.run_id = None
        self.cancelled = threading.Event()
        self.oauth_workers = {}
        self.oauth_request_tag = None
        self.on_profile_progress = on_profile_progress
        self._profile_progress = None

    def service_saved_records(self):
        """File backfills never own the lifetime of browser workers or leases."""
        latest = None
        for name in ('flush_pickup_annotations', 'flush_mailbox_annotations', 'flush_account_exports'):
            try:
                value = getattr(self, name)()
                if name == 'flush_account_exports' and value:
                    latest = value
            except Exception:
                now = time.monotonic()
                warnings = getattr(self, '_record_warnings', {})
                if now >= warnings.get(name, 0):
                    labels = {'flush_pickup_annotations':'提货码TXT', 'flush_mailbox_annotations':'邮箱TXT',
                              'flush_account_exports':'账号文档'}
                    self.log(labels[name] + '补写尚未完成，待办已保留，浏览器任务继续运行。')
                    warnings[name] = now + 30
                    self._record_warnings = warnings
        return latest

    def service_saved_records_async(self):
        """Slow filesystem locks cannot delay worker leases or heartbeats."""
        thread = getattr(self, '_record_service_thread', None)
        if thread is None or not thread.is_alive():
            def service():
                value = self.service_saved_records()
                if value:
                    self._record_exported_path = value
            self._record_service_thread = threading.Thread(target=service, daemon=True)
            self._record_service_thread.start()
        return getattr(self, '_record_exported_path', None)

    def service_independent(self, name, callback):
        """Run one auxiliary service without coupling its error to browser gates."""
        try:
            return callback()
        except Exception:
            now = time.monotonic()
            warnings = getattr(self, '_independent_service_warnings', {})
            if now >= warnings.get(name, 0):
                labels = {'oauth': 'OAuth 辅助请求', 'invalid_sync': '邮箱失效标记同步',
                          'record_backfill': '账号 / 提货记录补写'}
                try:
                    self.log(labels.get(name, '辅助服务') + '暂不可用；浏览器窗口继续运行，稍后重试。')
                except Exception:
                    pass
                warnings[name] = now + 30
                self._independent_service_warnings = warnings
            return None

    def connect(self, settings):
        self.service_saved_records()
        if self.bridge.ping(timeout=1):
            self.log('虚拟机后台执行端已连接。')
            return
        from vm_link import prepare_share, bootstrap_console
        if self.cancelled.is_set():
            raise RuntimeError('已取消连接。')
        prepare_share(settings, BASE)
        self.log('已准备本任务的 VMware 共享目录，正在启动虚拟机后台执行端。')
        if self.cancelled.is_set():
            raise RuntimeError('已取消连接。')
        bootstrap_console(settings, self.cancelled)
        if not self.bridge.ping(timeout=30):
            raise RuntimeError('尚未连接执行端。请在虚拟机打开共享文件夹，运行 Start-GuestAgent.cmd，然后再连接。')
        self.log('虚拟机执行端已连接；后续流程不会在虚拟机显示助手主窗口。')

    def sync_source_invalid_markers(self, settings):
        now = time.monotonic()
        if now - getattr(self, '_last_source_invalid_sync', 0) < 1:
            return
        self._last_source_invalid_sync = now
        from mailbox_invalid import sync_source_disabled
        try:
            sync_source_disabled(settings, getattr(self.bridge, 'mailbox_root', self.bridge.root.parent))
            self._source_invalid_sync_error=False
        except (WorkflowError,OSError):
            if not getattr(self,'_source_invalid_sync_error',False):
                self.log('原邮箱TXT正在编辑或暂不可读，稍后重新同步失效标记；已有永久停用记录保持有效。')
            self._source_invalid_sync_error=True

    def stop_profile(self, profile, checkpoint):
        if not isinstance(self,LocalController):
            if not self.bridge.ping(timeout=2) or 'profile_stop' not in self.bridge.capabilities:
                raise WorkflowError('请先连接本测试版执行端，再单独停止窗口。')
        if (checkpoint.get('profile')!=profile
                or re.fullmatch('[0-9a-f]{32}',str(checkpoint.get('round_id'))) is None
                or re.fullmatch('[0-9a-f]{32}',str(checkpoint.get('execution_id'))) is None):
            raise WorkflowError('此窗口尚无准确的执行任务标识，请等待检查点后再停止。')
        path=self.bridge.root/'profile-stops'/(hashlib.sha256(profile.encode()).hexdigest()+'.json')
        self.bridge.save(path,{'profile':profile,'round_id':checkpoint['round_id'],
                               'execution_id':checkpoint['execution_id'],'stop':True})
        self.log('['+profile+'] 已发送仅停止此窗口的请求，其他窗口继续。')

    def reset_window(self, settings, expected):
        if not self.bridge.ping(timeout=2):
            raise WorkflowError('尚未连接虚拟机执行端，未清理旧任务。')
        if 'window_task_reset' not in self.bridge.capabilities:
            raise WorkflowError('请先使用3.9.0虚拟机执行端，再进行单窗口清理。')
        reset_id = settings['window_reset_id']
        ident = self.bridge.send('reset_window', agent_id=self.bridge.agent_id,
            profile=settings['profile'], expected=expected, reset_id=reset_id)
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            response = self.bridge.response(ident)
            if response:
                value = response.get('reset', {})
                if (response.get('agent_id') != self.bridge.agent_id or value.get('status') != 'cleared'
                        or value.get('profile') != settings['profile'] or value.get('reset_id') != reset_id):
                    raise WorkflowError(value.get('message') or '此窗口清理未完成，原任务记录已保留。')
                self._mark_reset_source(settings, value)
                return value
            if self.cancelled.is_set():
                raise WorkflowError('已停止等待单窗口清理；不会自动开始新流程，请先核对清理回执。')
            time.sleep(.1)
        raise WorkflowError('单窗口清理尚未返回回执，未自动开始新流程；请核对后继续。')

    def create_nex_windows(self, settings, names):
        from nex_mcp import window_names
        names=window_names(names)
        if not self.bridge.ping(timeout=2):
            raise WorkflowError('请先连接虚拟机执行端，再通过MCP创建窗口。')
        if 'nex_mcp_create' not in self.bridge.capabilities:
            raise WorkflowError('请先使用包含NEX MCP创建功能的3.9.0虚拟机执行端。')
        config={key:settings.get(key,'auto') for key in ('nex_user_data_dir','nex_api_port','nex_team_id')}
        ident=self.bridge.send('create_nex_windows',agent_id=self.bridge.agent_id,settings=config,names=names)
        self.management_id=ident
        self.log('正在通过虚拟机内的NEX MCP创建或补齐'+str(len(names))+'个指定名称窗口。')
        deadline=time.monotonic()+max(60,len(names)*100+30)
        try:
            while time.monotonic()<deadline:
                if self.cancelled.is_set():
                    self.bridge.send('cancel_nex_create',agent_id=self.bridge.agent_id,create_id=ident)
                    raise WorkflowError('已停止创建后续窗口；已发送请求的结果会保留待核对。')
                response=self.bridge.response(ident)
                if response:
                    result=response.get('creation',{})
                    if response.get('agent_id')!=self.bridge.agent_id or result.get('status')!='completed':
                        raise WorkflowError(result.get('message') or 'NEX MCP创建未完成，已保留创建记录。')
                    return result
                time.sleep(.15)
            self.bridge.send('cancel_nex_create',agent_id=self.bridge.agent_id,create_id=ident)
            raise WorkflowError('等待NEX MCP创建回执超时，已保留状态，未重复提交。')
        finally:
            self.management_id=None

    def _mark_reset_source(self, settings, value):
        if value.get('source_kind') == 'mailbox' and value.get('mailbox_hash') and settings.get('emails_path'):
            from mailbox_annotations import annotate_mailbox_file
            try:
                annotate_mailbox_file(settings['emails_path'], [value['mailbox_hash']],
                                      already_registered=True, require_match=False)
            except RuntimeError:
                self.log('原TXT失效后缀暂未回写，永久停用记录已保存；不会再分配旧邮箱。')
        self.log('[' + settings['profile'] + '] 已备份并清理旧任务，当前邮箱永久停用；历史与成本保留。')

    def mirror_inputs(self, settings):
        from flow_progress import source_for_resume
        settings={**settings,'source_mode':source_for_resume(settings,self.bridge.root.parent)}
        share = settings.get('share_name', 'NexWorkflow392')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,50}', share):
            raise ValueError('共享名称格式无效。')
        result = dict(settings)
        result.pop('codes_source_id', None)
        result.pop('emails_source_id', None)
        mailbox = settings.get('source_mode') == 'mailbox'
        direct = settings.get('run_intent') == 'resume' and settings.get('resume_step', 'auto') != 'auto'
        input_steps = ('browser_open', 'github_human', 'pickup_prepare', 'pickup_submit', 'pickup_wait', 'pickup_export', 'mailbox_load')
        keys = (('emails_path',) if mailbox else ('codes_path', 'username_path', 'password_path'))
        if direct and settings.get('resume_step') not in input_steps:
            # Existing account/action data live in the worker journal. An
            # unrelated missing TXT must not block an explicit later action.
            keys = ()
        if mailbox:
            # Host paths and abandoned pickup inputs must never be forwarded as
            # guest-local files. Old signup credentials live in durable secrets.
            for old_key in ('codes_path', 'username_path', 'password_path'):
                result[old_key] = ''
        for key in keys:
            value = str(settings.get(key, '')).strip()
            if not value:
                continue
            path = Path(os.path.expandvars(value)).expanduser()
            if not path.is_file():
                if (mailbox and (settings.get('run_intent') == 'resume' or settings.get('mode') == 'cache')
                        or not mailbox and key != 'codes_path' and settings.get('credentials_random', True)):
                    if mailbox and settings.get('run_intent') == 'resume':
                        original_id = _pickup_source_id(path)
                        if original_id in self._mailbox_sources():
                            result['emails_source_id'] = original_id
                    result[key] = ''
                    continue
                page = '提货码 / 直接 URL'
                raise ValueError(f'宿主机无法读取 {key}，请在“{page}”页选择宿主机文件。')
            if path.stat().st_size > 32 * 1024 * 1024:
                raise ValueError('输入 TXT 超过 32 MiB。')
            source_id = hashlib.sha256(os.path.normcase(str(path.absolute())).encode('utf-8')).hexdigest()
            relative = Path('data') / 'bridge' / 'input-files' / source_id / 'input.txt'
            destination = BASE / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.resolve() != path.resolve():
                shutil.copyfile(path, destination)
            result[key] = '\\\\vmware-host\\Shared Folders\\' + share + '\\' + str(relative)
            if key == 'codes_path':
                self.register_pickup_source(path)
                result['codes_source_id'] = source_id
            elif key == 'emails_path':
                result['emails_source_id'] = self.register_mailbox_source(path)
        result['execution'] = 'guest'
        if settings.get('execution') == 'host':
            result.update(controller_execution='host', layout_enabled=True, background_browser=True)
            slots = settings.get('profile_slots')
            valid_slots = ({name: slot for name, slot in slots.items()
                            if isinstance(name, str) and name.strip() and type(slot) is int and 0 <= slot < 10}
                           if isinstance(slots, dict) else {})
            if not valid_slots:
                profiles = settings.get('profiles') or [settings.get('profile')]
                valid_slots = {name: index for index, name in enumerate(profiles[:10])
                               if isinstance(name, str) and name.strip()}
            result['profile_slots'] = valid_slots
        result['account_export_to_host'] = True
        self.oauth_request_tag = uuid.uuid4().hex
        result['oauth_via_host'] = True
        result['oauth_request_tag'] = self.oauth_request_tag
        return result

    def _read_pickup_private(self, name):
        """Host-user DPAPI protects source paths/state from forged guest messages."""
        from secret_store import transform
        path = self.bridge.root.parent / (name + '.bin')
        if not path.exists():
            return {}
        row = json.loads(transform(path.read_bytes(), decrypt=True).decode('utf-8'))
        if (not isinstance(row, dict) or set(row) != {'version', 'kind', 'values'}
                or type(row.get('version')) is not int or row['version'] != 1
                or row.get('kind') != name or not isinstance(row.get('values'), dict)):
            raise ValueError('Invalid private pickup annotation state.')
        return row['values']

    def _write_pickup_private(self, name, values):
        from secret_store import transform
        path = self.bridge.root.parent / (name + '.bin')
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps({'version': 1, 'kind': name, 'values': values},
                         ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
        temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.new')
        try:
            with temporary.open('xb') as stream:
                stream.write(transform(raw))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def _pickup_sources(self):
        sources = self._read_pickup_private('pickup-sources')
        for source_id, row in sources.items():
            if (not isinstance(source_id, str) or re.fullmatch('[0-9a-f]{64}', source_id) is None
                    or not isinstance(row, dict) or set(row) != {'path'}
                    or not isinstance(row.get('path'), str) or not Path(row['path']).is_absolute()
                    or _pickup_source_id(row['path']) != source_id):
                raise ValueError('Invalid trusted pickup source.')
        return sources

    def register_pickup_source(self, path):
        """Only host-selected source files enter this private persistent mapping."""
        from account_records import account_file_lock
        source = Path(path).absolute()
        source_id = _pickup_source_id(source)
        try:
            with account_file_lock(self.bridge.root.parent / 'pickup-host-state.lock'):
                sources = self._pickup_sources()
                sources[source_id] = {'path': str(source)}
                self._write_pickup_private('pickup-sources', sources)
        except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError):
            raise RuntimeError('无法保存宿主机原提货码TXT的可信关联，未开始提货；请保留data后检查。') from None
        return source_id

    def _mailbox_sources(self):
        sources = self._read_pickup_private('mailbox-sources')
        for source_id, row in sources.items():
            if (not isinstance(source_id, str) or re.fullmatch('[0-9a-f]{64}', source_id) is None
                    or not isinstance(row, dict) or set(row) != {'path'}
                    or not isinstance(row.get('path'), str) or not Path(row['path']).is_absolute()
                    or _pickup_source_id(row['path']) != source_id):
                raise ValueError('Invalid trusted mailbox source.')
        return sources

    def register_mailbox_source(self, path):
        from account_records import account_file_lock
        source = Path(path).absolute()
        source_id = _pickup_source_id(source)
        try:
            with account_file_lock(self.bridge.root.parent / 'mailbox-host-state.lock'):
                sources = self._mailbox_sources()
                sources[source_id] = {'path': str(source)}
                self._write_pickup_private('mailbox-sources', sources)
        except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError):
            raise RuntimeError('无法保存原邮箱 TXT 的可信关联，未开始流程；请保留 data 后检查。') from None
        return source_id

    def flush_mailbox_annotations(self):
        """Write pending signed hashes only to host-selected original TXT files."""
        from account_records import account_file_lock
        from mailbox_annotations import (annotate_mailbox_file, collect_registered_mailbox_hashes,
                                         collect_workbuddy_failed_mailbox_hashes)
        from mailbox_invalid import invalid_record, append_invalid_audit
        latest = None

        def cleanup(path, code_hash, phase):
            # Readers in another process or HGFS client can briefly deny delete.
            # The durable saved receipt is authoritative; cleanup is retryable.
            pending_name = ('mailbox-invalid-pending' if phase == 'already_registered' else
                            'mailbox-workbuddy-failure-pending' if phase == 'workbuddy_failed'
                            else 'mailbox-annotation-pending')
            pending = self.bridge.root.parent / pending_name / (code_hash + '.json')
            for candidate in (path, pending):
                try:
                    candidate.unlink(missing_ok=True)
                except OSError:
                    pass

        def save_error(receipt, fields, category, error):
            details = {'category': category}
            seen = set()
            while error is not None and id(error) not in seen:
                seen.add(id(error))
                if isinstance(error, OSError):
                    if type(error.errno) is int:
                        details['errno'] = error.errno
                    if type(getattr(error, 'winerror', None)) is int:
                        details['winerror'] = error.winerror
                    break
                error = error.__cause__ or error.__context__
            try:
                version = (4 if fields.get('phase') == 'already_registered' else
                           3 if fields.get('phase') == 'workbuddy_failed' else 2 if fields.get('phase') == 'registered' else 1)
                self.bridge.save(receipt, {'version': version,
                                           **fields, 'status': 'error',
                                           'retryable': True, **details})
            except (OSError, ValueError, TypeError):
                # Preserve this request for a later host flush. Another worker
                # can still receive its own independent success receipt.
                pass

        try:
            with account_file_lock(self.bridge.root.parent / 'mailbox-host-state.lock'):
                paths = sorted((self.bridge.root / 'mailbox-annotations').glob('*.json'))
                if not paths:
                    return None
                sources = self._mailbox_sources()
                pickup_sources = self._pickup_sources() if any(self.bridge.read(path).get('version')==4 for path in paths) else {}
                data_root = getattr(self.bridge, 'mailbox_root', self.bridge.root.parent)
                registered = collect_registered_mailbox_hashes(data_root)
                requests = []
                # Verify the complete signed batch before touching source files.
                for path in paths:
                    row = _mailbox_annotation_request(self.bridge.read(path), path.stem)
                    if row['source_id'] not in sources and not (row['version']==4 and row['source_id'] in pickup_sources):
                        raise ValueError('Mailbox source not selected on host.')
                    legacy = row['version'] == 1
                    fields = _mailbox_annotation_fields(row['code_hash'], row['source_id'], legacy=legacy,
                              phase='registered' if legacy else row['phase'])
                    receipt = self.bridge.root / 'mailbox-annotation-receipts' / path.name
                    saved = None
                    if receipt.exists():
                        saved = self.bridge.read(receipt)
                        if (not isinstance(saved, dict) or type(saved.get('version')) is not int or saved['version'] != row['version']
                                or any(saved.get(key) != value for key, value in fields.items())
                                or saved.get('status') not in ('saved', 'error', 'ignored')):
                            raise ValueError('Mailbox annotation receipt mismatch.')
                    requests.append((path, row, fields, receipt, saved))
                failed = collect_workbuddy_failed_mailbox_hashes(data_root) if any(
                    row['version'] == 3 for _, row, _, _, _ in requests) else set()
                for path, row, fields, receipt, saved in requests:
                    original = Path((sources if row['source_id'] in sources else pickup_sources)[row['source_id']]['path'])
                    if row['version'] == 4:
                        record = invalid_record(data_root, row['code_hash'])
                        if not record or record['source_id'] != row['source_id']:
                            self.bridge.save(receipt, {'version': 4, **fields, 'status': 'error',
                                            'category': 'mailbox_invalid_unconfirmed', 'retryable': True})
                            continue
                        if saved and saved['status'] == 'saved':
                            cleanup(path, row['code_hash'], fields['phase'])
                            latest = original
                            continue
                        try:
                            if record.get('source_kind')=='pickup':
                                if row['source_id'] not in pickup_sources:
                                    raise ValueError('Pickup source mismatch')
                                report={'matched_lines':1}
                            else:
                                report = annotate_mailbox_file(original, row['code_hash'], already_registered=True)
                            append_invalid_audit(original, row['code_hash'], record,data_root=data_root)
                        except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as error:
                            save_error(receipt, fields, 'invalid_source_or_audit_write', error)
                            continue
                        try:
                            self.bridge.save(receipt, {'version': 4, **fields, 'status': 'saved',
                                                       'matched_lines': report['matched_lines']})
                        except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as error:
                            save_error(receipt, fields, 'receipt_write', error)
                            continue
                        latest = original
                        cleanup(path, row['code_hash'], fields['phase'])
                        continue
                    if row['code_hash'] not in registered:
                        # Old reserve-time v1 requests cannot mark a mailbox as
                        # registered. A new request also needs host-side proof.
                        self.bridge.save(receipt, {'version': row['version'], **fields,
                                        'status': 'ignored' if row['version'] == 1 else 'error',
                                        'category': 'registration_unconfirmed', 'retryable': row['version'] != 1})
                        if row['version'] == 1:
                            cleanup(path, row['code_hash'], fields.get('phase'))
                        continue
                    if row['version'] == 3 and row['code_hash'] not in failed:
                        self.bridge.save(receipt, {'version': row['version'], **fields, 'status': 'error',
                                        'category': 'workbuddy_failure_unconfirmed', 'retryable': True})
                        continue
                    if saved and saved['status'] == 'saved':
                        cleanup(path, row['code_hash'], fields.get('phase'))
                        latest = original
                        continue
                    try:
                        report = annotate_mailbox_file(original, row['code_hash'], workbuddy_failed=True) if row['version'] == 3 else annotate_mailbox_file(original, row['code_hash'])
                    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as error:
                        save_error(receipt, fields, 'source_write', error)
                        continue
                    try:
                        self.bridge.save(receipt, {'version': row['version'], **fields, 'status': 'saved',
                                                   'matched_lines': report['matched_lines']})
                    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as error:
                        save_error(receipt, fields, 'receipt_write', error)
                        continue
                    latest = original
                    cleanup(path, row['code_hash'], fields.get('phase'))
        except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError):
            raise RuntimeError('邮箱 TXT 的可信来源或签名队列无法校验，已保留占用和待写请求；请保留 data 后检查连接。') from None
        return latest

    def _pickup_annotation_state(self):
        states = self._read_pickup_private('pickup-annotation-state')
        for key, value in states.items():
            if not isinstance(value, dict) or set(value) != {
                    'source_id', 'code_hash', 'account', 'phase', 'created_ns', 'request_id'}:
                raise ValueError('Invalid private pickup annotation progress.')
            fields = _pickup_annotation_fields(value.get('code_hash'), value.get('account'), value.get('source_id'))
            expected_key = hashlib.sha256((fields['source_id'] + '\0' + fields['code_hash']).encode()).hexdigest()
            if (key != expected_key or fields['phase'] != value.get('phase')
                    or fields['id'] != value.get('request_id') or type(value.get('created_ns')) is not int
                    or not 0 < value['created_ns'] < 10 ** 22):
                raise ValueError('Invalid private pickup annotation correlation.')
        return states

    def flush_pickup_annotations(self):
        """Keep failed requests durable and isolate every request from its peers."""
        try:
            return self._flush_pickup_annotations()
        except Exception:
            now = time.monotonic()
            if now >= getattr(self, '_pickup_queue_warning_at', 0):
                self.log('提货码补写队列暂不可读，已保留待办，当前窗口与其他窗口继续运行。')
                self._pickup_queue_warning_at = now + 30
            return None

    def _flush_pickup_annotations(self):
        """Apply signed stage updates to the host's selected original, never its mirror."""
        from account_records import account_file_lock
        from pickup_annotations import annotate_pickup_file
        paths = sorted((self.bridge.root / 'pickup-annotations').glob('*.json'))
        if not paths:
            return None
        latest = None
        current, current_fields = None, None
        try:
            with account_file_lock(self.bridge.root.parent / 'pickup-host-state.lock'):
                sources = self._pickup_sources()
                states = self._pickup_annotation_state()
                pending = []
                for path in paths:
                    try:
                        row = _pickup_annotation_request(self.bridge.read(path), path.stem)
                        if row['source_id'] not in sources:
                            raise ValueError('Pickup source was not selected by this host.')
                    except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError):
                        self._pickup_write_warning(path.stem, 'request_validation')
                        continue
                    pending.append((row, path))
                # Apply later account associations first so stale provisional work
                # cannot downgrade the completed username even within one flush.
                pending.sort(key=lambda item: (item[0]['phase'], item[0]['created_ns']), reverse=True)
                for row, path in pending:
                    retry_after = getattr(self, '_pickup_retry_after', {})
                    if time.monotonic() < retry_after.get(path.stem, 0):
                        continue
                    current = row
                    current_fields = _pickup_annotation_fields(row['code_hash'], row['account'], row['source_id'])
                    key = hashlib.sha256((row['source_id'] + '\0' + row['code_hash']).encode()).hexdigest()
                    previous = states.get(key)
                    superseded = bool(previous and (
                        previous['phase'] > row['phase'] or (
                            previous['phase'] == row['phase'] and previous['created_ns'] > row['created_ns'])))
                    source = Path(sources[row['source_id']]['path'])
                    category = 'source_write'
                    try:
                        if not superseded:
                            annotate_pickup_file(source, row['code_hash'], row['account'])
                            states[key] = {name: row[name] for name in (
                                'source_id', 'code_hash', 'account', 'phase', 'created_ns')}
                            states[key]['request_id'] = row['id']
                            category = 'state_write'
                            self._write_pickup_private('pickup-annotation-state', states)
                            latest = source
                        receipt = self.bridge.root / 'pickup-annotation-receipts' / path.name
                        category = 'receipt_write'
                        receipt.parent.mkdir(parents=True, exist_ok=True)
                        acknowledgement = {'version': 1, **current_fields, 'status': 'saved',
                                           'disposition': 'superseded' if superseded else 'applied',
                                           'applied_account': states[key]['account']}
                        self.bridge.save(receipt, acknowledgement)
                        path.unlink(missing_ok=True)
                        retry_after.pop(path.stem, None)
                    except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError) as error:
                        try:
                            receipt = self.bridge.root / 'pickup-annotation-receipts' / path.name
                            self.bridge.save(receipt, {'version': 1, **current_fields, 'status': 'error',
                                'retryable': True, 'category': category,
                                'message': 'TXT补写待重试；提货记录保留，浏览器任务继续。'})
                        except (OSError, ValueError, TypeError):
                            pass
                        retry_after[path.stem] = time.monotonic() + 5
                        self._pickup_retry_after = retry_after
                        self._pickup_write_warning(path.stem, category, error)
                    current, current_fields = None, None
        except (OSError, UnicodeError, ValueError, KeyError, TypeError, RuntimeError):
            if current is not None and current_fields is not None:
                try:
                    receipt = self.bridge.root / 'pickup-annotation-receipts' / (current['id'] + '.json')
                    receipt.parent.mkdir(parents=True, exist_ok=True)
                    self.bridge.save(receipt, {'version': 1, **current_fields, 'status': 'error',
                                               'retryable': True, 'message': '宿主机原提货码TXT标记尚未完成，已保留待重试记录。'})
                except (OSError, ValueError, TypeError):
                    pass
            raise RuntimeError('宿主机原提货码TXT标记未完成，已保留本轮资料及待写入记录，请恢复文件访问后重新连接。') from None
        return latest

    def _pickup_write_warning(self, ident, category, error=None):
        now = time.monotonic()
        warned = getattr(self, '_pickup_write_warnings', {})
        if now < warned.get(ident, 0):
            return
        from pickup_annotations import PickupAnnotationError
        detail = str(error) if isinstance(error, PickupAnnotationError) else ''
        self.log('提货码TXT补写待重试（' + category + '）；领取记录已保留，所有窗口继续。' + detail)
        warned[ident] = now + 30
        self._pickup_write_warnings = warned

    def service_oauth_requests(self):
        if self.cancelled.is_set():
            return

        def fetch(ident, operation='url', request_id=None):
            from get_oauth_url import get_oauth_status, get_oauth_url, sanitize_oauth_status
            from oauth_config import load_oauth_key
            issued_at = time.time()
            try:
                if operation == 'status':
                    response = sanitize_oauth_status(get_oauth_status(load_oauth_key(DATA), request_id), request_id)
                    if response.get('realm') != 'intl':
                        raise RuntimeError('Unexpected authorization realm')
                    result = {'status': 'ok', 'response': response}
                else:
                    response = get_oauth_url(load_oauth_key(DATA), realm='intl')
                    result = {'status': 'ok', 'response': {'auth_url': response['auth_url'],
                              'request_id': response.get('request_id'), 'issued_at': issued_at}}
            except Exception as exc:
                message = str(exc)
                if message.startswith('HTTP 401'):
                    message = 'WorkBuddy 外部 Key 无效、缺失或已停用（HTTP 401）。'
                elif message.startswith('HTTP 403'):
                    message = 'WorkBuddy 外部 Key 缺少 account:auth 权限（HTTP 403）。'
                elif message.startswith('HTTP 400'):
                    message = 'WorkBuddy 授权请求参数不正确（HTTP 400）。'
                elif message.startswith('HTTP 404'):
                    message = '网关找不到本次授权记录或外部 Key 已变更（HTTP 404），请重新获取授权链接。'
                elif message.startswith('HTTP 502'):
                    message = '网关暂时无法访问官方授权服务（HTTP 502），可稍后继续。'
                elif message.startswith('HTTP 503'):
                    message = '网关账号池暂时不可用（HTTP 503），可稍后继续查询。'
                else:
                    message = ('查询 WorkBuddy 网关授权状态失败，已保留本次记录，请检查网络后继续。'
                               if operation == 'status' else '获取 WorkBuddy 授权链接失败，请检查 OAuth 设置和网络。')
                result = {'status': 'error', 'message': message}
            destination = self.bridge.root / ('oauth-status-results' if operation == 'status' else 'oauth-url-results') / (ident + '.json')
            destination.parent.mkdir(parents=True, exist_ok=True)
            self.bridge.save(destination, {'id': ident, **result})

        for path in (self.bridge.root / 'oauth-url-requests').glob('*.json'):
            if path.stem in self.oauth_workers or (self.bridge.root / 'oauth-url-results' / path.name).exists():
                continue
            try:
                body = self.bridge.read(path)
                if (body.get('id') != path.stem or body.get('request_tag') != self.oauth_request_tag
                        or body.get('realm') != 'intl' or not self.oauth_request_tag):
                    continue
            except (OSError, ValueError, KeyError):
                continue
            worker = threading.Thread(target=fetch, args=(path.stem,), daemon=True)
            self.oauth_workers[path.stem] = worker
            worker.start()

        for path in (self.bridge.root / 'oauth-status-requests').glob('*.json'):
            worker_id = 'status:' + path.stem
            if worker_id in self.oauth_workers or (self.bridge.root / 'oauth-status-results' / path.name).exists():
                continue
            try:
                from get_oauth_url import validate_request_id
                body = self.bridge.read(path)
                if (body.get('id') != path.stem or body.get('request_tag') != self.oauth_request_tag
                        or body.get('realm') != 'intl' or not self.oauth_request_tag):
                    continue
                request_id = validate_request_id(body.get('request_id'))
            except (OSError, ValueError, KeyError):
                continue
            worker = threading.Thread(target=fetch, args=(path.stem, 'status', request_id), daemon=True)
            self.oauth_workers[worker_id] = worker
            worker.start()

    def flush_account_exports(self):
        from account_records import account_file_lock
        # Several independent profile controllers may serve the same bridge.
        # Serialize both queue discovery and cleanup, not only the output file.
        with account_file_lock(self.bridge.root / 'account-export-host.lock'):
            return self._flush_account_exports_locked()

    def _flush_account_exports_locked(self):
        from account_records import append_account_record, desktop_account_file

        paths = sorted((self.bridge.root / 'account-exports').glob('*.json'))
        if not paths:
            return None
        target = desktop_account_file()
        saved_any = False
        try:
            for path in paths:
                record = self.bridge.read(path)
                if not isinstance(record, dict) or record.get('id') != path.stem:
                    raise ValueError('Account export identity mismatch.')
                record_hash = hashlib.sha256(json.dumps([record['username'], record['password'], record['email']],
                                                        ensure_ascii=False).encode('utf-8')).hexdigest()
                if record.get('record_hash') != record_hash:
                    raise ValueError('Account export record mismatch.')
                gateway_receipt = None
                if record.get('authorized'):
                    try:
                        gateway_receipt = _gateway_receipt(record.get('gateway_receipt'))
                        if _account_export_id(record['username'], record['email'], True, gateway_receipt) != path.stem:
                            raise ValueError('Authorization export request does not match its receipt.')
                    except ValueError:
                        legacy = self.bridge.root / 'legacy-account-exports'
                        legacy.mkdir(parents=True, exist_ok=True)
                        destination = legacy / path.name
                        if destination.exists():
                            destination = legacy / (path.stem + '.' + uuid.uuid4().hex + '.json')
                        path.replace(destination)
                        self.log('已保留并隔离旧版授权标记请求，请完成网关确认后再续办。')
                        continue
                receipt = self.bridge.root / 'account-export-receipts' / path.name
                if receipt.exists():
                    saved = self.bridge.read(receipt)
                    if not isinstance(saved, dict):
                        raise ValueError('Account export receipt mismatch.')
                    correlated = (not gateway_receipt or (
                        saved.get('request_id') == gateway_receipt['request_id']
                        and saved.get('gateway_uid') == gateway_receipt['uid']))
                    if (saved.get('id') == path.stem and saved.get('status') == 'saved'
                            and saved.get('record_hash') == record_hash and correlated):
                        try:
                            path.unlink(missing_ok=True)
                        except OSError:
                            pass
                        saved_any = True
                        continue
                added = append_account_record(target, record['username'], record['password'],
                                               record['email'], record['created_at'],
                                               authorized=bool(record.get('authorized')))
                receipt.parent.mkdir(parents=True, exist_ok=True)
                acknowledgement = {'id': path.stem, 'status': 'saved',
                                   'record_hash': record['record_hash'], 'path': str(target)}
                if gateway_receipt:
                    acknowledgement.update(request_id=gateway_receipt['request_id'], gateway_uid=gateway_receipt['uid'])
                self.bridge.save(receipt, acknowledgement)
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
                saved_any = True
                if added:
                    self.log('已将对应账号行标记为已成功授权。' if record.get('authorized') else
                             '已将成功创建的 GitHub 账号资料保存至宿主机桌面的 github账号.txt。')
        except (OSError, UnicodeError, ValueError, KeyError):
            raise RuntimeError('账号已创建，但写入宿主机桌面的 github账号.txt 未完成，请关闭占用文件的程序后重新连接。') from None
        return target if saved_any else None

    def run(self, settings):
        exported_path = self.service_saved_records()
        if not self.bridge.ping():
            raise RuntimeError('未连接虚拟机执行端，请先点击“连接虚拟机”。')
        if settings.get('independent_resume') and 'independent_resume' not in self.bridge.capabilities:
            raise RuntimeError('当前虚拟机执行端不支持独立续办，请退出旧执行端并连接本版执行端后再继续。')
        if settings.get('browser_provider') == 'simprint' and 'simprint_backend' not in self.bridge.capabilities:
            raise RuntimeError('当前虚拟机执行端不支持 Simprint，请运行本版部署脚本后再继续。')
        if settings.get('browser_provider') == 'nex' and 'nex_backend' not in self.bridge.capabilities:
            raise RuntimeError('当前虚拟机执行端不支持 NEX，请先在虚拟机运行本版“接入 NEX”脚本。')
        if settings.get('browser_provider') == 'nex' and 'nex_name_selection' not in self.bridge.capabilities:
            raise RuntimeError('当前虚拟机执行端仍使用固定 ID，请启动 3.8.1 执行端后使用按名称选择。')
        if settings.get('browser_provider') == 'nex' and 'nex_configurable_port' not in self.bridge.capabilities:
            raise RuntimeError('请启动 3.8.3 虚拟机执行端，以使用自定义端口或当前端口自动识别。')
        if 'ten_windows' not in self.bridge.capabilities or 'pickup_backfill_async' not in self.bridge.capabilities:
            raise RuntimeError('请在当前任务结束后连接3.9.1版后台；旧后台不支持本版独立补写、直接选步和10窗。')
        if 'four_window_fixes_392' not in self.bridge.capabilities:
            raise RuntimeError('当前后台尚未包含四窗口修复；请先完成旧任务，再启动本包3.9.2后台，未切换或停止旧任务。')
        if self.cancelled.is_set():
            return {'status': 'stopped', 'message': '已停止。', 'actions': []}
        if (settings.get('browser_provider')=='nex' and settings.get('run_intent')=='new'
                and settings.get('nex_create_missing',False)):
            names=settings.get('profiles') if settings.get('parallel_enabled') else [settings['profile']]
            self.create_nex_windows(settings,names)
        guest_settings = self.mirror_inputs(settings)
        self.service_saved_records()
        if self.cancelled.is_set():
            return {'status': 'stopped', 'message': '已停止。', 'actions': []}
        batch = bool(settings.get('parallel_enabled'))
        if batch:
            from multi_window import validated_profiles
            profiles = validated_profiles(guest_settings)
            command = 'run_profile' if settings.get('independent_resume') else 'run_batch'
            if command == 'run_profile' and (len(profiles) != 1 or settings.get('run_intent') not in ('new', 'resume')):
                raise ValueError('独立任务必须明确绑定一个窗口。')
        else:
            profiles, command = [], 'run'
        self.run_id = self.bridge.send(command, settings=guest_settings, agent_id=self.bridge.agent_id)
        self.log(f'已把 {len(profiles)} 个窗口的独立任务发给虚拟机执行端。' if batch else
                 '已把本轮配置发给虚拟机后台执行端。')
        offset = 0
        stop_sent = False
        events = self.bridge.root / 'events' / (self.run_id + '.jsonl')
        last_sequence, heartbeat_time = None, time.monotonic()
        last_lease, lease_sequence, idle_since = 0, 0, None
        leases = self.bridge.root / 'leases'
        leases.mkdir(parents=True, exist_ok=True)
        while True:
            if time.monotonic() - last_lease >= 1:
                lease_sequence += 1
                self.bridge.save(leases / (self.run_id + '.json'), {'id': self.run_id, 'sequence': lease_sequence})
                last_lease = time.monotonic()
            if self.cancelled.is_set() and not stop_sent:
                self.bridge.send('stop', run_id=self.run_id)
                stop_sent = True
            self.service_independent('oauth', self.service_oauth_requests)
            self.service_independent('invalid_sync',
                lambda: self.sync_source_invalid_markers(
                    {**settings, 'source_mode': guest_settings.get('source_mode')}))
            if batch and self.on_profile_progress:
                from multi_window import batch_path
                windows = []
                for index, profile in enumerate(profiles):
                    try:
                        row = self.bridge.read(batch_path(self.bridge, 'batch-progress', self.run_id, index))
                        if row.get('profile') != profile or row.get('index') != index:
                            raise ValueError('Profile progress mismatch.')
                    except (OSError, ValueError, KeyError):
                        row = {'profile': profile, 'index': index, 'status': 'pending', 'current': None}
                    windows.append(row)
                if windows != self._profile_progress:
                    self._profile_progress = windows
                    try:
                        self.on_profile_progress(windows)
                    except Exception:
                        pass
            response = self.bridge.response(self.run_id)
            latest_export = self.service_saved_records_async()
            if latest_export:
                exported_path = latest_export
            try:
                if events.exists():
                    with events.open('rb') as stream:
                        stream.seek(offset)
                        while True:
                            line = stream.readline()
                            if not line or not line.endswith(b'\n'):
                                break
                            try:
                                event = json.loads(line.decode('utf-8'))
                            except ValueError:
                                break
                            self.log(event['message'])
                            offset = stream.tell()
                heartbeat = self.bridge.read(self.bridge.root / 'heartbeat.json')
                signature = (heartbeat.get('agent_id'), heartbeat.get('sequence'))
                if signature != last_sequence:
                    last_sequence, heartbeat_time = signature, time.monotonic()
                accepted = (self.bridge.root / 'accepted' / (self.run_id + '.json')).exists()
                active_ids = heartbeat.get('active_ids')
                active_here = (self.run_id in active_ids if isinstance(active_ids, list)
                               else heartbeat.get('active_id') == self.run_id)
                if accepted and not active_here:
                    idle_since = idle_since or time.monotonic()
                else:
                    idle_since = None
            except (OSError, ValueError, KeyError):
                pass
            if response:
                self.run_id = None
                result = response['result']
                if exported_path:
                    result.update(account_export_state='saved', account_output_file=str(exported_path))
                return result
            if time.monotonic() - heartbeat_time > 15:
                return self.interrupted_result(guest_settings, 'agent_disconnected')
            if last_sequence and last_sequence[0] != self.bridge.agent_id:
                return self.interrupted_result(guest_settings, 'agent_restarted')
            if idle_since and time.monotonic() - idle_since > 5:
                return self.interrupted_result(guest_settings, 'job_missing')
            time.sleep(.2)

    def interrupted_result(self, settings, reason):
        from multi_window import aggregate_results, interrupted_profile_result
        ident = self.run_id
        self.bridge.send('stop', run_id=ident)
        profiles = settings.get('profiles') if settings.get('parallel_enabled') else [settings['profile']]
        windows = [interrupted_profile_result(self.bridge, ident, index, profile, 'stopped', reason,
                   directory=None if settings.get('parallel_enabled') else self.bridge.root.parent)
                   for index, profile in enumerate(profiles)]
        self.run_id = None
        return aggregate_results(windows) if settings.get('parallel_enabled') else windows[0]

    def stop(self):
        self.cancelled.set()
        if getattr(self,'management_id',None):
            self.bridge.send('cancel_nex_create',agent_id=self.bridge.agent_id,create_id=self.management_id)
        if self.run_id:
            self.bridge.send('stop', run_id=self.run_id)


class LocalController(HostController):
    """Supervise local browser workers without VMware or guest bootstrap."""
    def __init__(self, log, on_profile_progress=None):
        super().__init__(log, on_profile_progress)
        self.bridge = Bridge(DATA / 'local' / 'bridge')
        self.bridge.mailbox_root = DATA
        self.gate = Gate()

    def run(self, settings):
        from multi_window import batch_path, run_batch, validated_profiles
        self.service_saved_records()
        batch = bool(settings.get('parallel_enabled'))
        profiles = validated_profiles(settings) if batch else [settings['profile'].strip()]
        if not profiles[0]:
            raise ValueError('请填写本机 Roxy 目标窗口的准确名称。')
        if self.cancelled.is_set():
            return {'status': 'stopped', 'message': '已停止。', 'actions': []}
        self.gate = Gate()
        if (settings.get('browser_provider')=='nex' and settings.get('run_intent')=='new'
                and settings.get('nex_create_missing',False)):
            self.create_nex_windows(settings,profiles)
        self._profile_progress = None
        self.oauth_request_tag = uuid.uuid4().hex
        local_settings = {**settings, 'execution': 'local', 'profiles': profiles,
                          'parallel_enabled': True, 'layout_enabled': True,
                          'account_export_to_host': True,
                          'oauth_via_host': True, 'oauth_request_tag': self.oauth_request_tag}
        self.run_id = uuid.uuid4().hex
        ident = self.run_id
        outcome = {}

        def work():
            try:
                outcome['result'] = run_batch(self.bridge, ident, local_settings, self.gate, self.log)
            except Exception:
                # The UI still needs a terminal state for each requested window.
                outcome['result'] = {'status': 'failed', 'message': '本机执行端未完成，已有窗口和检查点保留。',
                                     'actions': [], 'windows': [
                                         {'profile': profile, 'status': 'failed', 'actions': [],
                                          'message': '本机执行端未完成，请核对对应窗口后续办。'}
                                         for profile in profiles]}

        sequence = 0
        last_lease = 0
        exported_path = None
        worker = threading.Thread(target=work, daemon=True)
        # Write the first lease before the first child process can read it.
        self.bridge.save(self.bridge.root / 'leases' / (ident + '.json'), {'id': ident, 'sequence': sequence})
        worker.start()
        self.log(f'正在本机操控 {len(profiles)} 个 Roxy 窗口；无需连接虚拟机。')
        try:
            while worker.is_alive():
                if self.cancelled.is_set():
                    self.gate.stop()
                if time.monotonic() - last_lease >= 1:
                    sequence += 1
                    self.bridge.save(self.bridge.root / 'leases' / (ident + '.json'),
                                     {'id': ident, 'sequence': sequence})
                    last_lease = time.monotonic()
                self.service_independent('invalid_sync',
                                         lambda: self.sync_source_invalid_markers(settings))
                self.service_independent('oauth', self.service_oauth_requests)
                latest_export = self.service_independent('record_backfill',
                                                         self.service_saved_records_async)
                exported_path = latest_export or exported_path
                if self.on_profile_progress:
                    windows = []
                    for index, profile in enumerate(profiles):
                        try:
                            row = self.bridge.read(batch_path(self.bridge, 'batch-progress', ident, index))
                            if row.get('profile') != profile or row.get('index') != index:
                                raise ValueError('Profile progress mismatch.')
                        except (OSError, ValueError, KeyError):
                            row = {'profile': profile, 'index': index, 'status': 'pending', 'current': None}
                        windows.append(row)
                    if windows != self._profile_progress:
                        self._profile_progress = windows
                        try:
                            self.on_profile_progress(windows)
                        except Exception:
                            pass
                worker.join(.1)
        finally:
            self.gate.stop()
            # Signed stop plus worker lease protects children if this supervisor
            # encounters an I/O failure before normal batch cleanup finishes.
            self.bridge.save(batch_path(self.bridge, 'batch-stops', ident), {'id': ident, 'stop': True})
            worker.join(30)
            self.run_id = None
        exported_path = self.service_saved_records() or exported_path
        result = outcome['result']
        if not batch:
            result = result['windows'][0]
        if exported_path:
            result.update(account_export_state='saved', account_output_file=str(exported_path))
        return result

    def reset_window(self, settings, expected):
        from window_reset import reset_window_task
        result = reset_window_task(self.bridge.root.parent, settings['profile'], expected,
                                   settings['window_reset_id'], mailbox_root=DATA)
        self._mark_reset_source(settings, result)
        return result

    def create_nex_windows(self,settings,names):
        from nex_mcp import create_windows
        return create_windows(settings,names,self.bridge.root.parent,uuid.uuid4().hex,self.gate,self.log)

    def stop(self):
        self.cancelled.set()
        self.gate.stop()


class GuestJobRegistry:
    """Track independent leases and disjoint profile jobs within the guest."""
    def __init__(self, bridge=None):
        self.jobs = {}
        self.bridge = bridge
        self.orphans = {}

    def active(self):
        return {ident: value for ident, value in self.jobs.items() if value['worker'].is_alive()}

    def running_profiles(self):
        occupied = set()
        for ident, value in self.active().items():
            for index, profile in enumerate(value['profiles']):
                terminal = False
                if self.bridge is not None:
                    try:
                        row = self.bridge.read(self.bridge.root / 'batch-progress' / ident / (str(index) + '.json'))
                        terminal = (row.get('index') == index and row.get('profile') == profile
                                    and row.get('status') in ('completed', 'failed', 'stopped'))
                    except (OSError, ValueError, KeyError):
                        pass
                if not terminal:
                    occupied.add(profile.casefold())
        return occupied

    def validate(self, command, settings):
        from multi_window import MAX_WINDOWS, validated_profiles
        if command in ('run_batch', 'run_profile'):
            profiles = validated_profiles(settings)
            if not settings.get('parallel_enabled'):
                raise ValueError('并发请求缺少独立窗口配置。')
        else:
            if settings.get('parallel_enabled'):
                raise ValueError('并发窗口需要批次请求。')
            profile = settings.get('profile')
            if not isinstance(profile, str) or not profile.strip():
                raise ValueError('目标窗口名称不能为空。')
            profiles = [profile.strip()]
        active = self.active()
        if active and command != 'run_profile':
            raise ValueError('其他窗口正在执行，请使用逐窗续办控件。')
        if command == 'run_profile' and (len(profiles) != 1 or settings.get('run_intent') not in ('new', 'resume')):
            raise ValueError('独立任务必须明确绑定一个窗口。')
        occupied = self.running_profiles()
        wanted = {profile.casefold() for profile in profiles}
        if occupied & wanted:
            raise ValueError('此窗口已在运行，请勿重复续办。')
        if len(occupied | wanted) > MAX_WINDOWS:
            raise ValueError('同时运行的窗口不能超过10个。')
        return profiles

    def add(self, ident, profiles, worker, gate, settings=None):
        self.jobs[ident] = {'profiles': list(profiles), 'worker': worker, 'gate': gate,
                            'settings': dict(settings or {'profiles': profiles, 'parallel_enabled': True}),
                            'finalized': False, 'lease_signature': None, 'last_host_update': time.monotonic()}

    def terminalize(self, ident, settings, reason, status='stopped'):
        from multi_window import aggregate_results, interrupted_profile_result, validated_profiles
        profiles = validated_profiles(settings) if settings.get('parallel_enabled') else [settings['profile']]
        windows = [interrupted_profile_result(self.bridge, ident, index, profile, status, reason,
                   directory=None if settings.get('parallel_enabled') else self.bridge.root.parent)
                   for index, profile in enumerate(profiles)]
        result = aggregate_results(windows) if settings.get('parallel_enabled') else windows[0]
        self.bridge.save(self.bridge.results / (ident + '.json'),
                         {'protocol': PROTOCOL, 'id': ident, 'result': result})
        return windows

    def reap(self):
        if self.bridge is None:
            return
        for ident, value in self.jobs.items():
            if value['worker'].is_alive() or value['finalized']:
                continue
            if self.bridge.response(ident) is None:
                self.terminalize(ident, value['settings'], 'supervisor_exit',
                                 'stopped' if value['gate'].event.is_set() else 'failed')
            value['finalized'] = True
        for ident, settings in list(self.orphans.items()):
            windows = self.terminalize(ident, settings, 'agent_restarted')
            if not any(row.get('retry_checkpoint') for row in windows):
                self.orphans.pop(ident, None)

    def recover_orphans(self, agent_id):
        """Stop accepted jobs from an older agent; never replay their business."""
        if self.bridge is None:
            return
        from multi_window import batch_path
        for path in (self.bridge.root / 'accepted').glob('*.json'):
            ident = path.stem
            if re.fullmatch('[0-9a-f]{32}', ident) is None or self.bridge.response(ident) is not None:
                continue
            try:
                accepted = self.bridge.read(path)
                body = self.bridge.read(self.bridge.requests / path.name)
                if (accepted.get('id') != ident or accepted.get('agent_id') == agent_id
                        or body.get('id') != ident or body.get('command') not in ('run', 'run_batch', 'run_profile')):
                    continue
                self.bridge.save(batch_path(self.bridge, 'batch-stops', ident), {'id': ident, 'stop': True})
                self.orphans[ident] = body['settings']
            except (OSError, ValueError, KeyError, TypeError):
                continue
        self.reap()

    def stop(self, ident=None):
        values = [self.jobs[ident]] if ident in self.jobs else ([] if ident is not None else list(self.jobs.values()))
        for value in values:
            value['gate'].stop()

    def check_leases(self, bridge):
        for ident, value in self.active().items():
            now = time.monotonic()
            if now - value.get('last_lease_check', -1) < 1:
                continue
            value['last_lease_check'] = now
            try:
                lease = bridge.read(bridge.root / 'leases' / (ident + '.json'))
                signature = (lease.get('id'), lease.get('sequence'))
                if signature[0] == ident and signature != value['lease_signature']:
                    value.update(lease_signature=signature, last_host_update=time.monotonic())
            except (OSError, ValueError, KeyError):
                pass
            if time.monotonic() - value['last_host_update'] > 15:
                value['gate'].stop()


def run_guest_agent():
    import ctypes as C
    mutex = kernel32.CreateMutexW(None, False, 'Local\\RoxyAutomationGuestAgent_v3')
    if C.get_last_error() == 183:
        return 0
    bridge = Bridge()
    agent_id = uuid.uuid4().hex
    jobs = GuestJobRegistry(bridge)
    jobs.recover_orphans(agent_id)
    inspections = {}
    management = {}
    cancelled = set()
    shutdown = False
    ocr = None
    ocr_lock = threading.Lock()

    def hotkey(action):
        if action == 'stop':
            jobs.stop()
            for item in management.values():
                item['gate'].stop()

    hotkeys = Hotkeys(hotkey)
    hotkeys.start()

    def work(ident, settings, task_gate):
        nonlocal ocr
        events = bridge.root / 'events' / (ident + '.jsonl')
        events.parent.mkdir(parents=True, exist_ok=True)

        def event(message):
            with events.open('a', encoding='utf-8', newline='\n') as stream:
                stream.write(json.dumps({'message': message}, ensure_ascii=False) + '\n')

        log = Logger(event)
        try:
            if settings.get('parallel_enabled'):
                from multi_window import run_batch
                result = run_batch(bridge, ident, settings, task_gate, log)
            else:
                from flow_progress import execute
                if ocr is None:
                    with ocr_lock:
                        if ocr is None:
                            from roxy_helper import OCR
                            task_gate.check()
                            ocr = OCR()
                result = execute(settings, task_gate, log, ocr)
        except Exception as exc:
            result = {'status': 'stopped' if task_gate.event.is_set() else 'failed',
                      'message': str(exc), 'actions': []}
            log(str(exc))
        bridge.save(bridge.results / (ident + '.json'), {'protocol': PROTOCOL, 'id': ident, 'result': result})

    def inspect(ident, body):
        try:
            observation = inspect_browser_snapshot(bridge, body, agent_id)
        except Exception:
            observation = {'status': 'failed', 'read_only': True,
                           'message': '只读浏览器检查未完成；目标窗口、轮次或已保存标签可能已变化。'}
        bridge.save(bridge.results / (ident + '.json'),
                    {'protocol': PROTOCOL, 'id': ident, 'agent_id': agent_id, 'inspection': observation})

    def create_nex(ident, body, gate):
        try:
            from nex_mcp import create_windows
            result=create_windows(body.get('settings',{}),body['names'],bridge.root.parent,ident,gate)
        except Exception as exc:
            result={'status':'failed','message':str(exc) if isinstance(exc,(WorkflowError,Cancelled))
                    else 'NEX MCP创建未完成，已保留意图与已创建窗口，不会盲目重复。'}
        bridge.save(bridge.results / (ident+'.json'),
                    {'protocol':PROTOCOL,'id':ident,'agent_id':agent_id,'creation':result})

    sequence, last_heartbeat = 0, 0
    try:
        while True:
            jobs.reap()
            if (shutdown and not jobs.active() and not any(thread.is_alive() for thread in inspections.values())
                    and not any(item['worker'].is_alive() for item in management.values())):
                break
            jobs.check_leases(bridge)
            if time.monotonic() - last_heartbeat >= 1:
                sequence += 1
                active_ids = list(jobs.active())
                bridge.save(bridge.root / 'heartbeat.json', {'protocol': PROTOCOL, 'agent_id': agent_id,
                            'pid': os.getpid(), 'sequence': sequence,
                            'capabilities': list(AGENT_CAPABILITIES),
                            'active_id': active_ids[0] if active_ids else None, 'active_ids': active_ids,
                            'active_management_ids':[ident for ident,item in management.items() if item['worker'].is_alive()]})
                last_heartbeat = time.monotonic()
            for request in sorted(bridge.requests.glob('*.json')):
                ident = request.stem
                if not re.fullmatch('[0-9a-f]{32}', ident) or (bridge.results / (ident + '.json')).exists():
                    continue
                try:
                    body = bridge.read(request)
                    if body.get('id') != ident or body.get('protocol') != PROTOCOL:
                        raise ValueError('执行端消息版本不匹配。')
                    action = body.get('command')
                    if action == 'create_nex_windows':
                        if body.get('agent_id')!=agent_id or shutdown:
                            raise ValueError('NEX创建请求的执行端已变化。')
                        from nex_mcp import window_names
                        names=window_names(body.get('names'))
                        if any(name.casefold() in jobs.running_profiles() for name in names):
                            raise ValueError('目标窗口仍在执行，未更改其环境。')
                        if ident in management:
                            continue
                        gate=Gate()
                        worker=threading.Thread(target=create_nex,args=(ident,body,gate),daemon=True)
                        management[ident]={'worker':worker,'gate':gate,'names':names}
                        worker.start()
                        continue
                    if action == 'cancel_nex_create':
                        if body.get('agent_id')!=agent_id:
                            raise ValueError('创建取消请求的执行端已变化。')
                        pending=management.get(body.get('create_id'))
                        if pending:
                            pending['gate'].stop()
                        bridge.save(bridge.results / (ident+'.json'),
                            {'protocol':PROTOCOL,'id':ident,'status':'ready','agent_id':agent_id})
                        continue
                    if action == 'reset_window':
                        profile = body.get('profile')
                        creating={name.casefold() for item in management.values() if item['worker'].is_alive()
                                  for name in item['names']}
                        if (body.get('agent_id') != agent_id or not isinstance(profile, str)
                                or profile.casefold() in jobs.running_profiles() or profile.casefold() in creating or shutdown):
                            raise ValueError('此窗口仍在运行或执行端已变化，未清理。')
                        try:
                            from window_reset import reset_window_task
                            reset = reset_window_task(bridge.root.parent, profile, body.get('expected'), body.get('reset_id'))
                        except (WorkflowError, OSError, ValueError) as exc:
                            reset = {'status': 'failed', 'message': str(exc) if isinstance(exc, WorkflowError)
                                     else '单窗口清理未完成，备份与原记录已保留。'}
                        bridge.save(bridge.results / (ident + '.json'),
                            {'protocol': PROTOCOL, 'id': ident, 'agent_id': agent_id, 'reset': reset})
                        continue
                    if action == 'inspect_browser':
                        _inspection_request(body, agent_id)
                        if ident in inspections:
                            continue
                        if shutdown or any(thread.is_alive() for thread in inspections.values()):
                            raise ValueError('只读检查正在执行，请稍后重试。')
                        worker = threading.Thread(target=inspect, args=(ident, body), daemon=True)
                        inspections[ident] = worker
                        worker.start()
                        continue
                    if action in ('run', 'run_batch', 'run_profile'):
                        if body.get('agent_id') != agent_id:
                            raise ValueError('执行端已重启，请从检查点发起新的续办请求。')
                        if ident in jobs.jobs:
                            continue
                        if shutdown:
                            raise ValueError('执行端正在退出。')
                        settings = body['settings']
                        profiles = jobs.validate(action, settings)
                        creating={name.casefold() for item in management.values() if item['worker'].is_alive()
                                  for name in item['names']}
                        if creating & {profile.casefold() for profile in profiles}:
                            raise ValueError('目标窗口正在创建，请等待创建回执后再启动流程。')
                        gate = Gate()
                        if ident in cancelled:
                            gate.stop()
                        if not jobs.active():
                            try:
                                hotkeys.apply(settings['start_hotkey'], settings['stop_hotkey'])
                            except Exception:
                                pass
                        accepted = bridge.root / 'accepted'
                        accepted.mkdir(parents=True, exist_ok=True)
                        bridge.save(accepted / (ident + '.json'), {'id': ident, 'agent_id': agent_id})
                        worker = threading.Thread(target=work, args=(ident, settings, gate), daemon=True)
                        jobs.add(ident, profiles, worker, gate, settings)
                        worker.start()
                        continue
                    if action == 'stop':
                        run_id = body.get('run_id')
                        if not isinstance(run_id, str) or re.fullmatch('[0-9a-f]{32}', run_id) is None:
                            raise ValueError('停止请求缺少有效任务标识。')
                        cancelled.add(run_id)
                        jobs.stop(run_id)
                    elif action == 'shutdown':
                        shutdown = True
                        jobs.stop()
                        for item in management.values():
                            item['gate'].stop()
                    elif action != 'ping':
                        raise ValueError('执行端不接受此操作。')
                    bridge.save(bridge.results / (ident + '.json'), {'protocol': PROTOCOL, 'id': ident,
                                'status': 'ready', 'agent_id': agent_id, 'capabilities': list(AGENT_CAPABILITIES)})
                except Exception:
                    bridge.save(bridge.results / (ident + '.json'), {'protocol': PROTOCOL, 'id': ident,
                                'result': {'status': 'failed', 'message': '执行端无法接受本次请求，请检查连接和配置。', 'actions': []}})
            time.sleep(.1)
    finally:
        hotkeys.commands.put(('quit',))
        hotkeys.join(timeout=1)
        kernel32.CloseHandle(mutex)
    return 0
