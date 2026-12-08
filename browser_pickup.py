"""One-code pickup using the selected Roxy window's local Chrome DevTools socket."""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.request
from urllib.parse import urlsplit
import uuid

from roxy_helper import (DATA, Cancelled, Gate, WorkflowError, process_path,
                         user32, window_text, windows, write_json)
from pickup_annotations import PickupAnnotationError, parse_pickup_line

PICKUP_URL = 'https://usapiops.com/#accountListTitle'
CODE_RE = re.compile(r'^ZKAI(?:(?:-(?:WJ|YJ))|(?:-(?:OUT|PRO|ICL|GMA|PLUS)-(?:OA|NA|MA|CL|C2|GH|G2|AM|A2|AW|A3|VT|V3|K1|R1)))?-[A-Z0-9]{64}$')
MODES = {'all': '完整流程：GitHub 人工验证 → 提货 → 注册 → 仓库 → OAuth', 'github': '继续当前窗口：GitHub 注册 / 登录 / 建仓库',
         'oauth': '只继续当前窗口：WorkBuddy OAuth',
         'full': '清缓存 → 打开窗口 → 提货（到导出中心）', 'web': '只继续当前窗口提货', 'cache': '只清缓存并打开窗口'}


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def safe_message(text):
    text = re.sub(r'ZKAI-[A-Z0-9-]+', '[提货码]', str(text), flags=re.I)
    text = re.sub(r'https?://[^\s<>"\']+', '[URL]', text)
    return text[:300]


def read_lines(path):
    path = Path(os.path.expandvars(str(path))).expanduser()
    if not path.is_file():
        raise WorkflowError(f'找不到 TXT 文件：{path}')
    if path.stat().st_size > 32 * 1024 * 1024:
        raise WorkflowError(f'TXT 文件超过 32 MiB：{path.name}')
    raw = path.read_bytes()
    encodings = ['utf-16'] if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else ['utf-8-sig', 'gb18030']
    for encoding in encodings:
        try:
            text = raw.decode(encoding)
            if '\x00' in text:
                raise UnicodeError('unexpected NUL')
            return [(number, line) for number, line in enumerate(text.splitlines(), 1) if line.strip()]
        except UnicodeError:
            pass
    raise WorkflowError(f'TXT 编码无法识别，请另存为 UTF-8：{path.name}')


@dataclass
class Ticket:
    path: str
    line: int
    code: str = field(repr=False)
    code_hash: str = ''
    pending: dict | None = None
    reservation_round_id: str | None = None


class PickupStore:
    """Select new codes in TXT order; resume an occupied code only when requested."""
    def __init__(self, directory=DATA):
        from usage_history import UsageHistory

        self.directory = Path(directory)
        self.journal_path = self.directory / 'pickup-progress.json'
        self.value = {'version': 1, 'entries': {}}
        if self.journal_path.exists():
            try:
                self.value = json.loads(self.journal_path.read_text(encoding='utf-8-sig'))
                if self.value.get('version') != 1 or not isinstance(self.value['entries'], dict):
                    raise ValueError('unsupported journal')
                for key, entry in self.value['entries'].items():
                    if not isinstance(entry, dict):
                        raise ValueError('invalid entry')
                    if entry.get('status') in ('submitted', 'completed') and (
                            not re.fullmatch(r'[0-9a-f]{64}', key)
                            or entry.get('code_hash', key) != key):
                        raise ValueError('invalid occupied code identity')
            except Exception as exc:
                raise WorkflowError('提货进度文件损坏，已停止以避免重复领取。请保留 data 目录。') from exc
        self.shared_root = Path(os.environ.get('ROXY_MAILBOX_DATA_DIR') or self.directory)
        self.history = UsageHistory(self.shared_root)
        if self.shared_root != self.directory:
            parents = [self.shared_root] + ([self.shared_root/'local'] if (self.shared_root/'local').is_dir() else [])
            directories = list(parents)
            for parent in parents:
                directories.extend(p for p in (parent/'profiles').glob('*') if p.is_dir() and re.fullmatch(r'[0-9a-f]{64}',p.name))
            for directory in directories:
                for key in UsageHistory(directory).hashes('pickup'):
                    self.history.remember('pickup', key)
                journal = directory/'pickup-progress.json'
                if journal.exists():
                    try:
                        old=json.loads(journal.read_text(encoding='utf-8-sig'))
                        if old.get('version')!=1 or not isinstance(old.get('entries'),dict):
                            raise ValueError('Invalid legacy pickup journal')
                        for key,row in old['entries'].items():
                            if not isinstance(row,dict):raise ValueError('Invalid legacy pickup entry')
                            if row.get('status') in ('submitted','completed'):
                                if not re.fullmatch(r'[0-9a-f]{64}',key) or row.get('code_hash',key)!=key:
                                    raise ValueError('Invalid legacy pickup identity')
                                self.history.remember('pickup',key)
                    except (OSError,ValueError,TypeError,AttributeError):
                        raise WorkflowError('历史窗口提货记录无法校验，已停止以防重复领取。') from None
        # Older releases only kept occupied values in pickup-progress.json.
        # Migrate their hashes without requiring the original TXT or retaining plaintext.
        for key, entry in self.value['entries'].items():
            if entry.get('status') in ('submitted', 'completed'):
                self.history.remember('pickup', key)

    def select(self, path, resume_current=False, profile=None, code_hash=None):
        if not str(path).strip():
            raise WorkflowError('请先选择“提货码 TXT”文件。')
        rows = read_lines(path)
        if not rows:
            raise WorkflowError('提货码 TXT 是空文件；请保存至少一行有效提货码后再开始。')
        entries = self.value['entries']
        parsed_rows = []
        for number, line in rows:
            try:
                code, annotation = parse_pickup_line(line)
            except PickupAnnotationError:
                raise WorkflowError(f'提货码 TXT 第 {number} 行的已使用标注无法识别，未领取；请保留该行后核对。') from None
            parsed_rows.append((number, code, annotation))
        if resume_current:
            by_hash = {}
            for number, code, _annotation in parsed_rows:
                by_hash.setdefault(digest(code), (number, code))
            if code_hash is not None and not re.fullmatch(r'[0-9a-f]{64}', str(code_hash)):
                raise WorkflowError('续办提货码的记录标识无效，请保留 data 目录后核对。')
            eligible = {key: entry for key, entry in entries.items()
                        if (profile is None or entry.get('profile') == profile)
                        and (code_hash is None or key == code_hash)}
            pending = [(key, entry) for key, entry in eligible.items()
                       if entry.get('status') == 'submitted']
            present = [(key, entry) for key, entry in pending if key in by_hash]
            if len(present) > 1:
                raise WorkflowError('当前窗口存在多个待核对提货码，请在 TXT 中只保留需要续办的一条后继续。')
            if present:
                key, entry = present[0]
                return self._resume_ticket(path, by_hash[key], key, entry)
            if pending:
                raise WorkflowError('上次已提交的提货码已从 TXT 移除；请恢复该行，继续核对原任务。')
            completed = [(key, entry) for key, entry in eligible.items()
                         if entry.get('status') == 'completed' and key in by_hash]
            if completed:
                key, entry = max(completed, key=lambda item: item[1].get('completed_at', ''))
                return self._resume_ticket(path, by_hash[key], key, entry)
            if code_hash is not None:
                raise WorkflowError('没有找到与当前窗口及指定提货码一致的续办记录；未选择其他提货码。')
        used = self.history.hashes('pickup')
        from pickup_source import claim_hashes
        used.update(claim_hashes(self.shared_root))
        # A user may duplicate a code within the same TXT, leaving one copy
        # annotated and another bare. All copies share the occupied identity.
        used.update(digest(code) for _number, code, annotation in parsed_rows if annotation is not None)
        for number, code, annotation in parsed_rows:
            key = digest(code)
            if annotation is not None or key in used or entries.get(key, {}).get('status') in ('submitted', 'completed'):
                continue
            if not CODE_RE.fullmatch(code):
                raise WorkflowError(f'提货码 TXT 第 {number} 行格式不正确，未跳过、未领取。')
            return Ticket(str(path), number, code, key)
        raise WorkflowError('此 TXT 中的提货码均已完成或已使用/占用；没有未使用的提货码，未继续领取。')

    def _resume_ticket(self, path, row, key, entry):
        number, code = row
        source_id = digest(os.path.normcase(os.path.abspath(path)))
        if entry.get('source_id') != source_id:
            sources = {value for value in entry.get('source_ids', []) if isinstance(value, str)}
            if entry.get('source_id'):
                sources.add(entry['source_id'])
            sources.add(source_id)
            entry.update(source_id=source_id, source_ids=sorted(sources))
            write_json(self.journal_path, self.value)
        return Ticket(str(path), number, code, key, entry, entry.get('workflow_round_id'))

    def submitted(self, ticket, profile, before_accounts):
        from pickup_source import claim_record
        from account_records import account_file_lock
        with account_file_lock(self.shared_root/'pickup-allocation.lock'):
            claim = claim_record(self.shared_root,ticket.code_hash)
            if claim and (claim['profile'] != profile or claim['round_id'] != ticket.reservation_round_id
                          or claim['phase'] != 'reserved'):
                raise WorkflowError('该提货码已被其他窗口或轮次占用，未发送领取。')
            self._submitted(ticket,profile,before_accounts)
            if claim:
                write_json(self.shared_root/'pickup-claims'/(ticket.code_hash+'.json'), {**claim,'phase':'submitted'})

    def _submitted(self, ticket, profile, before_accounts):
        if digest(ticket.code) != ticket.code_hash:
            raise WorkflowError('提货码与本轮记录标识不一致，未发送领取。')
        if ticket.pending or self.value['entries'].get(ticket.code_hash, {}).get('status') in ('submitted', 'completed'):
            raise WorkflowError('该提货码已有领取记录，请显式续办原任务；未重复提交。')
        # An atomic immutable history claim also protects against two instances
        # that both preflighted the same TXT before either one submitted it.
        if not self.history.remember('pickup', ticket.code_hash):
            raise WorkflowError('该提货码已使用或被另一轮占用，未重复发送领取。')
        entry = {'status': 'submitted', 'code_hash': ticket.code_hash,
                 'source_id': digest(os.path.normcase(os.path.abspath(ticket.path))),
                 'line': ticket.line, 'profile': profile,
                 'baseline_accounts': [digest(a) for a in before_accounts],
                 'submitted_at': time.strftime('%Y-%m-%d %H:%M:%S')}
        if ticket.reservation_round_id:
            entry['workflow_round_id'] = ticket.reservation_round_id
        self.value['entries'][ticket.code_hash] = entry
        write_json(self.journal_path, self.value)
        ticket.pending = entry

    def complete(self, ticket, result):
        entry = self.value['entries'][ticket.code_hash]
        if entry.get('code_hash', ticket.code_hash) != ticket.code_hash:
            raise WorkflowError('提货完成记录与本轮提货码不一致，未覆盖结果。')
        if result.get('profile') is not None and result['profile'] != entry.get('profile'):
            raise WorkflowError('提货完成结果属于其他窗口，未覆盖本轮记录。')
        if result.get('code_hash',ticket.code_hash) != ticket.code_hash:
            raise WorkflowError('提货完成结果与本轮原码不一致，未覆盖邮箱。')
        self.history.remember('pickup', ticket.code_hash)
        result_path = self.directory / 'pickup-results' / (ticket.code_hash[:20] + '.json')
        write_json(result_path, result)
        from mailbox_costs import record_cost, MailboxCostError
        if result.get('email'):
            from mailbox_source import _valid_email
            if not _valid_email(result['email']):
                raise WorkflowError('提货邮箱格式无效，已保留领取记录。')
            try: record_cost(self.shared_root, digest(result['email'].lower()))
            except MailboxCostError:
                raise WorkflowError('邮箱已领取但成本尚未保存，请续办本轮，未重复领取。') from None
        entry.update(status='completed', completed_at=time.strftime('%Y-%m-%d %H:%M:%S'),
                     result_file=str(result_path.relative_to(self.directory)))
        write_json(self.journal_path, self.value)
        from pickup_source import claim_record
        claim = claim_record(self.shared_root,ticket.code_hash)
        if claim:
            write_json(self.shared_root/'pickup-claims'/(ticket.code_hash+'.json'), {**claim,'phase':'completed'})
        return str(result_path)


def preflight(settings, store, log):
    if settings.get('credentials_random', True):
        log('新账号的用户名和密码将自动生成，已有任务沿用已保存资料。')
    else:
        for key, label in [('username_path', 'username'), ('password_path', 'password')]:
            path = settings.get(key, '').strip()
            if path:
                count = len(read_lines(path))
                log(f'{label} TXT 可读取：{count} 个非空行；本阶段不消耗。')
    from flow_progress import PICKUP_STEPS
    resume_current = settings.get('mode') == 'web' or settings.get('resume_step') in PICKUP_STEPS
    ticket = store.select(settings.get('codes_path', ''), resume_current=resume_current,
                          profile=settings['profile'])
    if ticket.pending and ticket.pending['profile'] != settings['profile']:
        raise WorkflowError('上次待核对记录属于另一个窗口名称，请恢复原窗口名称后继续。')
    log(f'本轮读取提货码 TXT 第 {ticket.line} 行；每次只处理一行。')
    return ticket


def local_json(port, path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f'http://127.0.0.1:{int(port)}{path}', timeout=4) as response:
        return json.load(response)


class BrowserNotOpen(WorkflowError):
    """The selected Roxy browser has no open window yet."""


def _matches_browser_window(hwnd, profile):
    from browser_backend import selected, matches_window
    if selected(profile):
        return matches_window(hwnd, profile)
    return bool(user32.IsWindow(hwnd) and user32.IsWindowVisible(hwnd)
                and window_text(hwnd, True) == 'Chrome_WidgetWin_1'
                and Path(process_path(hwnd)).name.lower() == 'roxychrome.exe'
                and window_text(hwnd).strip() == profile)


def find_browser_window(profile, gate=None):
    """Read only the exact named Roxy HWND; startup/DevTools may still be pending."""
    from browser_backend import selected, find_window
    if selected(profile):
        return find_window(profile, gate or Gate())
    if gate is not None:
        gate.check()
    candidates = [hwnd for hwnd in windows() if _matches_browser_window(hwnd, profile)]
    if not candidates:
        raise BrowserNotOpen(f'没有找到已打开 Roxy 窗口“{profile}”。请先打开目标窗口。')
    if len(candidates) != 1:
        raise WorkflowError(f'没有找到唯一的已打开 Roxy 窗口“{profile}”。请先打开目标窗口。')
    return candidates[0]


def browser_info(profile, gate, hwnd=None):
    from browser_backend import selected, browser_info as simprint_info
    if selected(profile):
        return simprint_info(profile, gate, hwnd)
    gate.check()
    if hwnd is None:
        hwnd = find_browser_window(profile, gate)
    if not _matches_browser_window(hwnd, profile):
        raise WorkflowError('目标 Roxy 浏览器句柄、窗口名称或进程已变化；未连接其他窗口。')
    pid = W.DWORD()
    user32.GetWindowThreadProcessId(hwnd, C.byref(pid))
    script = "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);" + f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid.value}').CommandLine"
    command = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                             capture_output=True, timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
    # PowerShell's redirected stdout uses the OEM encoding on Windows 10.
    text = command.stdout.decode('utf-8', errors='replace')
    match = re.search(r'--user-data-dir[= ](?:"([^"]+)"|(\S+))', text)
    if command.returncode or not match:
        raise WorkflowError('无法读取目标浏览器的调试目录；请从 Roxy 正常打开窗口。')
    directory = Path(match[1] or match[2])
    active = directory / 'DevToolsActivePort'
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        gate.check()
        try:
            port = int(active.read_text(encoding='utf-8').splitlines()[0])
            if not 0 < port < 65536:
                raise ValueError('bad port')
            version = local_json(port, '/json/version')
            if not _matches_browser_window(hwnd, profile):
                raise WorkflowError('目标 Roxy 浏览器窗口在连接期间发生变化；未继续操作。')
            current_pid = W.DWORD()
            user32.GetWindowThreadProcessId(hwnd, C.byref(current_pid))
            if current_pid.value != pid.value:
                raise WorkflowError('目标 Roxy 浏览器进程在连接期间发生变化；未继续操作。')
            return {'hwnd': hwnd, 'pid': pid.value, 'port': port, 'version': version}
        except (OSError, ValueError, IndexError):
            gate.wait(.3)
    raise WorkflowError('没有找到可用的本地浏览器调试接口，已停止。')


class CDP:
    def __init__(self, endpoint, gate, port):
        import websocket
        url = urlsplit(endpoint)
        if url.scheme != 'ws' or url.hostname not in ('127.0.0.1', 'localhost', '::1') or url.port != port:
            raise WorkflowError('浏览器返回的调试地址不是本机目标接口。')
        self.gate, self.sequence = gate, 0
        gate.check()
        self.socket = websocket.create_connection(endpoint, timeout=4, suppress_origin=True,
                                                  http_no_proxy=['127.0.0.1', 'localhost', '::1'])
        self.socket.settimeout(.2)

    def call(self, method, params=None, timeout=20):
        import websocket
        with self.gate.lock:
            self.gate.check()
            self.sequence += 1
            ident = self.sequence
            self.socket.send(json.dumps({'id': ident, 'method': method, 'params': params or {}}))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.gate.check()
            try:
                raw = self.socket.recv()
            except websocket.WebSocketTimeoutException:
                continue
            if not raw:
                raise WorkflowError('浏览器调试连接已断开；保留现场后可继续核对。')
            response = json.loads(raw)
            if response.get('id') != ident:
                continue
            if 'error' in response:
                raise WorkflowError(f'浏览器未能执行 {method}；保留现场后重试。')
            return response.get('result', {})
        raise WorkflowError(f'等待浏览器响应超时（{method}）；没有重复提交。')

    def evaluate(self, expression):
        result = self.call('Runtime.evaluate', {'expression': expression, 'returnByValue': True,
                                               'awaitPromise': True})
        if 'exceptionDetails' in result:
            raise WorkflowError('读取网页元素失败；页面结构可能已经变化。')
        return result.get('result', {}).get('value')

    def close(self):
        self.socket.close()


ANNOUNCEMENT_JS = r'''
 const announcementText=e=>(e?.textContent||e?.value||'').replace(/\s+/g,'');
 const announcementVisible=e=>{
   if(!e||!e.isConnected||!e.getClientRects().length)return false;
   for(let node=e;node&&node.nodeType===1;node=node.parentElement){
     const style=getComputedStyle(node);
     if(node.hidden||node.getAttribute('aria-hidden')==='true'||style.display==='none'||
        style.visibility==='hidden'||style.visibility==='collapse'||Number(style.opacity)===0)return false;
   }
   return true;
 };
 const announcementState=()=>{
   const overlay=document.querySelector('#broadcastOverlay');
   const all=Array.from(document.querySelectorAll('#broadcastOkButton,button,[role="button"],input[type="button"]'))
     .filter(e=>announcementText(e)==='知道了');
   const buttons=all.filter(e=>announcementVisible(e)&&!e.disabled&&e.getAttribute('aria-disabled')!=='true');
   const dialogs=Array.from(document.querySelectorAll('[role="dialog"],[aria-modal="true"]'))
     .filter(e=>announcementVisible(e)&&(/售后公告/.test(e.innerText||'')||buttons.some(b=>e.contains(b))));
   return {visible:announcementVisible(overlay)||dialogs.length>0||all.some(announcementVisible),
           known:Boolean(overlay||all.length),buttons};
 };
 const announcementHit=e=>{
   if(!announcementVisible(e))return false;
   const rect=e.getBoundingClientRect(),x=rect.left+rect.width/2,y=rect.top+rect.height/2;
   if(x<0||y<0||x>=innerWidth||y>=innerHeight)return false;
   const top=document.elementFromPoint(x,y);
   return Boolean(top&&(top===e||e.contains(top)));
 };
'''


def announcement_script(body):
    return '(() => {' + ANNOUNCEMENT_JS + body + '})()'


SNAPSHOT_JS = '(() => {' + ANNOUNCEMENT_JS + r'''
 const q=s=>document.querySelector(s), txt=e=>(e?.textContent||'').trim();
 const visible=e=>Boolean(e && e.getClientRects().length && getComputedStyle(e).visibility!=='hidden');
 const number=s=>{let e=q(s);return e && /^\d+$/.test(txt(e))?Number(txt(e)):null};
 const input=q('#cdkInput'), button=q('#claimButton');
 const accounts=Array.from(document.querySelectorAll('#accountList .account-item')).map(e=>({
   email:e.dataset.email || txt(e.querySelector('.account-email')),selected:e.getAttribute('aria-selected')==='true'}));
 const blocks=Array.from(document.querySelectorAll('#mailList .delivery-block')).map(b=>({
   title:txt(b.querySelector('.delivery-block-title')),
   fields:Array.from(b.querySelectorAll('.delivery-field')).map(r=>({
     label:txt(r.querySelector('.delivery-field-label')),value:txt(r.querySelector('.delivery-field-value'))}))}));
 const announcement=announcementState();
 return {origin:location.origin,ready:document.readyState,input:input?.value??null,
   green:Array.from(document.querySelectorAll('#cdkHighlight .cdk-token-active,#cdkHighlight .cdk-token-valid')).map(txt),
   bad:Array.from(document.querySelectorAll('#cdkHighlight .cdk-token-invalid,#cdkHighlight .cdk-token-revoked,#cdkHighlight .cdk-token-claimed')).map(txt),
   claimEnabled:Boolean(button && !button.disabled && visible(button)),claimText:txt(button),
   message:txt(q('#cdkResult')),error:q('#cdkResult')?.dataset.state==='error',
   total:number('#jobTotal'),processed:number('#jobProcessed'),delivered:number('#jobDelivered'),invalid:number('#jobInvalid'),
   queued:number('#jobQueued'),testing:number('#jobTesting'),waiting:number('#jobWaitingStock'),
   jobVisible:visible(q('#deliveryJobPanel')),accounts,blocks,announcement:announcement.visible,
   announcement_known:announcement.known,input_interactable:announcementHit(input),
   captcha:visible(q('#captchaBox'))};
})()'''


def credentials_from(snapshot, expected_email):
    for block in snapshot.get('blocks', []):
        if block['title'].lower() not in ('email', '邮箱'):
            continue
        fields = {f['label'].lower(): f['value'] for f in block['fields']}
        email = fields.get('邮箱') or fields.get('email')
        url = fields.get('接码url') or fields.get('接口url')
        if email != expected_email:
            continue
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email or ''):
            continue
        parsed = urlsplit(url or '')
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or re.search(r'[\s*•]', url):
            continue
        return {'email': email, 'pickup_url': url}
    return None


class BrowserPickup:
    def __init__(self, gate, log, profile, store, ticket, hwnd=None, verify_timeout=75, delivery_timeout=240, export_timeout=45,
                 annotation_callback=None):
        self.gate, self.log, self.profile = gate, log, profile
        self.store, self.ticket, self.hwnd = store, ticket, hwnd
        self.verify_timeout, self.delivery_timeout = verify_timeout, delivery_timeout
        self.export_timeout = export_timeout
        self.cdp = None
        self.actions = []
        self.last_snapshot = {}
        self.announcement_confirmed = False
        self.annotation_callback = annotation_callback

    def annotate_pending(self):
        if self.annotation_callback is None:
            return
        self.gate.check()
        try:
            self.annotation_callback(self.ticket.code_hash, '待关联')
        except Cancelled:
            raise
        except Exception:
            self.log('提货码占用已保存，TXT补写暂未完成；继续读取本轮发货，不重复领取。')
        self.gate.check()

    def snapshot(self):
        snapshot = self.cdp.evaluate(SNAPSHOT_JS)
        if not snapshot or snapshot.get('origin') != 'https://usapiops.com':
            raise WorkflowError('当前网页不是指定的 usapiops.com，已停止。')
        self.last_snapshot = snapshot
        if snapshot['announcement'] or snapshot['ready'] != 'complete':
            self.announcement_confirmed = False
        return snapshot

    def close_announcement(self, timeout=15):
        """Wait past the delayed announcement, click it, and observe actual closure."""
        deadline = time.monotonic() + timeout
        clear_since = None
        last_click = 0
        clicks = 0
        saw_announcement = False
        self.announcement_confirmed = False
        while time.monotonic() < deadline:
            self.gate.check()
            snapshot = self.snapshot()
            now = time.monotonic()
            if snapshot['announcement']:
                saw_announcement = True
                clear_since = None
                if now - last_click >= 1:
                    if clicks >= 3:
                        raise WorkflowError('点击“知道了”后公告仍未关闭，已停止；未继续填写或领取。')
                    target = self.cdp.evaluate(announcement_script(r'''
                      const state=announcementState();
                      if(!state.visible||state.buttons.length!==1)return null;
                      const button=state.buttons[0];
                      button.scrollIntoView({block:'center'});
                      if(!announcementHit(button))return null;
                      const r=button.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2};
                    '''))
                    if target:
                        self.log('点击“知道了”，等待确认公告及遮罩关闭。')
                        with self.gate.lock:
                            self.gate.check()
                            self.cdp.call('Input.dispatchMouseEvent', {'type': 'mouseMoved', **target})
                            self.cdp.call('Input.dispatchMouseEvent', {'type': 'mousePressed', 'button': 'left', 'clickCount': 1, **target})
                            self.cdp.call('Input.dispatchMouseEvent', {'type': 'mouseReleased', 'button': 'left', 'clickCount': 1, **target})
                        self.actions.append('知道了')
                        clicks += 1
                        last_click = time.monotonic()
            elif snapshot['ready'] == 'complete' and snapshot['input'] is not None:
                if clear_since is None:
                    clear_since = now
                # The site's after-sales modal is scheduled 800 ms after its script runs.
                # A stable clear interval catches that delayed appearance before filling.
                if now - clear_since >= 1.5:
                    self.announcement_confirmed = True
                    self.log('已确认“知道了”公告及遮罩关闭。' if saw_announcement else
                             '页面已稳定，未出现“知道了”公告。')
                    return snapshot
            else:
                clear_since = None
            self.gate.wait(.2)
        raise WorkflowError('未能确认“知道了”公告已关闭，已停止；未继续填写或领取。')

    def connect(self):
        info = browser_info(self.profile, self.gate, self.hwnd)
        self.hwnd = info['hwnd']
        self.log(f'已绑定目标浏览器 HWND={self.hwnd}；网页通过本地 CDP 读取和操作。')
        port = info['port']
        targets = local_json(port, '/json/list')
        matches = [t for t in targets if t.get('type') == 'page' and urlsplit(t.get('url', '')).hostname == 'usapiops.com']
        if len(matches) > 1:
            raise WorkflowError('目标浏览器内有多个提货网站标签页，请只保留一个后继续。')
        if not matches:
            if self.ticket.pending:
                raise WorkflowError('上次已提交的提货页面已关闭；请恢复原页面后继续核对，不会重新点击领取。')
            browser = CDP(info['version']['webSocketDebuggerUrl'], self.gate, port)
            try:
                target_id = browser.call('Target.createTarget', {'url': PICKUP_URL})['targetId']
            finally:
                browser.close()
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                self.gate.check()
                matches = [t for t in local_json(port, '/json/list') if t.get('id') == target_id]
                if matches:
                    break
                self.gate.wait(.2)
            if not matches:
                raise WorkflowError('没有找到新打开的提货标签页。')
            self.actions.append('打开提货地址')
        self.cdp = CDP(matches[0]['webSocketDebuggerUrl'], self.gate, port)
        self.cdp.call('Page.enable')
        self.cdp.call('Page.bringToFront')
        # An existing tab keeps its session and delivery job. A hash change only scrolls.
        self.cdp.evaluate("if(location.origin==='https://usapiops.com')location.hash='accountListTitle';true")

    def prepare(self):
        self.log('6/11 等待提货页，关闭“知道了”并确认公告消失后继续。')
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            self.gate.check()
            try:
                snapshot = self.snapshot()
            except WorkflowError:
                self.gate.wait(.3)
                continue
            if snapshot['announcement'] or (snapshot['input'] is not None and snapshot['ready'] == 'complete'):
                snapshot = self.close_announcement(timeout=min(15, max(0, deadline-time.monotonic())))
            if snapshot['input'] is not None and self.announcement_confirmed:
                if self.ticket.pending:
                    if snapshot['input'].strip() != self.ticket.code:
                        raise WorkflowError('当前网页提货码与上次已提交记录不一致；请恢复原任务，未再次领取。')
                    self.log('检测到上次已提交记录：继续观察原任务，不重复点击领取。')
                    return
                # Enter the account-claim workspace if the remembered page was on records.
                switched = self.cdp.evaluate(announcement_script("if(announcementState().visible)return false;document.querySelector('#claimModeButton')?.click();return true;"))
                if not switched:
                    continue
                value = json.dumps(self.ticket.code)
                filled = self.cdp.evaluate(announcement_script(r'''
                  if(announcementState().visible)return false;
                  const e=document.querySelector('#cdkInput');if(!e||e.disabled||e.readOnly)return false;
                  e.scrollIntoView({block:'center'});
                  if(!announcementHit(e))return false;
                  e.focus();
                  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(e,VALUE);
                  e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));
                  return e.value===VALUE;
                '''.replace('VALUE', value)))
                if not filled:
                    if self.snapshot()['announcement']:
                        continue
                    raise WorkflowError('提货码输入框仍被遮挡或无法操作，已停止；未填写提货码。')
                self.actions.append('填写一行提货码')
                return
            self.gate.wait(.3)
        raise WorkflowError('60 秒内没有找到提货码输入框；请检查网络或网页结构。')

    def submit(self):
        if self.ticket.pending:
            return
        self.log('7/11 等待提货码变绿，并确认“领取账号”可用。')
        deadline = time.monotonic() + self.verify_timeout
        last_note = 0
        while time.monotonic() < deadline:
            snapshot = self.snapshot()
            if snapshot['announcement'] or not self.announcement_confirmed:
                self.close_announcement()
                continue
            if snapshot['input'] is None or snapshot['input'].strip() != self.ticket.code:
                raise WorkflowError('网页输入内容发生改变，未领取。')
            if snapshot['captcha']:
                raise WorkflowError('网站需要安全验证，请完成网页提示后再开始；未点击领取。')
            if self.ticket.code in snapshot['bad']:
                raise WorkflowError('该行提货码显示为已领取、无效或撤销；未跳过该行。')
            if self.ticket.code in snapshot['green'] and snapshot['claimEnabled'] and snapshot['claimText'] == '领取账号':
                break
            if snapshot['error']:
                raise WorkflowError('提货码校验失败：' + safe_message(snapshot['message']))
            if time.monotonic() - last_note >= 15:
                self.log('提货校验：绿色项 ' + str(len(snapshot['green'])) + '，领取按钮 ' + str(snapshot['claimEnabled']) +
                         '，按钮文字“' + safe_message(snapshot['claimText']) + '”；' + safe_message(snapshot['message']))
                last_note = time.monotonic()
            self.gate.wait(.35)
        else:
            raise WorkflowError('等待绿色“可领取”状态超时，未点击领取。')
        self.log('8/11 点击“领取账号”一次，保存待核对记录。')
        # Persist intent before the irreversible click; cancellation/crash leaves a resumable pending entry.
        with self.gate.lock:
            self.gate.check()
            ready = self.cdp.evaluate(announcement_script(r'''
              if(announcementState().visible)return false;
              const button=document.querySelector('#claimButton');
              if(!button||button.disabled)return false;
              button.scrollIntoView({block:'center'});return announcementHit(button);
            '''))
            if not ready:
                raise WorkflowError('领取前公告或遮挡状态未通过复核，未点击领取。')
            self.store.submitted(self.ticket, self.profile, [a['email'] for a in snapshot['accounts']])
            dispatch = announcement_script(r'''
              if(announcementState().visible)return false;
              const e=document.querySelector('#cdkInput'),b=document.querySelector('#claimButton');
              const green=Array.from(document.querySelectorAll('#cdkHighlight .cdk-token-active,#cdkHighlight .cdk-token-valid')).some(e=>e.textContent.trim()===VALUE);
              if(!e||e.value.trim()!==VALUE||!green||!b||b.disabled||b.textContent.trim()!=='领取账号'||!announcementHit(b))return false;
              b.click();return true;
            '''.replace('VALUE', json.dumps(self.ticket.code)))
            clicked = self.cdp.evaluate(dispatch)
            for _ in range(2):
                # A returned False proves b.click() was never invoked. Do not
                # retry a transport failure, None, or an already-dispatched click.
                if clicked is not False or not self.snapshot()['announcement']:
                    break
                self.close_announcement()
                self.gate.check()
                clicked = self.cdp.evaluate(dispatch)
            if not clicked:
                raise WorkflowError('点击前网页状态变化；已保留待核对记录，未重复提交。')
            self.actions.append('领取账号')
            # The durable intent is recorded before dispatch. File annotation
            # follows a confirmed dispatch so a file-write failure can resume
            # the already-created delivery job without submitting it again.
            self.annotate_pending()

    def wait_delivery(self):
        self.log('9/11 核对本次任务“总数 1、已处理 1、已出货 1”。')
        deadline = time.monotonic() + self.delivery_timeout
        last_note = 0
        while time.monotonic() < deadline:
            snapshot = self.snapshot()
            if snapshot['announcement']:
                self.close_announcement()
                continue
            if snapshot['input'] is None or snapshot['input'].strip() != self.ticket.code:
                raise WorkflowError('领取后输入框内容改变；保留待核对记录，不继续下一行。')
            if snapshot['total'] == 1 and snapshot['processed'] == 1 and snapshot['delivered'] == 1 and snapshot['jobVisible']:
                if snapshot['invalid'] not in (None, 0):
                    raise WorkflowError('本次任务还出现无效项；保留待核对记录。')
                return snapshot
            if snapshot['error']:
                raise WorkflowError('网站未完成领取：' + safe_message(snapshot['message']) + '；保留待核对记录。')
            if time.monotonic() - last_note > 20:
                self.log(f'等待发货：已处理 {snapshot["processed"]}，已出货 {snapshot["delivered"]}。')
                last_note = time.monotonic()
            self.gate.wait(.5)
        raise WorkflowError('等待发货超时；已保留本行待核对状态，下次继续原任务，不重复领取。')

    def export(self, snapshot):
        self.log('10/11 选择本次新出货邮箱，读取导出中心。')
        baseline = set(self.ticket.pending['baseline_accounts'])
        deadline = time.monotonic() + self.export_timeout
        while time.monotonic() < deadline:
            new = [a['email'] for a in snapshot['accounts'] if digest(a['email']) not in baseline]
            if len(new) > 1:
                raise WorkflowError('出现多个新增账号，不能唯一确认本次邮箱；保留待核对记录。')
            if len(new) == 1:
                email = new[0]
                break
            self.gate.wait(.4)
            snapshot = self.snapshot()
        else:
            raise WorkflowError('未找到唯一的本次新增邮箱；保留待核对记录。')
        clicked = self.cdp.evaluate(r'''(() => {
          let e=Array.from(document.querySelectorAll('#accountList .account-item')).find(e=>(e.dataset.email||(e.querySelector('.account-email')?.textContent||'').trim())===VALUE);
          if(!e)return false;e.click();return true;
        })()'''.replace('VALUE', json.dumps(email)))
        if not clicked:
            raise WorkflowError('新增邮箱的账号行已消失；保留待核对记录。')
        self.actions.append('选择新增邮箱')
        while time.monotonic() < deadline:
            snapshot = self.snapshot()
            credentials = credentials_from(snapshot, email)
            selected = any(a['email'] == email and a['selected'] for a in snapshot['accounts'])
            if credentials and selected:
                self.cdp.evaluate("document.querySelector('#accountsTitle')?.closest('section')?.scrollIntoView({block:'start'});true")
                self.actions.append('查看导出中心')
                return credentials
            self.gate.wait(.4)
        raise WorkflowError('导出中心未显示本次邮箱及有效接码 URL；保留待核对记录。')

    def run(self, start_step='pickup_prepare'):
        from flow_progress import PICKUP_STEPS
        if start_step not in PICKUP_STEPS:
            raise WorkflowError('提货起始步骤无效。')
        try:
            if self.ticket.pending:
                self.annotate_pending()
            self.connect()
            index = PICKUP_STEPS.index(start_step)
            if index == 0:
                self.gate.step('pickup_prepare')
                self.prepare()
            else:
                self.close_announcement()
                if (self.snapshot().get('input') or '').strip() != self.ticket.code:
                    raise WorkflowError('当前网页的提货码与续办记录不一致，请先恢复对应提货页面。')
            if index <= 1:
                self.gate.step('pickup_submit')
                self.submit()
            if not self.ticket.pending and getattr(self, 'direct_entry', False) and index >= 2:
                state = self.snapshot()
                if ((state.get('input') or '').strip() == self.ticket.code
                        and state.get('total') == 1 and len(state.get('accounts', [])) <= 1):
                    self.store.submitted(self.ticket, self.profile, [])
                    self.log('沿用当前页面已有发货任务，直接读取；没有重新点击领取。')
            if not self.ticket.pending:
                raise WorkflowError('没有本轮已提交的领取记录，请从“校验并领取”继续。')
            if index <= 2:
                self.gate.step('pickup_wait')
                snapshot = self.wait_delivery()
            else:
                snapshot = self.snapshot()
                if (snapshot['total'], snapshot['processed'], snapshot['delivered']) != (1, 1, 1):
                    raise WorkflowError('当前页面尚未核对到本轮发货 1/1，请从“核对发货”继续。')
            self.gate.step('pickup_export')
            credentials = self.export(snapshot)
            self.gate.check()
            result = {'status': 'completed', 'phase': 'pickup', 'profile': self.profile,
                      'source_line': self.ticket.line, 'code_hash': self.ticket.code_hash,
                      'processed': 1, 'delivered': 1, **credentials,
                      'browser_hwnd': self.hwnd, 'actions': self.actions,
                      'completed_at': time.strftime('%Y-%m-%d %H:%M:%S')}
            result['result_file'] = self.store.complete(self.ticket, result)
            self.log('11/11 本轮完成：已处理 1、已出货 1；邮箱和接码 URL 已读取并保存。')
            return result
        finally:
            if self.cdp:
                self.cdp.close()


def inspect_browser(profile):
    """Read-only diagnostic; never returns codes, emails, or URL query strings."""
    gate = Gate()
    info = browser_info(profile, gate)
    pages = local_json(info['port'], '/json/list')
    output = {'hwnd': info['hwnd'], 'pid': info['pid'], 'port': info['port'], 'pages': []}
    for page in pages:
        if page.get('type') != 'page':
            continue
        record = {'id': page['id'], 'title': page.get('title'),
                  'origin': urlsplit(page.get('url', '')).netloc}
        if record['origin'] == 'usapiops.com':
            client = CDP(page['webSocketDebuggerUrl'], gate, info['port'])
            try:
                snapshot = client.evaluate(SNAPSHOT_JS)
                record['state'] = {k: snapshot[k] for k in ('origin', 'ready', 'announcement', 'total', 'processed', 'delivered', 'jobVisible', 'claimEnabled', 'claimText', 'captcha')}
                record['state'].update(input_found=snapshot['input'] is not None,
                                       input_nonempty=bool(snapshot['input']), accounts=len(snapshot['accounts']),
                                       block_titles=[b['title'] for b in snapshot['blocks']])
            finally:
                client.close()
        output['pages'].append(record)
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--inspect', action='store_true')
    parser.add_argument('--profile', default='261202-2')
    parser.add_argument('--report', required=True)
    args = parser.parse_args()
    try:
        result = inspect_browser(args.profile)
    except Exception as exc:
        result = {'status': 'failed', 'message': str(exc)}
    write_json(args.report, result)
