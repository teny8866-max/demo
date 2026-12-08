"""Single-account GitHub workflow; human verification is observed, never solved."""
from __future__ import annotations

import ctypes as C
import base64
from ctypes import wintypes as W
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import io
import os
from pathlib import Path
import re
import secrets
import time
import urllib.request
from urllib.parse import urlsplit

from browser_pickup import CDP, browser_info, digest, local_json, read_lines
from roxy_helper import (DATA, AccessRestricted, Cancelled, Gate, NativeWindow, WorkflowError, find_text,
                         norm, user32, write_json)
from secret_store import save_secret, load_secret
from account_records import append_account_record, desktop_account_file, generate_credentials
from usage_history import UsageHistory

SIGNUP_URL = 'https://github.com/signup'
OTP_CONTROLS = r'''
const all=Array.from(document.querySelectorAll('input')).filter(e=>
  e.getClientRects().length&&!e.disabled&&!e.readOnly&&e.type!=='hidden'&&
  getComputedStyle(e).visibility!=='hidden');
const split=all.filter(e=>e.maxLength===1&&(e.inputMode==='numeric'||
  e.pattern?.includes('0-9')||/code|otp|digit/i.test(e.name+' '+e.id+' '+e.getAttribute('aria-label'))));
const full=all.filter(e=>e.maxLength!==1&&
  (e.autocomplete==='one-time-code'||/(?:code|otp|verification)/i.test(e.name+' '+e.id+' '+e.getAttribute('aria-label')))&&
  !['password','email','checkbox','radio','submit','button'].includes(e.type));
const chosen=split.length===8&&split.every(e=>e.form===split[0].form)?split:
  split.length===0&&full.length===1?full:[];
'''
USERNAME_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$')


def background_browser(settings):
    return bool(settings.get('background_browser') is True or (
        settings.get('layout_enabled') is True and (settings.get('execution') == 'host' or (
        settings.get('execution') == 'guest' and settings.get('controller_execution') == 'host'))))


def page_creation_parameters(url, settings):
    return {'url': url, 'background': False}


def show_page_if_allowed(cdp, settings, *, select_new_tab=False):
    if select_new_tab:
        cdp.call('Page.bringToFront')


@dataclass
class AccountInput:
    username: str
    password: str = field(repr=False)
    username_line: int | None = None
    password_line: int | None = None
    entry: dict | None = None


class SignupStore:
    def __init__(self, directory=DATA):
        self.directory = Path(directory)
        self.path = self.directory / 'github-progress.json'
        self.value = {'version': 1, 'accounts': {}}
        if self.path.exists():
            try:
                self.value = json.loads(self.path.read_text(encoding='utf-8-sig'))
                if self.value.get('version') != 1 or not isinstance(self.value['accounts'], dict):
                    raise ValueError('bad schema')
            except Exception as exc:
                raise WorkflowError('GitHub 进度文件损坏；没有重置凭据使用记录。') from exc
        self.history = UsageHistory(os.environ.get('ROXY_MAILBOX_DATA_DIR', self.directory))
        for entry in self.value['accounts'].values():
            for kind, key, retired in (('username','username_hash','retired_username_hashes'),
                                        ('password','password_hash','retired_password_hashes')):
                for value_hash in {entry[key], *entry.get(retired,[])}:
                    self.history.remember(kind, value_hash)

    def select(self, email, settings):
        entry = self.value['accounts'].get(digest(email.lower()))
        if entry and entry.get('secret_file'):
            saved = load_secret(self.directory, entry['secret_file'])
            return AccountInput(saved['username'], saved['password'], entry.get('username_line'), entry.get('password_line'), entry)
        if entry is None and settings.get('credentials_random', True):
            used_users, used_passwords = self.used_hashes()
            for _ in range(16):
                username, password = generate_credentials()
                if digest(username.lower()) not in used_users and digest(password) not in used_passwords:
                    return AccountInput(username, password, None, None)
            raise WorkflowError('暂时未生成可用的随机账号资料，请重新开始本轮。')
        usernames = read_lines(settings.get('username_path', ''))
        passwords = read_lines(settings.get('password_path', ''))
        if entry:
            user = next(((n, v.strip()) for n, v in usernames if digest(v.strip().lower()) == entry['username_hash']), None)
            password = next(((n, v) for n, v in passwords if digest(v) == entry['password_hash']), None)
            if not user or not password:
                if settings.get('keep_form', True) and entry['stage'] in ('reserved', 'credentials_reserved', 'form_filled'):
                    return AccountInput(entry['username'], password[1] if password else '',
                                        user[0] if user else None, password[0] if password else None, entry)
                raise WorkflowError('当前账号凭据不在原 TXT 中；请在原虚拟机用户下恢复当前表单后继续。')
        else:
            used_users, used_passwords = self.used_hashes()
            user = next(((n, v.strip()) for n, v in usernames if digest(v.strip().lower()) not in used_users), None)
            password = next(((n, v) for n, v in passwords if digest(v) not in used_passwords), None)
            if not user or not password:
                raise WorkflowError('username 或 password TXT 已无未使用的行；没有重复使用旧值。')
        if not USERNAME_RE.fullmatch(user[1]) or '--' in user[1]:
            raise WorkflowError(f'username TXT 第 {user[0]} 行不符合 GitHub 用户名格式。')
        if not (len(password[1]) >= 15 or (len(password[1]) >= 8 and re.search('[a-z]', password[1]) and re.search('[0-9]', password[1]))):
            raise WorkflowError(f'password TXT 第 {password[0]} 行不符合 GitHub 密码长度要求。')
        return AccountInput(user[1], password[1], user[0], password[0], entry)

    def used_hashes(self, exclude=None):
        users, passwords = self.history.hashes('username'), self.history.hashes('password')
        if exclude:
            # The active values remain valid when continuing that same account.
            users.discard(exclude['username_hash'])
            passwords.discard(exclude['password_hash'])
        for entry in self.value['accounts'].values():
            if entry is exclude:
                continue
            users.add(entry['username_hash'])
            passwords.add(entry['password_hash'])
            users.update(entry.get('retired_username_hashes', []))
            passwords.update(entry.get('retired_password_hashes', []))
        return users, passwords

    def reserve(self, email, account, profile, target_id):
        if account.entry is None:
            user_hash, password_hash = digest(account.username.lower()), digest(account.password)
            used_users, used_passwords = self.used_hashes()
            if user_hash in used_users or password_hash in used_passwords:
                raise WorkflowError('所选用户名或密码已被使用，请重新读取下一条未使用资料。')
            if (not self.history.remember('username', user_hash)
                    or not self.history.remember('password', password_hash)):
                raise WorkflowError('所选账号资料已被另一任务占用，请重新读取下一条未使用资料。')
            secret_file = save_secret(self.directory, digest(email.lower()), account.username, account.password)
            entry = {'stage': 'reserved', 'profile': profile, 'username': account.username,
                     'username_hash': digest(account.username.lower()), 'password_hash': digest(account.password),
                     'username_line': account.username_line, 'password_line': account.password_line,
                     'target_id': target_id, 'secret_file': secret_file,
                     'started_at': time.strftime('%Y-%m-%d %H:%M:%S')}
            self.value['accounts'][digest(email.lower())] = entry
            write_json(self.path, self.value)
            account.entry = entry

    def update(self, account, stage=None, **values):
        if account.entry is None:
            raise WorkflowError('注册资料尚未记录使用进度。')
        if stage:
            account.entry['stage'] = stage
        account.entry.update(values)
        write_json(self.path, self.value)

    def adopt(self, email, account, username, password):
        if not USERNAME_RE.fullmatch(username) or '--' in username:
            raise WorkflowError('当前页面用户名格式不正确，请手动修改后从此步骤继续。')
        if not (len(password) >= 15 or (len(password) >= 8 and re.search('[a-z]', password) and re.search('[0-9]', password))):
            raise WorkflowError('当前页面密码格式不正确，请手动修改后继续。')
        used_users, used_passwords = self.used_hashes(exclude=account.entry)
        if digest(username.lower()) in used_users or digest(password) in used_passwords:
            raise WorkflowError('当前手动填写的用户名或密码已被另一账号使用，未继续提交。')
        if account.entry is None:
            raise WorkflowError('请先建立本轮资料占用记录。')
        old_user, old_password = account.entry['username_hash'], account.entry['password_hash']
        new_user, new_password = digest(username.lower()), digest(password)
        if ((new_user != old_user and not self.history.remember('username',new_user))
                or (new_password != old_password and not self.history.remember('password',new_password))):
            raise WorkflowError('手动修改的用户名或密码已被另一任务占用，请换一个未使用值。')
        retired_users = set(account.entry.get('retired_username_hashes', []))
        retired_passwords = set(account.entry.get('retired_password_hashes', []))
        if old_user != digest(username.lower()):
            retired_users.add(old_user)
            account.username_line = None
        if old_password != digest(password):
            retired_passwords.add(old_password)
            account.password_line = None
        secret_file = save_secret(self.directory, digest(email.lower()), username, password)
        account.username, account.password = username, password
        self.update(account, username=username, username_hash=digest(username.lower()), password_hash=digest(password),
                    username_line=account.username_line, password_line=account.password_line,
                    retired_username_hashes=sorted(retired_users), retired_password_hashes=sorted(retired_passwords),
                    secret_file=secret_file)


def latest_pickup(profile, directory=DATA, code_hash=None):
    directory = Path(directory)
    paths = sorted((directory / 'pickup-results').glob('*.json'), key=lambda p: p.stat().st_mtime, reverse=True)
    paths.append(directory / 'last-result.json')
    for path in paths:
        try:
            result = json.loads(path.read_text(encoding='utf-8-sig'))
            if (result.get('status') == 'completed' and result.get('profile') == profile
                    and result.get('email') and result.get('pickup_url')
                    and (code_hash is None or result.get('code_hash') == code_hash)):
                return result
        except (OSError, ValueError):
            pass
    raise WorkflowError('没有找到该窗口成功提取的邮箱和接码 URL；请先完成提货。')


def fetch_mail(url, email):
    try:
        parsed = urlsplit(url)
        valid = (parsed.scheme == 'https' and bool(parsed.hostname)
                 and parsed.username is None and parsed.password is None
                 and not parsed.fragment and (parsed.port is None or 1 <= parsed.port <= 65535))
    except (TypeError, ValueError):
        valid = False
    if not valid:
        raise WorkflowError('接码 URL 必须是有效的 HTTPS 邮箱接口地址。')
    try:
        request = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'RoxyHelper/3'})
        with urllib.request.urlopen(request, timeout=8) as response:
            payload = json.loads(response.read(1024 * 1024).decode('utf-8'))
    except Exception as exc:
        raise WorkflowError('邮箱接口暂时无法读取；未在日志输出带令牌的地址。') from None
    if not isinstance(payload, dict):
        raise WorkflowError('邮箱接口未返回 JSON 对象，已保留本轮资料。')
    # Providers may echo the mailbox at the root or inside data. Check every
    # echoed address, including conflicting aliases, before accepting a code.
    data = payload.get('data')
    containers = [payload] + ([data] if isinstance(data, dict) else [])
    addresses = [item[key] for item in containers for key in ('email', 'address') if key in item]
    if any(not isinstance(address, str) or address.strip().lower() != email.strip().lower()
           for address in addresses):
        raise WorkflowError('邮箱接口返回的邮箱与本轮注册邮箱不一致。')
    if not (addresses or 'code' in payload or isinstance(data, dict) and 'code' in data):
        raise WorkflowError('邮箱接口格式无法识别，已保留本轮资料；需要邮箱或验证码字段。')
    return payload


def mail_codes(payload):
    if not isinstance(payload, dict):
        return []
    if 'code' in payload:
        # Do not mistake the provider's root status code for a verification code.
        # Error envelopes stay pending; a stale legacy field cannot override one.
        if type(payload['code']) not in (int, str) or payload['code'] not in (0, '0'):
            return []
    data = payload.get('data')
    if isinstance(data, dict) and 'code' in data:
        if data.get('alias_state', 'active') not in ('active', 'completed'):
            return []
        code = data['code']
        if type(code) is int:
            code = str(code)
        return [code] if isinstance(code, str) and re.fullmatch(r'[0-9]{8}', code) else []
    if 'code' in payload:
        return []
    values = payload.get('all_codes', [])
    codes = [v for v in values if isinstance(v, str) and re.fullmatch(r'[0-9]{8}', v)] if isinstance(values, list) else []
    latest = payload.get('now_code')
    ordered = ([latest] if latest in codes else []) + list(reversed(codes))
    return list(dict.fromkeys(ordered))


def mail_service_unavailable(payload):
    # Root status envelopes can be temporary errors; retain the bounded polling
    # behavior. Direct data envelopes use alias_state instead of legacy status.
    if 'code' in payload:
        return False
    data = payload.get('data')
    if isinstance(data, dict) and any(key in data for key in ('email', 'address', 'code')):
        return data.get('alias_state', 'active') not in ('active', 'completed')
    return payload.get('status') not in ('active', 'completed')


class BrowserScreen(NativeWindow):
    min_capture_width = 300
    min_capture_height = 200

    def __init__(self, hwnd, gate, log):
        self.hwnd = self.render = hwnd
        self.gate, self.log = gate, log
        self.pid = W.DWORD()
        user32.GetWindowThreadProcessId(hwnd, C.byref(self.pid))
        self.last_rect = None

    def capture_page(self, cdp):
        """Observe this exact tab even when another worker covers its window.

        These page-relative pixels are only used to recognize the human/signup
        state. Native capture remains available for browser chrome such as Save.
        """
        self.gate.check()
        try:
            from PIL import Image
            response = cdp.call('Page.captureScreenshot', {'format': 'png', 'fromSurface': True,
                                'captureBeyondViewport': False}, timeout=5)
            encoded = response.get('data')
            if not isinstance(encoded, str) or len(encoded) > 48 * 1024 * 1024:
                raise ValueError('invalid screenshot')
            raw = base64.b64decode(encoded, validate=True)
            with Image.open(io.BytesIO(raw)) as source:
                if source.width < 1 or source.height < 1 or source.width * source.height > 32_000_000:
                    raise ValueError('invalid screenshot dimensions')
                result = source.convert('RGB')
            self.gate.check()
            return result
        except Cancelled:
            raise
        except Exception:
            self.gate.check()
            if not getattr(self, '_page_capture_warning', False):
                self.log('目标标签页截图暂不可用，改用窗口截图继续观察人工验证。')
                self._page_capture_warning = True
            return self.capture()


GH_STATE = r'''(() => {
 const vis=e=>{if(!e||!e.getClientRects().length)return false;
   for(let n=e;n&&n.nodeType===1;n=n.parentElement){const s=getComputedStyle(n);
     if(n.hidden||n.getAttribute('aria-hidden')==='true'||s.visibility==='hidden'||s.visibility==='collapse'||
        s.display==='none'||Number(s.opacity)===0)return false;}
   const r=e.getBoundingClientRect();return r.width>0&&r.height>0;};
 const text=e=>(e?.textContent||'').trim();
 const inputs=Array.from(document.querySelectorAll('input')).filter(vis);
 const emails=inputs.filter(e=>e.type==='email'||e.id==='email');
 const passwords=inputs.filter(e=>e.type==='password');
 const usernames=inputs.filter(e=>/^(login|login_field|username|user_login)$/.test(e.id)||/^(login|username|user\[login\])$/.test(e.name));
 const email=emails[0],password=passwords[0],username=usernames[0];
 const uniqueFields=emails.length===1&&passwords.length===1&&usernames.length===1;
 const editable=e=>Boolean(e&&!e.matches(':disabled')&&!e.readOnly&&
   !e.closest('[inert],[aria-disabled="true"]')&&getComputedStyle(e).pointerEvents!=='none');
 const observedKey=Symbol.for('roxy.signup.form.observation');
 let observed=globalThis[observedKey];
 if(email&&password&&username){
   if(!observed||observed.email!==email||observed.password!==password||observed.username!==username){
     observed={email,password,username,id:String(performance.timeOrigin)+':'+String(performance.now())};
     globalThis[observedKey]=observed;}
 }else{delete globalThis[observedKey];observed=null;}
 const body=document.body?.innerText||'';
 const restricted=/Access\s+is\s+temporarily\s+restricted/i.test(body);
 const captchaText=/Verification Required|Slide right to secure your access|Verify your account|Please solve this puzzle/i.test(body);
 const captchaFrame=Array.from(document.querySelectorAll('iframe')).some(e=>{
   if(!vis(e))return false;const r=e.getBoundingClientRect();
   return r.width>80&&r.height>80&&/captcha|arkoselabs|funcaptcha|verification.challenge/i.test(
     (e.getAttribute('src')||'')+' '+(e.title||'')+' '+(e.name||''));});
 const captcha=captchaText||captchaFrame;
 const activeDialog=Array.from(document.querySelectorAll('[role=dialog],[aria-modal=true],dialog[open]')).some(vis);
 const obscured=e=>{if(!e)return false;const r=e.getBoundingClientRect();
   const left=Math.max(0,r.left),right=Math.min(innerWidth,r.right),top=Math.max(0,r.top),bottom=Math.min(innerHeight,r.bottom);
   if(right-left<2||bottom-top<2)return false;
   const hit=document.elementFromPoint((left+right)/2,(top+bottom)/2);
   return !hit||!(hit===e||e.contains(hit));};
 const signupReady=Boolean(uniqueFields&&location.pathname.startsWith('/signup')&&
   [email,password,username].every(editable));
 const signupBlocked=activeDialog||[email,password,username].some(obscured);
 const codeInputs=inputs.filter(e=>e.maxLength===1&&(e.inputMode==='numeric'||e.pattern?.includes('0-9')||/code|otp/i.test(e.name+' '+e.id)));
 const otp=inputs.find(e=>e.autocomplete==='one-time-code'||e.name==='code'||e.name==='otp');
 const login=document.querySelector('meta[name="user-login"]')?.content||document.querySelector('meta[name="octolytics-actor-login"]')?.content||'';
 const repositoryMeta=document.querySelector('meta[name="octolytics-dimension-repository_nwo"]')?.content||'';
 const repositoryPath=location.pathname.replace(/\/$/,'');
 const repositoryParts=repositoryPath.match(/^\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)$/);
 const codeTab=Array.from(document.querySelectorAll('a#code-tab,a[data-tab-item="code-tab"]')).find(vis);
 const codeMatches=Boolean(codeTab&&new URL(codeTab.href,location.href).pathname.replace(/\/$/,'')===repositoryPath);
 const repositoryHeader=document.querySelector('#repository-container-header,[itemtype$="SoftwareSourceCode"]');
 const repositoryPage=Boolean(repositoryParts&&(
   repositoryMeta.toLowerCase()===repositoryPath.slice(1).toLowerCase()||
   (codeMatches&&(repositoryHeader||/Quick setup|Start coding with Codespaces|Add collaborators to this repository/i.test(body)))));
 const create=Array.from(document.querySelectorAll('button,input[type=submit]')).find(e=>vis(e)&&/^(Create account)(?:\s*[›>→])?$/.test((e.textContent||e.value||'').trim()));
 const createRepository=Array.from(document.querySelectorAll('button,input[type=submit]')).find(e=>vis(e)&&(e.textContent||e.value||'').trim()==='Create repository');
 const loginError=Array.from(document.querySelectorAll('[role=alert],.flash-error')).find(e=>vis(e)&&
   /^Incorrect username or password\.?$/.test(e.innerText.trim()));
 return {origin:location.origin,path:location.pathname,ready:document.readyState,login,
   signup:Boolean(email&&password&&username&&location.pathname.startsWith('/signup')),
   signupFormId:observed?.id||null,
   signupReady,signupBlocked,
   signupDomReady:Boolean(location.origin==='https://github.com'&&document.readyState==='complete'&&
     signupReady&&!signupBlocked&&!captcha&&!restricted),
   verify:location.pathname.startsWith('/account_verifications'),
   loginPage:location.pathname==='/login'||location.pathname==='/session',
   loginError:loginError?'Incorrect username or password.':'',
   created:/Your account was created successfully!\s*Please sign in to continue\./i.test(body),
   restricted,
   usernameUnavailable:/username[^\n]{0,80}(not available|already taken|unavailable)/i.test(body),
   validationError:inputs.some(e=>e.getAttribute('aria-invalid')==='true'),
   validating:[email,password,username].some(e=>e&&(e.getAttribute('aria-busy')==='true'||/pending|loading/.test(e.getAttribute('data-validation-status')||''))),
   formFilled:Boolean(email?.value&&password?.value&&username?.value),createEnabled:Boolean(create&&!create.disabled),
   captcha,
   otpCount:codeInputs.length,otpFound:Boolean(otp),
   loginFilled:Boolean(username?.value&&password?.value),
   repoNew:location.pathname==='/new',repoCreateEnabled:Boolean(createRepository&&!createRepository.disabled),
   repository:repositoryPage?repositoryPath.slice(1):repositoryMeta,repositoryPage,
   privateLabel:Array.from(document.querySelectorAll('span')).some(e=>vis(e)&&text(e)==='Private'),
   publicLabel:Array.from(document.querySelectorAll('span')).some(e=>vis(e)&&text(e)==='Public')};
})()'''

FIELD_SELECTORS = {
    'email': 'input#email,input[type=email]',
    'password': 'input#password,input[type=password]',
    'username': 'input#login,input#login_field,input#username,input#user_login,input[name="login"],input[name="username"],input[name="user[login]"]',
    'repository': 'input#repository-name-input,input[name="repository[name]"],input[aria-label="Repository name"],input[name="name"]',
}


def _read_github_state(cdp, gate):
    deadline = time.monotonic() + 3
    while True:
        gate.check()
        try:
            state = cdp.evaluate(GH_STATE)
        except WorkflowError:
            if time.monotonic() >= deadline:
                raise
            gate.wait(.1)
            continue
        if state and state.get('origin') == 'https://github.com':
            return state
        if time.monotonic() >= deadline or (state and state.get('origin') not in ('null', '')):
            raise WorkflowError('当前 GitHub 标签页来源发生变化，已停止。')
        gate.wait(.1)


def _wait_initial_signup_navigation(cdp, gate, timeout=30):
    """Wait for this new target's first GitHub navigation, before human timing.

    A newly created target can expose its initial about:blank document while
    the requested signup URL is still loading. Only that initial empty state
    may wait; a committed page from another origin is never accepted.
    """
    deadline = time.monotonic() + min(30, max(0, timeout))
    while True:
        gate.check()
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            raise WorkflowError('GitHub 注册页初始加载超过 30 秒，已停止；请等待原标签页加载后从人工验证步骤继续，没有占用邮箱。')
        try:
            result = cdp.call('Runtime.evaluate', {
                'expression': '({origin:location.origin,url:location.href})',
                'returnByValue': True, 'awaitPromise': False}, timeout=min(3, remaining))
            document = None if 'exceptionDetails' in result else result.get('result', {}).get('value')
        except WorkflowError:
            # A navigation may briefly replace the execution context. There
            # are no input or navigation commands in this bounded retry.
            document = None
        gate.check()
        if isinstance(document, dict):
            origin, url = document.get('origin'), document.get('url', '')
            if origin == 'https://github.com':
                return
            if origin not in (None, '', 'null'):
                raise WorkflowError('GitHub 注册标签页已加载到其他网站，已停止；没有占用邮箱。')
            if url and not url.startswith('about:blank'):
                raise WorkflowError('GitHub 注册页初始加载失败；请检查原标签页后继续，没有占用邮箱。')
        if time.monotonic() >= deadline:
            raise WorkflowError('GitHub 注册页初始加载超过 30 秒，已停止；请等待原标签页加载后从人工验证步骤继续，没有占用邮箱。')
        gate.wait(min(.2, max(0, deadline-time.monotonic())))


def _plain_signup_form(state):
    return bool(state and state.get('origin') == 'https://github.com' and state.get('signup')
                and state.get('signupReady', True) and state.get('path', '').startswith('/signup')
                and state.get('ready') == 'complete' and not any(state.get(key)
                    for key in ('captcha', 'signupBlocked', 'verify', 'created', 'loginPage', 'login', 'restricted')))


def _dom_signup_ready(state):
    return bool(_plain_signup_form(state) and state.get('signupDomReady') is True
                and isinstance(state.get('signupFormId'), str) and state['signupFormId'])


def _wait_signup_human(ocr, gate, log, cdp, screen, read_state, human_timeout, on_read, on_restricted):
    """Observe human verification and form stability without email or credentials."""
    log('GitHub：等待人工完成人机验证，最多 120 秒；优先核对同一标签页的可编辑表单，OCR 用于后备观察。')
    deadline, stable, last_note = time.monotonic() + min(120, human_timeout), 0, 0
    seen_anchors, observed_form = set(), None
    required_anchors = ('email', 'password', 'username')
    def form_key(state):
        identity = state.get('signupFormId')
        return (state.get('origin'), state.get('path'), identity) if isinstance(identity, str) and identity else None
    while time.monotonic() < deadline:
        gate.check()
        before = read_state()
        rows = []
        if not _dom_signup_ready(before):
            image = screen.capture_page(cdp) if isinstance(screen, BrowserScreen) else screen.capture()
            rows = ocr.read(image)
            on_read()
        gate.check()
        if time.monotonic() >= deadline:
            break
        content = norm(' '.join(row.text for row in rows))
        if 'accessistemporarilyrestricted' in content:
            on_restricted()
        state = read_state()
        if state.get('restricted'):
            on_restricted()
        if state.get('login') or state.get('created') or state.get('verify') or state.get('loginPage'):
            raise WorkflowError('当前页面已不是待填写注册表单，已停止前置验证，请核对本轮账号状态。')
        same_form = (_plain_signup_form(before) and _plain_signup_form(state)
                     and form_key(before) is not None and form_key(before) == form_key(state))
        if not same_form or observed_form != form_key(state):
            seen_anchors.clear()
            stable = 0
        observed_form = form_key(state) if same_form else None
        found = {word for word in required_anchors if word in content} if same_form else set()
        seen_anchors.update(found)
        dom_ready = same_form and _dom_signup_ready(before) and _dom_signup_ready(state)
        ready = dom_ready or (same_form and len(seen_anchors) == len(required_anchors) and bool(found))
        stable = stable + 1 if ready else 0
        if stable >= 2:
            log('DOM 已连续核对同一注册表单：三个字段唯一、可编辑且无可见验证阻挡，人工验证已通过。' if dom_ready else
                'OCR 已在同一稳定注册表单核对全部字段，人工验证已通过。')
            return state
        if not dom_ready and same_form and len(seen_anchors) < len(required_anchors):
            missing = next(word for word in required_anchors if word not in seen_anchors)
            cdp.evaluate(r'''(() => {
              const e=Array.from(document.querySelectorAll(SELECTOR)).find(e=>e.getClientRects().length&&!e.disabled);
              if(!e)return false;e.scrollIntoView({behavior:'instant',block:'center',inline:'center'});return true;
            })()'''.replace('SELECTOR', json.dumps(FIELD_SELECTORS[missing])))
        if time.monotonic() - last_note >= 10:
            log(f'等待人工验证：剩余 {max(0, int(deadline-time.monotonic()))} 秒。')
            last_note = time.monotonic()
        gate.wait(min(1, max(0, deadline - time.monotonic())))
    raise WorkflowError('人工验证等待超过 120 秒，已停止；尚未使用 username/password。')


def _browser_identity(info):
    return digest(info['version']['webSocketDebuggerUrl'])


class GithubSignupPreparation:
    """Prepare a signup tab before any pickup or credential allocation."""
    def __init__(self, ocr, gate, log, settings, directory=DATA, screen=None, human_timeout=120):
        self.ocr, self.gate, self.log, self.settings = ocr, gate, log, settings
        self.directory = Path(directory)
        self.path = self.directory / 'github-preparation.json'
        self.screen = screen
        self.human_timeout = min(120, human_timeout)
        self.info = self.cdp = None
        self.target_id = None
        self.actions = []
        self.ocr_reads = 0
        self.binding = None

    def save(self, stage, **extra):
        self.binding = {'version': 1, 'profile': self.settings['profile'], 'target_id': self.target_id,
                        'port': self.info['port'], 'browser_id': _browser_identity(self.info),
                        'pickup_code_hash': self.settings.get('preparation_code_hash'), 'stage': stage,
                        'workflow_round_id': self.settings.get('workflow_round_id'),
                        **extra}
        self.binding['source_kind'] = self.settings.get('source_mode', 'pickup')
        write_json(self.path, self.binding)

    def state(self):
        state = _read_github_state(self.cdp, self.gate)
        if state.get('restricted'):
            raise AccessRestricted()
        return state

    def connect(self):
        self.info = browser_info(self.settings['profile'], self.gate)
        if self.screen is None:
            self.screen = BrowserScreen(self.info['hwnd'], self.gate, self.log)
        pages = local_json(self.info['port'], '/json/list')
        target = None
        if self.settings.get('resume_step') == 'github_human' and self.path.is_file():
            try:
                saved = json.loads(self.path.read_text(encoding='utf-8-sig'))
            except (OSError, ValueError):
                raise WorkflowError('GitHub 前置验证记录损坏，已保留原文件，请核对后继续。') from None
            if (saved.get('version') == 1 and saved.get('profile') == self.settings['profile']
                    and saved.get('stage') in ('waiting_human', 'ready')
                    and (not self.settings.get('workflow_round_id') or
                         saved.get('workflow_round_id') == self.settings['workflow_round_id'])
                    and saved.get('pickup_code_hash') == self.settings.get('preparation_code_hash')
                    and saved.get('port') == self.info['port']
                    and saved.get('browser_id') == _browser_identity(self.info)):
                target = next((page for page in pages if page.get('id') == saved.get('target_id')
                               and page.get('type') == 'page'
                               and urlsplit(page.get('url', '')).hostname == 'github.com'
                               and urlsplit(page.get('url', '')).path.startswith('/signup')), None)
        if target is None:
            client = CDP(self.info['version']['webSocketDebuggerUrl'], self.gate, self.info['port'])
            try:
                self.target_id = client.call('Target.createTarget', page_creation_parameters(SIGNUP_URL, self.settings))['targetId']
            finally:
                client.close()
            self.actions.append('前置打开 GitHub 注册页')
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                self.gate.check()
                target = next((page for page in local_json(self.info['port'], '/json/list')
                               if page.get('id') == self.target_id), None)
                if target:
                    break
                self.gate.wait(.2)
            if target is None:
                raise WorkflowError('GitHub 前置注册标签页未出现，未使用邮箱。')
        self.target_id = target['id']
        self.cdp = CDP(target['webSocketDebuggerUrl'], self.gate, self.info['port'])
        self.cdp.call('Page.enable')
        show_page_if_allowed(self.cdp, self.settings, select_new_tab=True)
        self.save('waiting_human')
        self.log('GitHub：等待本次注册标签页初始加载，最多 30 秒；此时尚未占用邮箱。')
        _wait_initial_signup_navigation(self.cdp, self.gate)
        self.log('已自动切到此窗口的 GitHub 注册标签页，请在该页完成人工验证。')

    def run(self):
        try:
            self.connect()
            def observed():
                self.ocr_reads += 1
            def restricted():
                raise AccessRestricted()
            _wait_signup_human(self.ocr, self.gate, self.log, self.cdp, self.screen, self.state,
                               self.human_timeout, observed, restricted)
            self.save('ready', ready_at=datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'))
            return dict(self.binding)
        finally:
            self.close()

    def close(self):
        if self.cdp:
            self.cdp.close()
            self.cdp = None


class GithubSignup:
    def __init__(self, ocr, gate, log, settings, pickup, directory=DATA, screen=None,
                 human_timeout=120, mail_timeout=180, state_timeout=60, mail_reader=fetch_mail, save_timeout=5,
                 preparation=None):
        self.ocr, self.gate, self.log, self.settings, self.pickup = ocr, gate, log, settings, pickup
        self.directory = Path(directory)
        self.store = SignupStore(directory)
        self.account = self.store.select(pickup['email'], settings)
        if self.account.entry and self.account.entry.get('profile') != settings['profile']:
            raise WorkflowError('该邮箱的注册资料属于另一个浏览器配置，已保留资料，请选择原窗口继续。')
        self.preparation = preparation
        self.preparation_ready = False
        self.info = self.cdp = None
        self.target_id = None
        self.screen = screen
        self.actions = []
        self.human_timeout = min(120, human_timeout)
        self.mail_timeout, self.state_timeout, self.mail_reader = mail_timeout, state_timeout, mail_reader
        self.save_timeout = save_timeout
        self.ocr_reads = 0
        self.repo_name = str(settings.get('repo_name') or 'my-first-repo').strip()
        self.repo_enabled = bool(settings.get('repo_enabled', (self.account.entry or {}).get('repo_enabled', True)))
        self.repo_random = bool(settings.get('repo_random', True))
        if (not settings.get('_direct_step') or settings.get('resume_step') == 'github_repo') and self.repo_enabled and not self.repo_random and (not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', self.repo_name)
                                     or self.repo_name in ('.', '..')):
            raise WorkflowError('仓库名称请使用 1–100 个英文字母、数字、点、连字符或下划线。')
        self.repo_private = bool(settings.get('repo_private', True))
        self.repo_visibility = 'unknown'

    def step(self, name):
        self.gate.step(name)

    def form_values(self):
        return self.cdp.evaluate(r'''(() => {
          const visible=e=>e&&e.getClientRects().length;
          const find=s=>Array.from(document.querySelectorAll(s)).find(visible);
          return {email:find('input#email,input[type=email]')?.value||'',
                  username:find('input#login,input#username,input[name="user[login]"]')?.value||'',
                  password:find('input#password,input[type=password]')?.value||''};
        })()''')

    def adopt_current_form(self):
        values = self.form_values()
        if values['email'].strip().lower() != self.pickup['email'].lower():
            raise WorkflowError('当前表单邮箱与本轮注册邮箱不一致，请核对后继续。')
        self.store.reserve(self.pickup['email'], self.account, self.settings['profile'], self.target_id)
        self.store.adopt(self.pickup['email'], self.account, values['username'].strip(), values['password'])
        self.sync_pickup_annotation()
        self.log('已保留并记录当前页面资料；手动修改的用户名/密码不会被 TXT 覆盖。')

    def sync_pickup_annotation(self):
        if self.pickup.get('source_kind') == 'mailbox':
            return
        from roxy_helper import mark_pickup_used
        try:
            mark_pickup_used(self.settings, self.pickup.get('code_hash'), self.account.username, self.log, self.gate)
        except Cancelled:
            raise
        except WorkflowError:
            if self.account.entry is not None:
                self.store.update(self.account, pickup_annotation_pending=True)
            self.log('提货码关联账号的TXT补写待恢复；原领取与账号记录保留，继续本窗口流程。')

    def wait_form_valid(self, timeout=30):
        self.log('等待 GitHub 各字段校验稳定，并确认 Create account 可用。')
        deadline, stable_since = time.monotonic() + timeout, None
        while time.monotonic() < deadline:
            self.gate.check()
            state = self.state()
            ready = state['signup'] and state.get('formFilled') and state.get('createEnabled') and not (
                state['usernameUnavailable'] or state['validationError'] or state.get('validating') or state['captcha'])
            if ready:
                if stable_since is None:
                    stable_since = time.monotonic()
                if time.monotonic() - stable_since >= 1.5:
                    return
            else:
                stable_since = None
            self.gate.wait(.3)
        detail = '用户名不可用' if self.state()['usernameUnavailable'] else '字段校验尚未通过或提交按钮尚不可用'
        raise WorkflowError('GitHub：' + detail + '。可手动更改资料后，选择“核验并提交”继续。')

    def state(self):
        self.assert_current_mailbox_enabled()
        state = _read_github_state(self.cdp, self.gate)
        if state.get('restricted'):
            self.pause_for_access_restriction()
        if self.account.entry and self.account.entry.get('access_restriction_pending') and state.get('ready') == 'complete':
            self.store.update(self.account, access_restriction_pending=False)
        if state['login'] and state['login'].lower() != self.account.username.lower():
            raise WorkflowError('浏览器已登录其他 GitHub 账号；没有继续填写或创建仓库。')
        if state.get('verify'):
            self.observe_verification_page()
        return state

    def assert_current_mailbox_enabled(self):
        from mailbox_invalid import assert_mailbox_enabled
        from mailbox_source import source_directory
        assert_mailbox_enabled(source_directory(), digest(self.pickup['email'].lower()))

    def observe_verification_page(self):
        if self.account.entry and not self.account.entry.get('verification_page_seen_at'):
            self.store.update(self.account, verification_page_seen_at=datetime.now(
                timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'))

    def reject_login_without_verification(self, state):
        """Apply the user's rule only to this mailbox's submitted signup."""
        entry = self.account.entry or {}
        managed_pickup = self.pickup.get('source_kind')=='pickup' and bool(self.pickup.get('mailbox_hash'))
        if (not (self.pickup.get('source_kind') == 'mailbox' or managed_pickup) or not state.get('loginPage')
                or state.get('verify') or state.get('login') or self.account_creation_confirmed()
                or entry.get('verification_page_seen_at') or self.otp_submission_started()
                or entry.get('stage') != 'submitted'
                or not any(item.get('outcome') == 'clicked' for item in self.submission_history())):
            return
        from mailbox_source import source_directory
        from mailbox_invalid import record_invalid, MailboxAlreadyRegistered
        from mailbox_annotations import mark_mailbox_invalid
        key = self.pickup.get('mailbox_hash') if managed_pickup else self.pickup.get('code_hash')
        profile, round_id = self.settings.get('profile'), self.settings.get('workflow_round_id')
        # The exclusion is authoritative, before any fallible document work.
        record = record_invalid(source_directory(), key, profile, round_id,
                                login_url='https://github.com' + state.get('path', '/login'),
                                login_error=state.get('loginError',''),
                                source_id=(self.settings.get('codes_source_id' if managed_pickup else 'emails_source_id')
                                           if self.settings.get('execution') == 'guest' else None),
                                pickup_code_hash=self.pickup.get('code_hash') if managed_pickup else None)
        try:
            mark_mailbox_invalid(self.settings, key, self.log, directory=source_directory())
        except WorkflowError:
            self.log('失效邮箱已永久停用；原 TXT 与宿主机审计待回写，保留记录后继续下一邮箱。')
        self.store.update(self.account, 'mailbox_invalid', mailbox_invalid_reason=record['reason'],
                          mailbox_invalid_at=record['attempted_at'])
        raise MailboxAlreadyRegistered(key, profile, round_id)

    def pause_for_access_restriction(self):
        self.store.reserve(self.pickup['email'], self.account, self.settings['profile'], self.target_id)
        self.store.update(self.account, access_restriction_pending=True,
                          access_restricted_at=datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'))
        raise AccessRestricted()

    def account_creation_confirmed(self):
        entry = self.account.entry or {}
        return bool(entry.get('stage') in ('email_verified', 'logged_in', 'repo_submitted', 'completed')
                    or entry.get('account_created_at') or entry.get('account_export_state') in ('queued', 'saved')
                    or entry.get('workbuddy_authorized') or entry.get('workbuddy_gateway_confirmed'))

    def submission_history(self, preserve_legacy=False):
        entry = self.account.entry or {}
        history = entry.get('submission_history', [])
        if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
            raise WorkflowError('本轮提交尝试记录损坏，已保留原记录，未重新提交。')
        history = [dict(item) for item in history]
        if preserve_legacy and entry.get('stage') == 'submitted' and not history:
            history.append({'attempt': 1, 'outcome': 'legacy_submitted_unconfirmed',
                            'observed_at': datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'),
                            'username_hash': entry['username_hash'], 'password_hash': entry['password_hash'],
                            'baseline_codes': list(entry.get('baseline_codes', []))})
        return history

    def resume_unconfirmed_form(self, state, selected):
        entry = self.account.entry
        if (selected not in ('github_fill', 'github_submit') or not entry
                or entry.get('stage') not in ('submitted', 'credentials_reserved')):
            raise WorkflowError('本轮注册已提交过，请先核对页面结果；自动模式不会重复提交。')
        if self.account_creation_confirmed() or not _plain_signup_form(state):
            raise WorkflowError('当前尚未确认是未创建账号的可填写注册表单，已保留原阶段与资料。')
        history = self.submission_history(preserve_legacy=True)
        recoveries = list(entry.get('explicit_form_resumes', []))
        recoveries.append({'from_stage': entry['stage'], 'requested_step': selected,
                           'observed_at': datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')})
        self.store.update(self.account, 'form_filled' if selected == 'github_submit' else 'reserved',
                          submission_history=history,
                          submission_attempts=max(int(entry.get('submission_attempts', 0)), len(history)),
                          explicit_form_resumes=recoveries)
        self.log('已核对当前为可填写注册表单，按用户选择续填本轮原资料；先前提交尝试仍保留。')

    def connect(self):
        self.info = browser_info(self.settings['profile'], self.gate)
        if self.screen is None:
            self.screen = BrowserScreen(self.info['hwnd'], self.gate, self.log)
        pages = [p for p in local_json(self.info['port'], '/json/list') if p.get('type') == 'page'
                 and urlsplit(p.get('url', '')).hostname == 'github.com']
        target_id = None
        explicit_refill = (self.settings.get('resume_step') in ('github_fill', 'github_submit')
                           and (not self.account.entry or self.account.entry.get('stage') in
                                ('reserved', 'form_filled', 'submitted', 'credentials_reserved'))
                           and not self.account_creation_confirmed())
        if self.preparation is not None:
            binding = self.preparation
            if (not isinstance(binding, dict) or binding.get('version') != 1
                    or binding.get('profile') != self.settings['profile'] or binding.get('stage') != 'ready'
                    or not binding.get('pickup_code_hash')
                    or binding.get('pickup_code_hash') != self.pickup.get('code_hash')
                    or (self.settings.get('workflow_round_id') and
                        binding.get('workflow_round_id') != self.settings['workflow_round_id'])
                    or binding.get('port') != self.info['port']
                    or binding.get('browser_id') != _browser_identity(self.info)):
                raise WorkflowError('GitHub 前置验证绑定已变化，已保留本轮资料，请从填写步骤核对后继续。')
            target_id = binding.get('target_id')
            pages = [page for page in pages if page.get('id') == target_id]
            if len(pages) != 1:
                raise WorkflowError('已保存邮箱资料，但原 GitHub 前置标签页已关闭；请保留本轮资料并恢复注册表单。')
        elif self.account.entry:
            target_id = self.account.entry.get('target_id')
        else:
            session_path = self.directory / 'github-session.json'
            if session_path.exists():
                session = json.loads(session_path.read_text(encoding='utf-8-sig'))
                if (session.get('profile') == self.settings['profile']
                        and (not self.settings.get('workflow_round_id') or
                             session.get('workflow_round_id') == self.settings['workflow_round_id'])
                        and session.get('email_hash') == digest(self.pickup['email'].lower())
                        and session.get('pickup_code_hash') == self.pickup.get('code_hash')):
                    target_id = session.get('target_id')
        if target_id and self.preparation is None:
            recorded = [page for page in pages if page['id'] == target_id]
            if explicit_refill and (not recorded or not urlsplit(recorded[0].get('url', '')).path.startswith('/signup')):
                candidates = [page for page in pages if urlsplit(page.get('url', '')).path.startswith('/signup')]
                if len(candidates) > 1:
                    raise WorkflowError('有多个重新打开的注册标签页，请仅保留本轮页面后显式续填。')
                recorded = candidates
            pages = recorded
        elif self.preparation is None:
            pages = [page for page in pages if urlsplit(page.get('url', '')).path.startswith('/signup')] if explicit_refill else []
        if target_id and self.preparation is not None:
            pages = [page for page in pages if page['id'] == target_id]
        if len(pages) > 1:
            raise WorkflowError('目标浏览器有多个 GitHub 标签页，请只保留本次任务页。')
        if not pages:
            target_url = SIGNUP_URL
            if self.account.entry:
                entry = self.account.entry
                if entry['stage'] in ('submitted', 'verification_submitted') and not explicit_refill:
                    target_url = 'https://github.com/account_verifications'
                elif entry['stage'] not in ('reserved', 'form_filled', 'credentials_reserved') and not explicit_refill:
                    target_url = 'https://github.com/login'
            client = CDP(self.info['version']['webSocketDebuggerUrl'], self.gate, self.info['port'])
            try:
                self.target_id = client.call('Target.createTarget', page_creation_parameters(target_url, self.settings))['targetId']
            finally:
                client.close()
            self.actions.append('新标签页恢复 GitHub 本轮页面')
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                pages = [p for p in local_json(self.info['port'], '/json/list') if p.get('id') == self.target_id]
                if pages:
                    break
                self.gate.wait(.2)
            if not pages:
                raise WorkflowError('GitHub 新标签页未出现。')
        self.target_id = pages[0]['id']
        self.cdp = CDP(pages[0]['webSocketDebuggerUrl'], self.gate, self.info['port'])
        self.cdp.call('Page.enable')
        show_page_if_allowed(self.cdp, self.settings, select_new_tab=True)
        deadline = time.monotonic() + 20
        while self.cdp.evaluate('location.origin') != 'https://github.com':
            if time.monotonic() >= deadline:
                raise WorkflowError('GitHub 标签页未能加载指定网站。')
            self.gate.wait(.2)
        if self.preparation is not None:
            deadline, stable_since = time.monotonic() + 5, None
            while time.monotonic() < deadline:
                self.gate.check()
                if not _plain_signup_form(self.state()):
                    raise WorkflowError('原注册表单状态已变化，已保留本轮邮箱与接码资料；请人工核验后从填写步骤继续。')
                if stable_since is None:
                    stable_since = time.monotonic()
                if time.monotonic() - stable_since >= 1:
                    self.preparation_ready = True
                    break
                self.gate.wait(.3)
            if not self.preparation_ready:
                raise WorkflowError('原注册表单尚未稳定，已保留本轮资料，请从填写步骤继续。')
            write_json(self.directory / 'github-preparation.json', {**self.preparation, 'stage': 'bound',
                       'email_hash': digest(self.pickup['email'].lower())})
        if self.account.entry:
            self.store.update(self.account, target_id=self.target_id)
        write_json(self.directory / 'github-session.json', {'profile': self.settings['profile'],
                   'email_hash': digest(self.pickup['email'].lower()), 'pickup_code_hash': self.pickup.get('code_hash'),
                   'workflow_round_id': self.settings.get('workflow_round_id'),
                   'source_kind': self.pickup.get('source_kind', 'pickup'),
                   'target_id': self.target_id, 'stage': 'running'})

    def wait_human(self):
        def observed():
            self.ocr_reads += 1
        return _wait_signup_human(getattr(self, 'ocr_engine', self.ocr), self.gate, self.log,
                                 self.cdp, self.screen, self.state, self.human_timeout, observed,
                                 self.pause_for_access_restriction)

    def fill(self, key, value):
        selector = FIELD_SELECTORS[key]
        focused = self.cdp.evaluate(r'''(() => {
          const all=Array.from(document.querySelectorAll(SELECTOR)).filter(e=>e.getClientRects().length&&!e.disabled);
          if(all.length!==1)return false;const e=all[0];e.scrollIntoView({block:'center'});e.focus();e.select();return true;
        })()'''.replace('SELECTOR', json.dumps(selector)))
        if not focused:
            raise WorkflowError(f'没有找到唯一可填写的 {key} 输入框。')
        if self.settings.get('typing_mode', 'chars') == 'paste_fields':
            self.cdp.call('Input.insertText', {'text': value})
        else:
            delay = max(.05, min(1, float(self.settings.get('typing_delay_ms', 150)) / 1000))
            for character in value:
                self.gate.check()
                self.cdp.call('Input.insertText', {'text': character})
                self.gate.wait(delay)
        self.cdp.call('Input.dispatchKeyEvent', {'type': 'keyDown', 'key': 'Tab', 'code': 'Tab', 'windowsVirtualKeyCode': 9})
        self.cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': 'Tab', 'code': 'Tab', 'windowsVirtualKeyCode': 9})
        correct = self.cdp.evaluate(f'Array.from(document.querySelectorAll({json.dumps(selector)})).filter(e=>e.getClientRects().length).some(e=>e.value==={json.dumps(value)})')
        if not correct:
            raise WorkflowError(f'{key} 输入内容未核验通过。')
        self.gate.wait(max(.5, min(10, float(self.settings.get('field_pause_seconds', 1.5)))))

    def click_button(self, label):
        clicked = self.cdp.evaluate(r'''(() => {
          const matches=Array.from(document.querySelectorAll('button,input[type=submit]')).filter(e=>e.getClientRects().length&&!e.disabled&&((e.textContent||e.value||'').trim().replace(/\s*[›>→]\s*$/,'')===LABEL));
          if(matches.length!==1)return false;matches[0].scrollIntoView({block:'center'});matches[0].click();return true;
        })()'''.replace('LABEL', json.dumps(label)))
        if clicked:
            self.actions.append(label)
        return clicked

    def prepare_form(self):
        self.store.reserve(self.pickup['email'], self.account, self.settings['profile'], self.target_id)
        if self.account.username_line is None and self.account.password_line is None:
            self.log('GitHub：使用本轮自动生成或已保存的注册资料，续办资料已记录。')
        else:
            self.log(f'GitHub：使用 username 第 {self.account.username_line} 行、password 第 {self.account.password_line} 行；已记录占用。')
        existing = self.form_values()
        if existing['email'] and existing['email'].strip().lower() != self.pickup['email'].lower():
            raise WorkflowError('页面已有另一个邮箱，请核对后再继续。')
        preserve = self.settings.get('keep_form', True)
        for key, value in [('email', self.pickup['email']), ('password', self.account.password), ('username', self.account.username)]:
            if preserve and existing[key]:
                self.log(f'保留页面已有 {key} 字段，继续下一字段。')
                continue
            if not value:
                raise WorkflowError(f'{key} 缺少可恢复值，请手动填入后从“核验并提交”继续。')
            self.log(f'正在分开填写 {key} 字段。')
            self.fill(key, value)
        self.cdp.evaluate(r'''(() => {
          const selects=Array.from(document.querySelectorAll('select')).filter(e=>e.getClientRects().length);
          for(const e of selects){let option=Array.from(e.options).find(o=>o.value==='US'||/^United States(?: of America)?$/.test(o.text.trim()));
            if(option){e.value=option.value;e.dispatchEvent(new Event('change',{bubbles:true}));}}
          for(const e of document.querySelectorAll('input[type=checkbox]')){
            let label=e.closest('label')?.textContent||document.querySelector('label[for="'+CSS.escape(e.id)+'"]')?.textContent||'';
            if(/occasional product updates|announcements/i.test(label)&&e.checked)e.click();}
          return true;
        })()''')
        self.store.update(self.account, 'form_filled')
        self.adopt_current_form()
        self.wait_form_valid()

    def submit_registration(self):
        if not self.settings.get('_direct_step') and self.account_creation_confirmed():
            raise WorkflowError('本轮账号创建已确认，不允许回退重复提交注册。')
        if not self.settings.get('_direct_step') and self.account.entry and self.account.entry.get('stage') == 'submitted':
            raise WorkflowError('本轮注册已提交过，请先核对结果；如需续填，请明确选择填写或核验提交步骤。')
        if not _plain_signup_form(self.state()):
            raise WorkflowError('当前不再是可填写注册表单，未提交注册。')
        self.adopt_current_form()
        self.wait_form_valid()
        baseline = self.mail_reader(self.pickup['pickup_url'], self.pickup['email'])
        current = self.form_values()
        if (current['email'].strip().lower() != self.pickup['email'].lower() or
                current['username'].strip().lower() != self.account.username.lower() or current['password'] != self.account.password):
            raise WorkflowError('等待期间表单资料发生改变；请从“核验并提交”重新核对，未提交。')
        history = self.submission_history()
        attempt = max(int(self.account.entry.get('submission_attempts', 0)), len(history)) + 1
        history.append({'attempt': attempt, 'outcome': 'dispatch_pending',
                        'started_at': datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'),
                        'username_hash': digest(self.account.username.lower()), 'password_hash': digest(self.account.password),
                        'baseline_codes': [digest(c) for c in mail_codes(baseline)]})
        self.store.update(self.account, 'submitted', baseline_codes=[digest(c) for c in mail_codes(baseline)],
                          submission_attempts=attempt, submission_history=history)
        if not self.click_button('Create account'):
            history[-1]['outcome'] = 'not_dispatched'
            self.store.update(self.account, 'form_filled', submission_history=history)
            raise WorkflowError('Create account 尚不可用；已保留资料占用记录，没有重复提交。')
        history[-1]['outcome'] = 'clicked'
        self.store.update(self.account, submission_history=history)
        self.log('GitHub：已提交 Create account 一次，等待邮件验证页与保存密码提示。')

    def save_password(self):
        if self.account.entry.get('password_save_clicked'):
            self.log('本轮已记录保存密码操作，继续邮箱验证。')
            return
        if background_browser(self.settings):
            message = '后台模式跳过可选浏览器保存密码提示，避免干扰人工验证；登录沿用本轮加密保存资料。'
            self.store.update(self.account, password_save_optional=True)
            self.log(message)
            progress = getattr(self.gate, 'progress', None)
            if progress:
                progress.skip('github_save', message)
            return
        deadline = time.monotonic() + self.save_timeout
        while time.monotonic() < deadline:
            self.gate.check()
            state = self.state()
            if state['created'] or state['loginPage'] or state['login']:
                break
            try:
                rows = self.ocr_engine.read(self.screen.capture())
                self.ocr_reads += 1
                self.gate.check()
                title = find_text(rows, 'Save password') or find_text(rows, '保存密码')
                buttons = find_text(rows, 'Save', exact=True, min_score=.60) or find_text(rows, '保存', exact=True)
                if title and len(buttons) == 1:
                    # Password prompts belong to the browser, outside the page DOM.
                    self.screen.click(buttons[0])
                    self.actions.append('Save password')
                    self.store.update(self.account, password_save_clicked=True)
                    self.log('已选择浏览器原生保存密码提示。')
                    self.gate.wait(.5)
                    return
            except Cancelled:
                raise
            except Exception:
                self.log('保存密码提示暂时无法识别，继续账号验证。')
                break
            self.gate.wait(.5)
        self.store.update(self.account, password_save_optional=True)
        message = '保存密码提示未确认，继续验证；登录时可使用本轮注册资料。'
        self.log(message)
        progress = getattr(self.gate, 'progress', None)
        if progress:
            progress.skip('github_save', message)

    def wait_state(self, predicate, message, timeout=None):
        deadline = time.monotonic() + (self.state_timeout if timeout is None else timeout)
        while time.monotonic() < deadline:
            self.gate.check()
            state = self.state()
            if predicate(state):
                return state
            self.gate.wait(.4)
        raise WorkflowError(message)

    def otp_submission_started(self):
        entry = self.account.entry or {}
        if (entry.get('stage') == 'verification_submitted' or entry.get('submitted_codes')
                or entry.get('otp_submitted_at')):
            return True
        if self.pickup.get('source_kind')=='pickup' and self.pickup.get('mailbox_hash'):
            from pickup_source import lifecycle
            from mailbox_source import source_directory
            record=lifecycle(source_directory(),self.pickup['code_hash'],self.settings['profile'],self.settings['workflow_round_id'])
            return record['phase'] in ('otp_submitted','registered')
        if self.pickup.get('source_kind') == 'mailbox' and self.pickup.get('code_hash'):
            from mailbox_source import lifecycle_record, source_directory
            record = lifecycle_record(source_directory(), self.pickup['code_hash'])
            return bool(record and record.get('phase') in ('otp_submitted', 'registered'))
        return False

    def matches_account_identity(self, state):
        identity = state.get('login')
        expected = getattr(self.account, 'username', None)
        return (isinstance(identity, str) and bool(identity.strip())
                and isinstance(expected, str) and bool(expected)
                and identity.strip().lower() == expected.lower())

    def verification_login_allowed(self, verification_observed=False):
        entry = self.account.entry or {}
        credentials = (isinstance(getattr(self.account, 'username', None), str) and bool(self.account.username)
                       and isinstance(getattr(self.account, 'password', None), str) and bool(self.account.password))
        submitted = (entry.get('stage') == 'submitted'
                     and any(item.get('outcome') == 'clicked' for item in entry.get('submission_history', [])
                             if isinstance(item, dict)))
        return bool(entry and credentials and
                    (verification_observed or entry.get('verification_page_seen_at')
                     or self.otp_submission_started() or submitted and self.pickup.get('source_kind') != 'mailbox'
                     and not self.pickup.get('mailbox_hash')))

    def finish_confirmed_email_state(self, state, *, verification_observed=False):
        if verification_observed:
            self.observe_verification_page()
        self.reject_login_without_verification(state)
        same_account = self.matches_account_identity(state)
        if state.get('login') and not same_account:
            raise WorkflowError('尚未确认注册成功：登录身份与本轮账号不一致，未保存注册成功或重复注册。')
        if state.get('created') is True or same_account:
            self.finish_email_verification()
            # The caller still records its normal login checkpoint; only the
            # plain-login handoff below performs that stage inside this method.
            return False
        if (state.get('loginPage') and not state.get('verify')
                and self.verification_login_allowed(verification_observed)):
            # A normal /login redirect is not creation evidence. It is a safe
            # opportunity to authenticate only the saved, submitted account.
            # Manual OTP can finish before we read any code; retain its durable
            # uncertainty until the exact logged-in DOM identity is confirmed.
            if not self.otp_submission_started():
                self.set_mailbox_lifecycle('otp_submitted')
            stamp = self.account.entry.get('otp_submitted_at') or datetime.now(
                timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
            self.store.update(self.account, 'verification_submitted', otp_submitted_at=stamp)
            self.log('邮箱验证后已转到登录页，自动使用本轮保存资料登录；确认身份前不标记注册成功。')
            self.step('github_login')
            confirmed = self.login()
            if not isinstance(confirmed, dict) or not self.matches_account_identity(confirmed):
                raise WorkflowError('尚未确认注册成功：登录后未核验到本轮身份，已保留待核对状态。')
            return True
        raise WorkflowError('尚未确认注册成功：页面没有创建成功提示或本轮登录身份；已保留验证码提交状态，请人工核对，不会自动重复验证码或注册。')

    def wait_otp_controls(self, deadline):
        previous, stable_since = None, None
        last_notice = time.monotonic()
        while time.monotonic() < deadline:
            self.gate.check()
            state = self.state()
            if state['created'] or state['login'] or state['loginPage']:
                return None
            if not state.get('verify'):
                previous, stable_since = None, None
                self.gate.wait(.25)
                continue
            count = self.cdp.evaluate('(() => {' + OTP_CONTROLS + r'''
              chosen.forEach((e,i)=>e.setAttribute('data-roxy-otp-index',i));
              return chosen.length;
            })()''')
            now = time.monotonic()
            if type(count) is int and count in (1, 8):
                if count != previous:
                    previous, stable_since = count, now
                elif now - stable_since >= .5:
                    return count
            else:
                previous, stable_since = None, None
            if now - last_notice >= 10:
                self.log('等待本轮验证码输入框加载稳定；尚未发送验证码，不会重复注册。')
                last_notice = now
            self.gate.wait(.25)
        raise WorkflowError('验证码输入框尚未稳定或不唯一；尚未发送验证码，保留本轮邮箱，可从验证码步骤继续。')

    def verify_email(self):
        state = self.wait_state(lambda s: s['verify'] or s['created'] or s['login'] or s['loginPage'],
                                '未出现邮箱验证页，请核对当前页面后继续。')
        if state['created'] or state['login']:
            return self.finish_confirmed_email_state(state)
        if state['loginPage']:
            return self.finish_confirmed_email_state(state)
        if not state['verify']:
            raise WorkflowError('当前是登录页，请核对账号创建结果后从登录步骤继续。')
        self.observe_verification_page()
        if self.otp_submission_started():
            raise WorkflowError('本轮已开始提交邮箱验证码，尚未确认注册成功；已保留原邮箱及待核对状态，不会自动重复填写验证码或重新注册。')
        seen = set(self.account.entry.get('baseline_codes', []))
        seen.update(self.account.entry.get('submitted_codes', []))
        manual_code = self.cdp.evaluate(r'''(() => {
          const all=Array.from(document.querySelectorAll('input')).filter(e=>e.getClientRects().length&&!e.disabled);
          const split=all.filter(e=>e.maxLength===1&&(e.inputMode==='numeric'||/code|otp/i.test(e.name+' '+e.id)));
          const full=all.find(e=>e.autocomplete==='one-time-code'||e.name==='code'||e.name==='otp');
          const value=split.length===8?split.map(e=>e.value).join(''):(full?.value||'');
          return /^\d{8}$/.test(value)?value:null;
        })()''') if self.settings.get('keep_form', True) else None
        self.log('保留页面已有的完整验证码，继续核验。' if manual_code else
                 'GitHub：每 5 秒查询本轮接码 URL，等待新的 8 位验证码。')
        deadline = time.monotonic() + self.mail_timeout
        while time.monotonic() < deadline:
            self.gate.check()
            state = self.state()
            if state['created'] or state['login'] or state['loginPage']:
                return self.finish_confirmed_email_state(state, verification_observed=True)
            if manual_code:
                code = manual_code
                break
            payload = self.mail_reader(self.pickup['pickup_url'], self.pickup['email'])
            codes = [code for code in mail_codes(payload) if digest(code) not in seen]
            if codes:
                code = codes[0]
                break
            if mail_service_unavailable(payload):
                raise WorkflowError('邮箱接码服务已不可用，停止等待。')
            self.gate.wait(min(5, max(0, deadline-time.monotonic())))
        else:
            raise WorkflowError('等待邮箱验证码超时；没有重复注册或改用旧验证码。')
        # Inserting even the first OTP character can participate in automatic
        # submission. Persist the irreversible boundary before any OTP input;
        # a crash must never return this mailbox to the available pool.
        if manual_code:
            self.set_mailbox_lifecycle('otp_submitted')
        else:
            show_page_if_allowed(self.cdp, self.settings)
            try:
                control_deadline = time.monotonic() + 60
                selectors = self.wait_otp_controls(control_deadline)
                if selectors is None:
                    return self.finish_confirmed_email_state(self.state(), verification_observed=True)
                index = 0
                while index < selectors:
                    self.gate.check()
                    focused = self.cdp.evaluate('(() => {' + OTP_CONTROLS + f'''
                      if(chosen.length!=={selectors})return false;
                      const e=chosen[{index}];if(!e)return false;
                      e.focus();e.select();return document.activeElement===e;
                    }})()''')
                    if not focused:
                        if index == 0:
                            selectors = self.wait_otp_controls(control_deadline)
                            if selectors is None:
                                return self.finish_confirmed_email_state(self.state(), verification_observed=True)
                            continue
                        raise WorkflowError('验证码页面正在变化，等待核对结果。')
                    if index == 0:
                        self.set_mailbox_lifecycle('otp_submitted')
                        self.store.update(self.account, 'verification_submitted',
                            otp_submitted_at=datetime.now(timezone.utc).isoformat())
                    self.cdp.call('Input.insertText', {'text': code if selectors == 1 else code[index]})
                    index += 1
            except WorkflowError:
                state = self.state()
                if state['created'] or state['login'] or state['loginPage']:
                    return self.finish_confirmed_email_state(state, verification_observed=True)
                raise
        self.store.update(self.account, 'verification_submitted', submitted_codes=list(seen | {digest(code)}))
        self.log('验证码已填写，等待 GitHub 自动确认并跳转。')
        state = self.wait_state(lambda s: s['created'] or bool(s['login']) or s['loginPage'],
                        '验证码填写后尚未确认成功跳转，请核对页面提示后继续。')
        return self.finish_confirmed_email_state(state, verification_observed=True)

    def finish_email_verification(self):
        if self.account.entry['stage'] not in ('logged_in', 'repo_submitted', 'completed'):
            self.store.update(self.account, 'email_verified')
        self.record_account_created()
        self.log('已核验邮箱验证完成，继续登录步骤。')

    def set_mailbox_lifecycle(self, phase):
        if self.pickup.get('source_kind')=='pickup' and self.pickup.get('mailbox_hash'):
            from pickup_source import lifecycle
            from mailbox_source import source_directory
            lifecycle(source_directory(),self.pickup['code_hash'],self.settings['profile'],self.settings['workflow_round_id'],phase)
            return
        if self.pickup.get('source_kind') != 'mailbox':
            return
        from mailbox_source import MailboxStore, source_directory
        MailboxStore(source_directory()).set_lifecycle(
            self.pickup.get('code_hash'), self.settings['profile'], phase,
            round_id=self.settings.get('workflow_round_id'))

    def mark_mailbox_registered(self):
        if self.pickup.get('source_kind') != 'mailbox':
            return
        from mailbox_annotations import mark_mailbox_registered
        mark_mailbox_registered(self.settings, self.pickup.get('code_hash'), self.log, self.gate)

    def record_account_created(self):
        entry = self.account.entry
        created_at = entry.get('account_created_at')
        if not created_at:
            created_at = datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
            self.store.update(self.account, account_created_at=created_at)
        # Only this confirmed-account path may advance to registered. Keep the
        # lifecycle durable even if document export or source marking fails.
        self.set_mailbox_lifecycle('registered')
        if self.settings.get('account_export_to_host'):
            from vm_bridge import Bridge
            state = Bridge().queue_account_export(self.account.username, self.account.password,
                                                  self.pickup['email'], created_at)
            self.store.update(self.account, account_export_state=state)
            if state == 'saved':
                self.log('本轮账号资料已保存至宿主机桌面的 github账号.txt。')
            else:
                self.log('已确认账号创建成功，正在保存至宿主机桌面的 github账号.txt。')
            self.sync_pickup_annotation()
            self.mark_mailbox_registered()
            return
        path = self.settings.get('account_output_file') or desktop_account_file()
        try:
            append_account_record(path, self.account.username, self.account.password,
                                  self.pickup['email'], created_at)
        except (OSError, UnicodeError, ValueError):
            raise WorkflowError('账号已创建，但桌面 github账号.txt 尚未写入，请关闭占用文件的程序后继续。') from None
        self.store.update(self.account, account_export_state='saved', account_output_file=str(path))
        self.sync_pickup_annotation()
        self.mark_mailbox_registered()
        self.log('本轮账号资料已保存至桌面的 github账号.txt。')

    def login_fields_match(self):
        return self.cdp.evaluate(r'''(() => {
          const expected=EXPECTED;
          const visible=e=>e.getClientRects().length&&!e.disabled;
          const u=Array.from(document.querySelectorAll('#login_field,input[name=login]')).find(visible);
          const p=Array.from(document.querySelectorAll('#password,input[type=password]')).find(visible);
          return Boolean(u&&p&&(u.value.trim().toLowerCase()===expected.username.toLowerCase()||
            u.value.trim().toLowerCase()===expected.email.toLowerCase())&&p.value===expected.password);
        })()'''.replace('EXPECTED', json.dumps({'username': self.account.username,
                                                'email': self.pickup['email'],
                                                'password': self.account.password})))

    def login(self):
        state = self.state()
        self.reject_login_without_verification(state)
        if state['login']:
            if not self.matches_account_identity(state):
                raise WorkflowError('浏览器已登录其他 GitHub 账号；没有继续填写或创建仓库。')
            if self.account.entry['stage'] not in ('repo_submitted', 'completed'):
                self.store.update(self.account, 'logged_in')
            self.record_account_created()
            return state
        if not state['loginPage'] or (not state['created'] and not self.account.entry):
            raise WorkflowError('没有账号创建成功提示与登录页，未点击 Sign in。')
        self.log('GitHub：等待浏览器自动填入已保存凭据。')
        deadline = time.monotonic() + min(5, self.state_timeout)
        while time.monotonic() < deadline:
            self.gate.check()
            state = self.state()
            if state['login']:
                if not self.matches_account_identity(state):
                    raise WorkflowError('浏览器已登录其他 GitHub 账号；没有继续填写或创建仓库。')
                if self.account.entry['stage'] not in ('repo_submitted', 'completed'):
                    self.store.update(self.account, 'logged_in')
                self.record_account_created()
                return state
            if self.login_fields_match():
                break
            self.gate.wait(.4)
        if not self.login_fields_match():
            if not self.account.password:
                raise WorkflowError('缺少本轮注册密码，请恢复本轮 password TXT 后继续。')
            self.log('登录表单未匹配本轮凭据，清空两栏并分开填写注册时使用的资料。')
            cleared = self.cdp.evaluate(r'''(() => {
              const visible=e=>e.getClientRects().length&&!e.disabled;
              const u=Array.from(document.querySelectorAll('#login_field,input[name=login]')).find(visible);
              const p=Array.from(document.querySelectorAll('#password,input[type=password]')).find(visible);
              if(!u||!p)return false;
              const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
              for(const e of [u,p]){
                setter.call(e,'');e.dispatchEvent(new Event('input',{bubbles:true}));
                e.dispatchEvent(new Event('change',{bubbles:true}));
              }
              return u.value===''&&p.value==='';
            })()''')
            if not cleared:
                raise WorkflowError('登录输入框尚未就绪，请保留登录页后继续。')
            self.fill('username', self.account.username)
            self.fill('password', self.account.password)
        if not self.login_fields_match():
            raise WorkflowError('登录表单与本轮注册资料尚未匹配，请核对后继续。')
        if not self.click_button('Sign in'):
            raise WorkflowError('Sign in 不可用。')
        state = self.wait_state(self.matches_account_identity, '登录后没有核验到本轮 GitHub 用户身份。')
        if not self.matches_account_identity(state):
            raise WorkflowError('登录后没有核验到本轮 GitHub 用户身份。')
        if self.account.entry['stage'] not in ('repo_submitted', 'completed'):
            self.store.update(self.account, 'logged_in')
        self.record_account_created()
        self.log('已核验本轮账号成功登录 GitHub。')
        return state

    def is_own_repository(self, state):
        parts = state.get('repository', '').split('/')
        return bool(state.get('repositoryPage') and len(parts) == 2
                    and parts[0].lower() == self.account.username.lower()
                    and state['path'].rstrip('/').lower() == ('/' + '/'.join(parts)).lower())

    def create_repository(self):
        entry = self.account.entry
        if entry.get('repo_name'):
            self.repo_name = entry['repo_name']
            self.repo_private = entry.get('repo_private', self.repo_private)
        self.store.update(self.account, repo_enabled=True, repo_skipped=False)
        if entry['stage'] == 'completed' and entry.get('repo_url'):
            self.repo_visibility = entry.get('repo_visibility', 'unknown')
            return entry['repo_url']

        state = self.state()
        if entry['stage'] == 'repo_submitted' and not self.is_own_repository(state):
            target_path = f'/{self.account.username}/{self.repo_name}'
            if state['path'].rstrip('/').lower() != target_path.lower():
                self.cdp.call('Page.navigate', {'url': 'https://github.com' + target_path})
            state = self.wait_state(self.is_own_repository,
                                    '尚未确认已提交的仓库页面，请核对当前页面后继续。')
        elif not self.is_own_repository(state):
            if not state['repoNew']:
                self.cdp.call('Page.navigate', {'url': 'https://github.com/new'})
            self.wait_state(lambda s: s['repoNew'] and s['ready'] == 'complete', '未出现新建仓库页。')
            current_name = self.cdp.evaluate(f'Array.from(document.querySelectorAll({json.dumps(FIELD_SELECTORS["repository"])})).find(e=>e.getClientRects().length)?.value||""')
            if entry.get('repo_name'):
                if current_name != self.repo_name:
                    self.fill('repository', self.repo_name)
                self.log('继续使用本轮已记录的仓库名称。')
            elif self.settings.get('keep_form', True) and current_name:
                if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', current_name) or current_name in ('.', '..'):
                    raise WorkflowError('当前网页仓库名称无效，请手动修改后继续。')
                self.repo_name = current_name
                self.log('保留当前网页手动填写的仓库名称。')
            else:
                if self.repo_random:
                    self.repo_name = 'my-repo-' + secrets.token_hex(6)
                self.store.update(self.account, repo_name=self.repo_name, repo_private=self.repo_private)
                self.fill('repository', self.repo_name)
            self.store.update(self.account, repo_name=self.repo_name, repo_private=self.repo_private)
            # Both GitHub's older radio form and its newer visibility menu are supported.
            chosen = self.cdp.evaluate(r'''(() => {
              const target=PRIVATE?'private':'public';
              let radio=document.querySelector('input[type=radio][value="'+target+'"]');
              if(radio){if(!radio.checked)radio.click();return radio.checked?'done':'failed'}
              let b=Array.from(document.querySelectorAll('button')).find(e=>e.getClientRects().length&&/^(Public|Private)$/.test(e.textContent.trim()));
              if(!b)return 'failed';if(b.textContent.trim().toLowerCase()===target)return 'done';b.click();return 'menu';
            })()'''.replace('PRIVATE', 'true' if self.repo_private else 'false'))
            if chosen == 'menu':
                self.gate.wait(.25)
                chosen = self.cdp.evaluate(r'''(() => {
                  const label=LABEL;
                  const all=Array.from(document.querySelectorAll('[role=menuitemradio],[role=option],[role=menuitem]')).filter(e=>e.getClientRects().length&&e.textContent.trim().startsWith(label));
                  if(all.length!==1)return 'failed';all[0].click();return 'done';
                })()'''.replace('LABEL', json.dumps('Private' if self.repo_private else 'Public')))
            if chosen != 'done':
                raise WorkflowError('未确认仓库可见性，未点击 Create repository。')
            self.wait_state(lambda s: s['repoNew'] and s.get('repoCreateEnabled') and not s['validationError'],
                            '仓库资料尚未校验通过，请核对新建仓库页后继续。')
            self.store.update(self.account, 'repo_submitted', repo_name=self.repo_name, repo_private=self.repo_private)
            if not self.click_button('Create repository'):
                self.store.update(self.account, 'logged_in')
                raise WorkflowError('Create repository 尚不可用，保留本轮名称后可继续。')
            self.log('已提交创建自己的仓库一次。')
            state = self.wait_state(self.is_own_repository, '尚未确认本轮账号的仓库主页，请核对后继续。')

        self.repo_name = state['repository'].split('/')[1]
        if state.get('privateLabel'):
            self.repo_visibility = 'private'
        elif state.get('publicLabel'):
            self.repo_visibility = 'public'
        url = 'https://github.com' + state['path'].rstrip('/')
        self.store.update(self.account, 'completed', repo_name=self.repo_name, repo_url=url,
                          repo_visibility=self.repo_visibility, completed_at=time.strftime('%Y-%m-%d %H:%M:%S'))
        self.log('已核验本轮账号的仓库主页，仓库创建完成。')
        return url

    def skip_repository(self):
        state=self.state()
        if not self.matches_account_identity(state):
            self.step('github_login')
            if not state.get('loginPage'):
                self.cdp.call('Page.navigate',{'url':'https://github.com/login'})
                self.wait_state(lambda s:s.get('loginPage') or bool(s.get('login')),
                                '跳过仓库前尚未恢复本轮GitHub登录，请核对后继续。')
            self.login()
        self.record_account_created()
        self.store.update(self.account,'completed',repo_enabled=False,repo_skipped=True)
        progress=getattr(self.gate,'progress',None)
        if progress:
            progress.skip('github_repo','用户选择不创建仓库，账号注册和登录已确认。')
        self.log('已按设置跳过创建仓库，继续本轮后续流程。')
        return self.account.entry.get('repo_url','')

    def recover_browser_once(self):
        from roxy_helper import Workflow, close_roxy_browser
        self.gate.check()
        self.store.update(self.account, access_recovery_attempts=1, access_recovery_status='started')
        progress = getattr(self.gate, 'progress', None)
        if progress:
            progress.finish('stopped', '已保存本轮资料，开始一次缓存恢复。')
            progress.active = None
        self.log('已保存本轮邮箱、接码 URL 与注册资料，执行一次常规缓存恢复。')
        close_roxy_browser(self.settings['profile'], self.gate)
        self.gate.wait(1)
        self.actions.append('关闭本轮 Roxy 浏览器')
        recovery = Workflow(self.ocr, self.gate, self.log, self.settings['profile'], self.settings.get('retries', 5))
        try:
            recovery.run('cache_menu')
        finally:
            self.actions.extend(recovery.actions)
        self.store.update(self.account, target_id=None, access_recovery_status='reopened',
                          access_restriction_pending=False)
        self.info = self.cdp = self.screen = None
        self.target_id = None
        self.settings = {**self.settings, 'resume_step': 'github_human'}
        self.log('目标窗口已重新打开，沿用本轮已保存资料返回 GitHub，等待人工验证。')

    def run(self):
        # Restrictions preserve the current round and require manual recovery.
        # This entry never clears cookies or automatically reopens a browser.
        if self.settings.get('_direct_step'):
            from direct_steps import run_selected_github
            return run_selected_github(self)
        return self.run_once()

    def run_once(self):
        self.ocr_engine = self.ocr
        try:
            from flow_progress import OAUTH_STEPS
            if self.settings.get('resume_step') in OAUTH_STEPS:
                entry = self.account.entry
                if (not entry or not self.account_creation_confirmed()
                        or self.repo_enabled and not entry.get('repo_skipped') and not entry.get('repo_url')):
                    raise WorkflowError('请先确认本轮GitHub注册 / 登录；仓库可在设置中选择跳过。')
                if not self.repo_enabled or entry.get('repo_skipped'):
                    progress=getattr(self.gate,'progress',None)
                    if progress:
                        progress.skip('github_repo','本轮已选择跳过创建仓库，直接继续授权。')
                return self.run_workbuddy({**self.pickup, 'status': 'completed', 'phase': 'github',
                                          'username': self.account.username, 'repo_url': entry.get('repo_url',''),
                                          'repo_skipped':not self.repo_enabled or bool(entry.get('repo_skipped'))})
            self.connect()
            state = self.state()
            selected = self.settings.get('resume_step', 'auto')
            if (selected in ('github_fill', 'github_submit') and self.account_creation_confirmed()
                    and (state.get('signup') or state.get('captcha') or state.get('path', '').startswith('/signup'))):
                raise WorkflowError('本轮账号创建已确认，不允许从注册表单回退重复注册，请从登录或后续步骤继续。')
            if (self.account.entry and self.account.entry['stage'] in (
                    'email_verified', 'logged_in', 'repo_submitted', 'completed')
                    and not state['login'] and not state['loginPage'] and not state['verify']):
                self.log('旧任务的登录会话尚未恢复，先打开登录页。')
                self.cdp.call('Page.navigate', {'url': 'https://github.com/login'})
                state = self.wait_state(lambda s: s['loginPage'] or bool(s['login']) or s['verify'],
                                        '尚未恢复 GitHub 登录页，请核对当前页面。')
            if state['login']:
                self.store.reserve(self.pickup['email'], self.account, self.settings['profile'], self.target_id)
                if self.account.entry['stage'] not in ('completed', 'repo_submitted'):
                    self.store.update(self.account, 'logged_in')
                self.log('当前会话已经登录本轮账号，继续仓库步骤。')
                self.record_account_created()
            elif state['signup'] or state['captcha'] or state['path'].startswith('/signup'):
                if selected in ('github_save', 'github_verify', 'github_login', 'github_repo'):
                    raise WorkflowError('当前仍是注册表单，请选择“填写资料”或“核验并提交”继续。')
                human_checked = self.preparation_ready
                if self.account.entry and self.account.entry['stage'] not in ('reserved', 'form_filled'):
                    if (selected not in ('github_fill', 'github_submit')
                            or self.account.entry.get('stage') not in ('submitted', 'credentials_reserved')
                            or self.account_creation_confirmed()):
                        raise WorkflowError('本轮注册已提交过，请先核对页面结果；自动模式不会重复提交注册。')
                    if not human_checked:
                        if state.get('captcha') or not state.get('signup'):
                            self.step('github_human')
                        self.wait_human()
                        state = self.state()
                        human_checked = True
                    self.resume_unconfirmed_form(state, selected)
                direct_submit = selected == 'github_submit' or (
                    selected == 'auto' and self.account.entry and self.account.entry['stage'] == 'form_filled')
                if not human_checked and (state['captcha'] or not direct_submit):
                    if state.get('captcha') or not state.get('signup'):
                        self.step('github_human')
                    self.wait_human()
                if not direct_submit:
                    self.step('github_fill')
                    self.prepare_form()
                self.step('github_submit')
                self.submit_registration()
                self.step('github_save')
                self.save_password()
                self.step('github_verify')
                if not self.verify_email():
                    self.step('github_login')
                    self.login()
            elif state['verify']:
                self.store.reserve(self.pickup['email'], self.account, self.settings['profile'], self.target_id)
                if selected not in ('github_verify', 'github_login', 'github_repo') and not self.account.entry.get('password_save_clicked'):
                    self.step('github_save')
                    self.save_password()
                self.step('github_verify')
                if not self.verify_email():
                    self.step('github_login')
                    self.login()
            elif state['loginPage'] or state['created']:
                self.reject_login_without_verification(state)
                if (not state['created'] and not self.account_creation_confirmed()
                        and not self.verification_login_allowed()):
                    raise WorkflowError('当前是登录页，但本轮注册尚未确认成功；请恢复注册表单后从填写步骤继续。')
                self.store.reserve(self.pickup['email'], self.account, self.settings['profile'], self.target_id)
                if state['created']:
                    self.finish_email_verification()
                if not state['created'] and not self.account_creation_confirmed():
                    self.finish_confirmed_email_state(state)
                else:
                    self.step('github_login')
                    self.login()
            else:
                raise WorkflowError('当前页面与所选 GitHub 步骤不匹配；请保留页面并选择对应步骤。')
            self.step('github_repo')
            repo_url = self.create_repository() if self.repo_enabled else self.skip_repository()
            return self.finish_result(repo_url)
        finally:
            if self.cdp:
                self.cdp.close()

    def finish_result(self, repo_url):
        result = {**self.pickup, 'status': 'completed', 'phase': 'github', 'username': self.account.username,
                  'repo_url': repo_url, 'repo_name': self.repo_name if repo_url else '',
                  'repo_private': self.repo_private if repo_url else None,
                  'repo_visibility': self.repo_visibility if repo_url else 'not_created',
                  'repo_skipped':not self.repo_enabled,
                  'account_export_state': self.account.entry.get('account_export_state'),
                  'account_output_file': self.account.entry.get('account_output_file', ''),
                  'username_line': self.account.username_line, 'password_line': self.account.password_line,
                  'ocr_reads': self.ocr_reads, 'actions': list(self.actions)}
        path = self.directory / 'github-results' / (digest(self.pickup['email'].lower())[:20] + '.json')
        write_json(path, result)
        write_json(self.directory / 'github-session.json', {'profile': self.settings['profile'],
                   'email_hash': digest(self.pickup['email'].lower()), 'pickup_code_hash': self.pickup.get('code_hash'),
                   'workflow_round_id': self.settings.get('workflow_round_id'),
                   'source_kind': self.pickup.get('source_kind', 'pickup'),
                   'target_id': self.target_id, 'stage': 'completed'})
        self.log('GitHub 本轮完成：账号已登录，自己的仓库已创建。' if self.repo_enabled else
                 'GitHub 本轮完成：账号已登录，按设置跳过创建仓库。')
        if self.settings.get('oauth_enabled', False):
            return self.run_workbuddy(result)
        return result

    def run_workbuddy(self, result):
        from workbuddy_oauth import WorkBuddyOAuth
        from flow_progress import OAUTH_STEPS
        oauth_settings = dict(self.settings)
        if oauth_settings.get('_direct_step') and oauth_settings.get('resume_step') not in OAUTH_STEPS:
            oauth_settings.update(_direct_step=False, resume_step='auto')

        def login_callback(client):
            previous = self.cdp
            try:
                self.cdp = client
                self.login()
            finally:
                self.cdp = previous

        flow = WorkBuddyOAuth(self.ocr, self.gate, self.log, oauth_settings, self.pickup,
                             self.account, self.store, info=self.info, screen=self.screen,
                             directory=self.directory, login_callback=login_callback)
        try:
            result.update(flow.run(), phase='workbuddy')
            self.oauth_session = dict(flow.session)
            self.info = flow.info or self.info
            result['actions'] = self.actions + flow.actions
            path = self.directory / 'workbuddy-results' / (digest(self.pickup['email'].lower())[:20] + '.json')
            write_json(path, result)
            return result
        finally:
            self.actions.extend(flow.actions)
