"""Permanent unavailable-mailbox records and the user's separate host audit TXT."""
from pathlib import Path
from datetime import datetime,timedelta,timezone
import hashlib
import json
import re

from account_records import account_file_lock
from roxy_helper import BASE,WorkflowError,write_json

HASH=re.compile(r'[0-9a-f]{64}')
MARKER='----已被注册失效'
ERROR='提交注册后未经过邮箱验证码页面，直接进入GitHub登录页；按用户规则判为已被注册失效。'
AUDIT_PATH=BASE / '邮箱已被注册失效记录.txt'


class MailboxAlreadyRegistered(WorkflowError):
    def __init__(self, code_hash, profile, round_id):
        self.code_hash, self.profile, self.round_id = code_hash, profile, round_id
        super().__init__('本轮邮箱未经过验证码环节就直接进入登录页，已记录“已被注册失效”，永久停用并准备下一邮箱。')


class MailboxDisabled(WorkflowError):
    def __init__(self, code_hash):
        self.code_hash = code_hash
        super().__init__('当前邮箱已被用户停用或在TXT标记失效，已停止复用旧绑定，准备下一未用邮箱。')


def disabled_record(root, key):
    if not isinstance(key, str) or not HASH.fullmatch(key):
        raise WorkflowError('停用邮箱标识无效，未恢复旧邮箱。')
    path = Path(root) / 'mailbox-disabled' / (key + '.json')
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))
        if (not isinstance(value, dict) or type(value.get('version')) is not int or value['version'] != 1
                or value.get('code_hash') != key or value.get('reason') not in ('source_invalid_marker', 'user_window_reset')
                or not _identity(value.get('profile')) or not _identity(value.get('round_id'))):
            raise ValueError('schema')
        return value
    except (OSError, ValueError, TypeError):
        raise WorkflowError('永久停用邮箱记录无法读取，已停止以防重复使用。') from None


def disabled_hashes(root):
    return {path.stem for path in (Path(root) / 'mailbox-disabled').glob('*.json')
            if disabled_record(root, path.stem)}


def disable_mailbox(root, key, profile, round_id, *, reason='user_window_reset'):
    if (not isinstance(key, str) or not HASH.fullmatch(key) or not _identity(profile)
            or not _identity(round_id) or reason not in ('user_window_reset', 'source_invalid_marker')):
        raise WorkflowError('停用邮箱缺少准确窗口或条目标识，未清理任务。')
    root = Path(root)
    with account_file_lock(root / 'mailbox-progress.lock'):
        previous = disabled_record(root, key)
        if previous:
            return previous
        value = {'version': 1, 'code_hash': key, 'profile': profile, 'round_id': round_id,
                 'reason': reason, 'disabled_at': datetime.now(timezone(timedelta(hours=8))).isoformat()}
        write_json(root / 'mailbox-disabled' / (key + '.json'), value)
        return value


def assert_mailbox_enabled(root, key):
    if disabled_record(root, key):
        raise MailboxDisabled(key)


def sync_source_disabled(settings, root):
    """A manual TXT invalid marker must also block an existing round."""
    if settings.get('source_mode', 'mailbox') != 'mailbox' or not settings.get('emails_path'):
        return 0
    from mailbox_source import read_mailboxes
    rows = read_mailboxes(settings['emails_path'])
    count = 0
    for row in rows:
        if row.invalid:
            disable_mailbox(root, row.code_hash, settings.get('profile') or 'source',
                settings.get('workflow_round_id') or 'source-marker', reason='source_invalid_marker')
            count += 1
    return count


def invalid_record(root,key):
    if not isinstance(key,str) or not HASH.fullmatch(key):raise WorkflowError('失效邮箱标识无效，未重新分配。')
    path=Path(root)/'mailbox-invalid'/(key+'.json')
    if not path.exists():return None
    try:
        value=json.loads(path.read_text(encoding='utf-8-sig'))
        if (not isinstance(value,dict) or value.get('version')!=1 or type(value.get('version')) is not int or value.get('code_hash')!=key
                or value.get('reason')!='signup_login_without_otp' or not _identity(value.get('profile')) or not _identity(value.get('round_id'))
                or value.get('evidence') not in ('observed_signup_redirect','user_confirmed')
                or value.get('source_kind','mailbox') not in ('mailbox','pickup')
                or value.get('source_kind')=='pickup' and (not isinstance(value.get('pickup_code_hash'),str)
                                                          or not HASH.fullmatch(value['pickup_code_hash']))
                or not isinstance(value.get('source_id'),str) or not HASH.fullmatch(value['source_id'])
                or value.get('login_url','https://github.com/login') not in ('https://github.com/login','https://github.com/session')
                or value.get('login_error','') not in ('','Incorrect username or password.')
                or not isinstance(value.get('attempted_at'),str)
                or not re.fullmatch(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d',value['attempted_at'])):
            raise ValueError('Invalid unavailable mailbox record')
        datetime.strptime(value['attempted_at'],'%Y-%m-%d %H:%M:%S')
        return value
    except (OSError,ValueError,TypeError,AttributeError):
        raise WorkflowError('失效邮箱记录无法校验，已停止以防重复使用。') from None


def invalid_hashes(root):
    return {p.stem for p in (Path(root)/'mailbox-invalid').glob('*.json') if invalid_record(root,p.stem)}


def _identity(value):
    return isinstance(value,str) and 0 < len(value) <= 256 and not re.search(r'[\x00-\x1f\x7f]',value)


def record_invalid(root,key,profile,round_id,*,evidence='observed_signup_redirect',attempted_at=None,
                   login_url='https://github.com/login',login_error='',source_id=None,pickup_code_hash=None):
    if not _identity(profile) or not _identity(round_id) or evidence not in ('observed_signup_redirect','user_confirmed'):
        raise WorkflowError('失效邮箱缺少原窗口和轮次，未修改使用记录。')
    if (login_url not in ('https://github.com/login','https://github.com/session')
            or login_error not in ('','Incorrect username or password.')):
        raise WorkflowError('失效邮箱登录页面来源无效，未修改记录。')
    root=Path(root)
    with account_file_lock(root/'mailbox-progress.lock'):
        saved=invalid_record(root,key)
        if saved:
            if saved['profile']!=profile or saved['round_id']!=round_id:
                raise WorkflowError('失效邮箱记录属于其他窗口或轮次，未覆盖原记录。')
            return saved
        if pickup_code_hash is not None:
            from pickup_source import read_binding,lifecycle
            payload=read_binding(root,pickup_code_hash)
            if payload['profile']!=profile or payload['round_id']!=round_id or payload['email_hash']!=key:
                raise WorkflowError('提货邮箱失效事件与本轮原资料不一致。')
            boundary=lifecycle(root,pickup_code_hash,profile,round_id)
        else:
            from mailbox_source import latest_mailbox,lifecycle_record
            payload=latest_mailbox(profile,root,key,round_id)
            boundary=lifecycle_record(root,key)
        source_id=source_id or payload.get('source_id')
        if not isinstance(source_id,str) or not HASH.fullmatch(source_id):
            raise WorkflowError('失效邮箱缺少可信原TXT关联，未修改记录。')
        if not boundary or boundary['phase']!='reserved':
            raise WorkflowError('邮箱已进入验证码或注册确认阶段，未标记已被注册失效。')
        value={'version':1,'code_hash':key,'profile':profile,'round_id':round_id,
               'reason':'signup_login_without_otp','evidence':evidence,'login_url':login_url,'source_id':source_id,
               'login_error':login_error,
               'attempted_at':attempted_at or datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')}
        if pickup_code_hash is not None:
            value.update(source_kind='pickup',pickup_code_hash=pickup_code_hash)
        try:datetime.strptime(value['attempted_at'],'%Y-%m-%d %H:%M:%S')
        except (ValueError,TypeError):raise WorkflowError('失效邮箱尝试时间无效，未修改记录。') from None
        write_json(root/'mailbox-invalid'/(key+'.json'),value)
        return value


def append_invalid_audit(source,key,record,*,audit_path=None,data_root=None):
    """Host resolves a trusted original TXT. No caller can supply email/URL data."""
    if record.get('source_kind')=='pickup':
        from pickup_source import read_binding
        from types import SimpleNamespace
        bound=read_binding(data_root,record['pickup_code_hash'])
        if any(bound.get(k)!=record.get(k) for k in ('profile','round_id','source_id')) or bound['email_hash']!=key:
            raise WorkflowError('提货失效审计与原绑定不一致，未写入替代资料。')
        # Confirm that this is still the host-selected original code document.
        from browser_pickup import read_lines,digest
        from pickup_annotations import parse_pickup_line
        if not any(digest(parse_pickup_line(text)[0])==bound['code_hash'] for _,text in read_lines(source)):
            raise WorkflowError('失效提货邮箱的原码已从TXT移除，审计保留待回写。')
        chosen=SimpleNamespace(email=bound['email'],pickup_url=bound['pickup_url'])
    else:
        from mailbox_source import read_mailboxes
        rows=[r for r in read_mailboxes(source) if r.code_hash==key]
        if not rows:raise WorkflowError('失效邮箱审计找不到原邮箱行，未生成替代资料。')
        if len({(r.email.lower(),r.pickup_url) for r in rows})!=1:
            raise WorkflowError('失效邮箱的重复行接码地址不一致，审计待人工核对。')
        chosen=rows[0]
    target=Path(audit_path) if audit_path is not None else AUDIT_PATH
    ident=hashlib.sha256(('invalid-mailbox\0'+key).encode()).hexdigest()
    block=(f'记录ID：{ident}\n邮箱账号：{chosen.email}\n接码URL：{chosen.pickup_url}\n'
           f'登录页面URL：{record.get("login_url","https://github.com/login")}\n'
           f'尝试登录时间（北京时间）：{record["attempted_at"]}\n窗口：{record["profile"]}\n'
           f'错误：{record.get("login_error") or ERROR}\n判定原因：{ERROR}\n处理：已被注册失效，永久跳过。\n\n')
    with account_file_lock(target):
        target.parent.mkdir(parents=True,exist_ok=True)
        raw=target.read_bytes() if target.exists() else b''
        text=raw.decode('utf-8-sig') if raw else '邮箱已被注册失效记录\n\n'
        if f'记录ID：{ident}\n' not in text:
            # Same-directory atomic replacement retains complete previous audit entries.
            import os,tempfile
            fd,name=tempfile.mkstemp(prefix='.mi-',suffix='.tmp',dir=target.parent)
            tmp=Path(name)
            try:
                with os.fdopen(fd,'wb') as stream:
                    stream.write(b'\xef\xbb\xbf'+(text+block).encode('utf-8'));stream.flush();os.fsync(stream.fileno())
                os.replace(tmp,target)
            finally:tmp.unlink(missing_ok=True)
    return {'status':'saved','audit_path':str(target)}


def initialize_audit(audit_path=None):
    """Create the requested host TXT without inventing historical failures."""
    import os
    target=Path(audit_path) if audit_path is not None else AUDIT_PATH
    with account_file_lock(target):
        target.parent.mkdir(parents=True,exist_ok=True)
        if not target.exists():
            with target.open('xb') as stream:
                stream.write(b'\xef\xbb\xbf'+'邮箱已被注册失效记录\n\n'.encode('utf-8'))
                stream.flush();os.fsync(stream.fileno())
    return target
