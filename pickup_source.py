"""Shared pickup-code reservations and exact delivered-mailbox bindings."""
import hashlib
import json
import os
from pathlib import Path
import re
import time

from account_records import account_file_lock
from roxy_helper import WorkflowError, write_json

HASH = re.compile(r'[0-9a-f]{64}')


class PickupMailboxUnavailable(WorkflowError):
    def __init__(self,key,email_hash,profile,round_id):
        self.code_hash,self.email_hash,self.profile,self.round_id=key,email_hash,profile,round_id
        super().__init__('提货得到的邮箱已被其他任务占用或使用，跳过此提货码。')


def _identity(value):
    return isinstance(value,str) and 0<len(value)<=256 and not re.search(r'[\x00-\x1f\x7f]',value)


def delivered_email_hashes(root, *, exclude_code_hash=None):
    """Actual deliveries remain occupied even after an older direct release."""
    from mailbox_source import _valid_email
    root=Path(root)
    directories=[root]+([root/'local'] if (root/'local').is_dir() else [])
    for parent in list(directories):
        directories.extend(p for p in (parent/'profiles').glob('*') if p.is_dir() and HASH.fullmatch(p.name))
    found=set()
    try:
        for directory in directories:
            for path in (directory/'pickup-results').glob('*.json'):
                row=json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(row,dict):raise ValueError('Invalid delivery record')
                if exclude_code_hash and row.get('code_hash')==exclude_code_hash:continue
                if row.get('status')=='completed' and row.get('email'):
                    if not _valid_email(row['email']):raise ValueError('Invalid delivery email')
                    found.add(hashlib.sha256(row['email'].lower().encode()).hexdigest())
    except (OSError,ValueError,TypeError):
        raise WorkflowError('历史提货邮箱资料无法完整校验，未重复使用邮箱。') from None
    return found


def claim_record(root, key):
    if not isinstance(key, str) or not HASH.fullmatch(key):
        raise WorkflowError('提货码共享占用标识无效，未领取。')
    path = Path(root) / 'pickup-claims' / (key + '.json')
    if not path.exists(): return None
    try:
        row = json.loads(path.read_text(encoding='utf-8-sig'))
        if (not isinstance(row, dict) or row.get('version') != 1 or type(row['version']) is not int
                or row.get('code_hash') != key or not _identity(row.get('profile')) or not _identity(row.get('round_id'))
                or row.get('phase') not in ('reserved', 'submitted', 'completed')):
            raise ValueError('Invalid claim')
        return row
    except (OSError, ValueError, TypeError, KeyError):
        raise WorkflowError('提货码共享占用记录无法校验，已停止以防重复领取。') from None


def claim_hashes(root):
    return {path.stem for path in (Path(root) / 'pickup-claims').glob('*.json') if claim_record(root, path.stem)}


def reserve_next(store, path, profile, round_id, preferred_hash=None, before_reserve=None):
    """Reserve after human verification; concurrent previews do not consume codes."""
    from browser_pickup import read_lines, digest, Ticket, CODE_RE
    from pickup_annotations import parse_pickup_line
    if not isinstance(profile, str) or not profile or not isinstance(round_id, str) or not round_id:
        raise WorkflowError('领取提货码前缺少准确窗口或轮次。')
    root = store.shared_root
    with account_file_lock(root / 'pickup-allocation.lock'):
        ticket = None
        saved = claim_record(root, preferred_hash) if preferred_hash else None
        if saved and saved['profile'] == profile and saved['round_id'] == round_id:
            for number, text in read_lines(path):
                code, annotation = parse_pickup_line(text)
                if digest(code) == preferred_hash:
                    entry = store.value['entries'].get(preferred_hash)
                    if annotation is not None and not entry:
                        raise WorkflowError('原提货码TXT已标记已使用，未作为新提货码提交。')
                    if saved['phase'] != 'reserved' and not entry:
                        raise WorkflowError('本轮提货已提交但资料不完整，未重新领取。')
                    ticket = Ticket(str(path), number, code, preferred_hash, entry)
                    break
            if ticket is None:
                raise WorkflowError('本轮已占用的原提货码已从TXT移除，请恢复原行后继续。')
        else:
            ticket = store.select(path)
        if not CODE_RE.fullmatch(ticket.code):
            raise WorkflowError('本轮提货码格式无效，未领取。')
        ticket.reservation_round_id = round_id
        if before_reserve:
            before_reserve(ticket)
        if not saved or saved['code_hash'] != ticket.code_hash:
            write_json(root / 'pickup-claims' / (ticket.code_hash + '.json'),
                       {'version': 1, 'code_hash': ticket.code_hash, 'profile': profile,
                        'round_id': round_id, 'phase': 'reserved'})
        return ticket


def bind_mailbox(root, result, settings, *, gate=None, log=None):
    """Keep pickup-code identity separate from the delivered email identity."""
    from mailbox_source import _valid_email, _valid_url
    from mailbox_costs import record_cost, MailboxCostError
    root = Path(root)
    key = result.get('code_hash')
    profile, round_id = settings.get('profile'), settings.get('workflow_round_id')
    if (not isinstance(key, str) or not HASH.fullmatch(key) or result.get('status') != 'completed'
            or result.get('profile') != profile or not _valid_email(result.get('email'))
            or not _valid_url(result.get('pickup_url')) or not round_id):
        raise WorkflowError('提货结果与本轮窗口或邮箱绑定不一致，未开始注册。')
    source_id = settings.get('codes_source_id') if settings.get('execution') == 'guest' else None
    if not source_id:
        path = Path(os.path.expandvars(str(settings.get('codes_path', '')))).expanduser().absolute()
        source_id = hashlib.sha256(os.path.normcase(str(path)).encode()).hexdigest()
    if not isinstance(source_id, str) or not HASH.fullmatch(source_id):
        raise WorkflowError('提货结果缺少原TXT可信关联，未开始注册。')
    email_key = hashlib.sha256(result['email'].lower().encode()).hexdigest()
    value = {'version': 1, 'source_kind': 'pickup', 'code_hash': key, 'email_hash': email_key,
             'profile': profile, 'round_id': round_id, 'source_id': source_id,
             'email': result['email'], 'pickup_url': result['pickup_url']}
    path = root / 'pickup-mailbox-inputs' / (key + '.json')
    lock_options = {'gate': gate, 'on_wait': log} if gate is not None or log is not None else {}
    with account_file_lock(root/'mailbox-progress.lock', **lock_options):
        with account_file_lock(root / 'pickup-mailbox-inputs.lock', **lock_options):
            if path.exists():
                previous=read_binding(root,key)
                if any(previous.get(k)!=v for k,v in value.items()):
                    raise WorkflowError('此提货码的邮箱绑定属于其他轮次或发生变化，未覆盖原资料。')
                value['adopted']=previous['adopted']
            else:
                from mailbox_source import MailboxStore
                occupied=MailboxStore(root)._occupied(exclude_pickup_code_hash=key)
                value['adopted']=email_key not in occupied
                write_json(path, value)
    try: record_cost(root, email_key)
    except MailboxCostError:
        raise WorkflowError('已领取邮箱，但成本未保存；请保留本轮资料续办，不要重复提货。') from None
    return {**result, 'source_kind': 'pickup', 'mailbox_hash': email_key,
            'workflow_round_id': round_id, 'pickup_source_id': source_id,
            'mailbox_unavailable':not value['adopted']}


def read_binding(root, key):
    if not isinstance(key, str) or not HASH.fullmatch(key):
        raise WorkflowError('提货邮箱绑定标识无效。')
    from mailbox_source import _valid_email, _valid_url
    try:
        row = json.loads((Path(root) / 'pickup-mailbox-inputs' / (key + '.json')).read_text(encoding='utf-8-sig'))
        if (row.get('version') != 1 or type(row.get('version')) is not int or row.get('code_hash') != key or row.get('source_kind') != 'pickup'
                or not _identity(row.get('profile')) or not _identity(row.get('round_id'))
                or type(row.get('adopted',True)) is not bool
                or not isinstance(row.get('source_id'), str) or not HASH.fullmatch(row['source_id'])
                or not _valid_email(row.get('email')) or not _valid_url(row.get('pickup_url'))
                or hashlib.sha256(row['email'].lower().encode()).hexdigest() != row.get('email_hash')):
            raise ValueError('Invalid binding')
        return {**row,'adopted':row.get('adopted',True)}
    except (OSError, ValueError, TypeError, AttributeError):
        raise WorkflowError('原提货邮箱资料无法校验，已保留记录，未重复领取。') from None


def lifecycle(root, key, profile, round_id, phase=None):
    row = read_binding(root, key)
    if row['profile'] != profile or row['round_id'] != round_id or not row['adopted']:
        raise WorkflowError('提货邮箱生命周期与原轮次不一致。')
    path = Path(root) / 'pickup-mailbox-lifecycle' / (key + '.json')
    with account_file_lock(Path(root) / 'pickup-mailbox-inputs.lock'):
        saved = {'version': 1, 'code_hash': key, 'email_hash': row['email_hash'],
                 'profile': profile, 'round_id': round_id, 'phase': 'reserved'}
        if path.exists():
            try:
                previous = json.loads(path.read_text(encoding='utf-8-sig'))
                if (type(previous.get('version')) is not int or any(previous.get(k) != v for k, v in saved.items() if k != 'phase')
                        or previous.get('phase') not in ('reserved', 'otp_submitted', 'registered')):
                    raise ValueError('Invalid lifecycle')
                saved = previous
            except (OSError, ValueError, AttributeError):
                raise WorkflowError('提货邮箱验证码边界无法校验，未重复注册。') from None
        if phase:
            allowed = {'reserved': {'reserved', 'otp_submitted', 'registered'},
                       'otp_submitted': {'otp_submitted', 'registered'}, 'registered': {'registered'}}
            if phase not in allowed[saved['phase']]:
                raise WorkflowError('提货邮箱已提交验证码或确认注册，不回退原状态。')
            saved['phase'] = phase
            write_json(path, saved)
        return saved
