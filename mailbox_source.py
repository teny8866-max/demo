"""Read user-provided mailbox/URL pairs and bind each mailbox to one resumable run.

This module never contacts a mail service and never rewrites the user's TXT.
The compatible ``code_hash`` field identifies the normalized email address,
not a pickup code. Result files are the write-ahead occupation records: once a
result exists, another new run cannot adopt that mailbox, even if a later
journal or history write failed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from account_records import account_file_lock
from browser_pickup import digest, read_lines
from roxy_helper import DATA, WorkflowError, write_json
from usage_history import UsageHistory
from mailbox_costs import MailboxCostError, record_cost


HASH_RE = re.compile(r'[0-9a-f]{64}')
EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")


@dataclass
class MailboxTicket:
    path: str = field(repr=False)
    line: int
    email: str = field(repr=False)
    pickup_url: str = field(repr=False)
    code_hash: str = ''
    used: bool = False
    pending: dict | None = field(default=None, repr=False)
    invalid: bool = False


def _valid_email(email):
    if (not isinstance(email, str) or len(email) > 254 or not EMAIL_RE.fullmatch(email)
            or len(email.split('@')[0]) > 64):
        return False
    local, domain = email.split('@')
    return (not local.startswith('.') and not local.endswith('.') and '..' not in local
            and '.' in domain and all(label and len(label) <= 63
                                     and not label.startswith('-') and not label.endswith('-')
                                     for label in domain.split('.')))


def _valid_url(url):
    if not isinstance(url, str) or not url or len(url) > 32768 or re.search(r'\s|[\x00-\x1f\x7f]', url):
        return False
    try:
        parsed = urlsplit(url)
        return (parsed.scheme == 'https' and bool(parsed.hostname) and not parsed.fragment and parsed.username is None
                and parsed.password is None and (parsed.port is None or 1 <= parsed.port <= 65535))
    except ValueError:
        return False


def read_mailboxes(path):
    """Validate a TXT without consuming rows; preserve physical line numbering.

    Preferred format is ``email----https://mail-service/path``. A single tab or
    whitespace-separated pair is accepted as well. Existing
    ``----已使用----account`` suffixes are read as used, but never generated.
    """
    if not isinstance(path, (str, os.PathLike)) or not str(path).strip():
        raise WorkflowError('请先选择“邮箱 TXT”文件。')
    try:
        rows = read_lines(path)
    except WorkflowError:
        # The generic reader may include a token-bearing filename in its error.
        raise WorkflowError('邮箱 TXT 无法读取，请确认文件存在、编码有效且大小不超过 32 MiB。') from None
    except OSError:
        raise WorkflowError('邮箱 TXT 无法读取，请确认文件存在且有读取权限。') from None
    if not rows:
        raise WorkflowError('邮箱 TXT 是空文件；请按“邮箱----HTTPS接码URL”每行填写一组。')
    result = []
    for number, original in rows:
        if original.lstrip().startswith('#'):
            continue
        from mailbox_annotations import split_used_marker, strip_invalid_marker
        _, invalid = strip_invalid_marker(original.strip())
        text, used = split_used_marker(original)
        if '----已使用' in text:
            text, marker = text.rsplit('----已使用', 1)
            if marker and not marker.startswith('----'):
                raise WorkflowError(f'邮箱 TXT 第 {number} 行的已使用标注无法识别。')
            used = True
        values = text.split('----', 1) if '----' in text else text.split(None, 1)
        if len(values) != 2:
            raise WorkflowError(f'邮箱 TXT 第 {number} 行格式不正确，请使用“邮箱----HTTPS接码URL”。')
        email, url = (value.strip() for value in values)
        if not _valid_email(email):
            raise WorkflowError(f'邮箱 TXT 第 {number} 行的邮箱格式不正确。')
        if not _valid_url(url):
            raise WorkflowError(f'邮箱 TXT 第 {number} 行的接码 URL 无效，请使用完整 HTTPS 地址。')
        result.append(MailboxTicket(str(path), number, email, url, digest(email.lower()), used, invalid=invalid))
    if not result:
        raise WorkflowError('邮箱 TXT 中没有邮箱行；请在说明注释之外填写邮箱和 HTTPS 接码 URL。')
    return result


def _invalid():
    return WorkflowError('邮箱使用进度损坏或不完整，已停止以避免重复使用；请保留 data 目录后检查。')


def _validate_result(value, key):
    if (not isinstance(value, dict) or value.get('version') != 1 or type(value.get('version')) is not int
            or value.get('source_kind') != 'mailbox' or value.get('status') != 'completed'
            or value.get('code_hash') != key or not HASH_RE.fullmatch(key)
            or not _valid_email(value.get('email')) or digest(value['email'].lower()) != key
            or not _valid_url(value.get('pickup_url'))
            or not isinstance(value.get('profile'), str) or not value['profile']
            or type(value.get('reserved_ns')) is not int or value['reserved_ns'] <= 0
            or type(value.get('source_line')) is not int or value['source_line'] <= 0):
        raise _invalid()
    return value


def _results(directory):
    folder = Path(directory) / 'mailbox-results'
    values = {}
    try:
        for path in folder.glob('*.json'):
            if not HASH_RE.fullmatch(path.stem):
                raise _invalid()
            values[path.stem] = _validate_result(json.loads(path.read_text(encoding='utf-8-sig')), path.stem)
    except (OSError, ValueError, TypeError):
        raise _invalid() from None
    return values


def lifecycle_record(directory, code_hash):
    path = Path(directory) / 'mailbox-lifecycle' / (code_hash + '.json')
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))
        if (not isinstance(value, dict) or type(value.get('version')) is not int or value['version'] != 1 or value.get('code_hash') != code_hash
                or value.get('phase') not in ('reserved', 'otp_submitted', 'registered', 'released')
                or not isinstance(value.get('profile'), str) or not value['profile']
                or not isinstance(value.get('round_id'), str) or not value['round_id']):
            raise ValueError('Invalid lifecycle')
        return value
    except (OSError, ValueError, TypeError):
        raise _invalid() from None


def active_results(directory):
    return {key: value for key, value in _results(directory).items()
            if (lifecycle_record(directory, key) or {}).get('phase') != 'released'}


def source_directory(directory=None):
    """Return the shared allocator root, separate from per-profile workflow DATA."""
    if directory is not None:
        return Path(directory)
    return Path(os.environ.get('ROXY_MAILBOX_DATA_DIR') or DATA)


def latest_mailbox(profile, directory=None, code_hash=None, round_id=None):
    """Recover only a durably reserved mailbox, independent of the input TXT."""
    if code_hash is not None and (not isinstance(code_hash, str) or not HASH_RE.fullmatch(code_hash)):
        raise WorkflowError('续办邮箱的记录标识无效，请保留 data 目录后核对。')
    directory = source_directory(directory)
    with account_file_lock(directory / 'mailbox-progress.lock'):
        matches = [value for key, value in _results(directory).items()
                   if value['profile'] == profile and (code_hash is None or key == code_hash)
                   and (round_id is None or (lifecycle_record(directory, key) or {}).get(
                       'round_id', value.get('reservation_round_id')) == round_id)]
        if not matches:
            raise WorkflowError('没有找到该窗口已绑定的邮箱和接码 URL，请先开始新一轮或选择原任务。')
        chosen = max(matches, key=lambda value: value['reserved_ns'])
        from mailbox_invalid import invalid_record
        if invalid_record(directory, chosen['code_hash']):
            raise WorkflowError('该邮箱已被注册失效，永久停用，不再续用。')
        from mailbox_invalid import assert_mailbox_enabled
        assert_mailbox_enabled(directory, chosen['code_hash'])
        return dict(chosen)


class MailboxStore:
    """Ordered new selection, exclusive occupation, and exact explicit resume."""
    def __init__(self, directory=None):
        self.directory = source_directory(directory)
        self.journal_path = self.directory / 'mailbox-progress.json'
        self.history = UsageHistory(self.directory)
        self.value = self._read_journal()

    def _read_journal(self):
        if not self.journal_path.exists():
            return {'version': 1, 'entries': {}}
        try:
            value = json.loads(self.journal_path.read_text(encoding='utf-8-sig'))
            if (not isinstance(value, dict) or type(value.get('version')) is not int or value['version'] != 1
                    or not isinstance(value.get('entries'), dict)):
                raise ValueError('bad schema')
            for key, row in value['entries'].items():
                if (not HASH_RE.fullmatch(key) or not isinstance(row, dict) or row.get('code_hash') != key
                        or row.get('status') != 'completed' or not isinstance(row.get('profile'), str)
                        or not row['profile']):
                    raise ValueError('bad entry')
            return value
        except (OSError, ValueError, TypeError):
            raise _invalid() from None

    def _old_account_hashes(self, exclude_pickup_code_hash=None):
        from mailbox_annotations import collect_used_mailbox_hashes, MailboxAnnotationError
        try:
            return (collect_used_mailbox_hashes(self.directory,exclude_pickup_code_hash=exclude_pickup_code_hash)
                    if exclude_pickup_code_hash else collect_used_mailbox_hashes(self.directory))
        except MailboxAnnotationError:
            raise WorkflowError('已有 GitHub 或邮箱使用记录无法读取，已停止以避免重复注册；请保留 data 目录。') from None

    def _occupied(self, rows=(), *, exclude_pickup_code_hash=None):
        from mailbox_annotations import collect_registered_mailbox_hashes, MailboxAnnotationError
        try:
            confirmed = collect_registered_mailbox_hashes(self.directory)
        except MailboxAnnotationError:
            raise WorkflowError('已有 GitHub 注册记录无法完整核对，已停止以避免重复使用邮箱。') from None
        existing = _results(self.directory)
        from pickup_source import delivered_email_hashes
        pickup_held = delivered_email_hashes(self.directory,exclude_code_hash=exclude_pickup_code_hash)
        released = {key for key in existing
                    if (lifecycle_record(self.directory, key) or {}).get('phase') == 'released'} - confirmed - pickup_held
        occupied = (self.history.hashes('mailbox') | set(self.value['entries'])
                    | set(existing) | self._old_account_hashes(exclude_pickup_code_hash) | confirmed) - released
        occupied.update(pickup_held)
        occupied.update(row.code_hash for row in rows if row.used)
        from mailbox_invalid import invalid_hashes
        occupied.update(invalid_hashes(self.directory))
        from mailbox_invalid import disabled_hashes
        occupied.update(disabled_hashes(self.directory))
        return occupied

    def ensure_owned(self, code_hash, profile, round_id):
        """Reoccupy only the same released round, preserving later OTP stages."""
        with account_file_lock(self.directory / 'mailbox-progress.lock'):
            from mailbox_invalid import assert_mailbox_enabled
            assert_mailbox_enabled(self.directory, code_hash)
            from mailbox_invalid import invalid_record
            if invalid_record(self.directory, code_hash):
                raise WorkflowError('该邮箱已被注册失效，永久停用，不再续用。')
            record = lifecycle_record(self.directory, code_hash)
            if record and (record['profile'] != profile or record['round_id'] != round_id):
                raise WorkflowError('此邮箱已被其他窗口或轮次接管，未替换原任务邮箱。')
            return self.set_lifecycle(code_hash, profile,
                         record['phase'] if record and record['phase'] != 'released' else 'reserved', round_id=round_id)

    def set_lifecycle(self, code_hash, profile, phase, round_id=None):
        """Durable OTP write-ahead; registered/uncertain OTP can never be released."""
        if (not isinstance(code_hash, str) or HASH_RE.fullmatch(code_hash) is None
                or phase not in ('reserved', 'otp_submitted', 'registered', 'released')
                or not isinstance(round_id, str) or not round_id or not isinstance(profile, str) or not profile):
            raise WorkflowError('邮箱生命周期缺少准确窗口或轮次，未更改占用。')
        with account_file_lock(self.directory / 'mailbox-progress.lock'):
            from mailbox_invalid import assert_mailbox_enabled
            assert_mailbox_enabled(self.directory, code_hash)
            from mailbox_invalid import invalid_record
            if invalid_record(self.directory, code_hash):
                raise WorkflowError('该邮箱已被注册失效，永久停用，不改变生命周期。')
            results = _results(self.directory)
            saved = results.get(code_hash)
            previous = lifecycle_record(self.directory, code_hash)
            if not saved or saved['profile'] != profile:
                raise WorkflowError('没有本窗口精确绑定的邮箱资料，未修改邮箱占用。')
            if saved.get('reservation_round_id') and saved['reservation_round_id'] != round_id:
                raise WorkflowError('本邮箱资料属于其他轮次，未改变当前占用。')
            if previous and (previous['profile'] != profile or previous['round_id'] != round_id):
                raise WorkflowError('邮箱已经被其他轮次接管，请核对原任务；未使用其他邮箱。')
            current = previous['phase'] if previous else 'reserved'
            if previous is None and phase == 'reserved':
                from mailbox_annotations import collect_registered_mailbox_hashes, collect_otp_submitted_mailbox_hashes
                if code_hash in collect_registered_mailbox_hashes(self.directory):
                    phase = 'registered'
                elif code_hash in collect_otp_submitted_mailbox_hashes(self.directory):
                    phase = 'otp_submitted'
            allowed = {'reserved': {'reserved', 'otp_submitted', 'registered', 'released'},
                       'otp_submitted': {'otp_submitted', 'registered'},
                       'registered': {'registered'}, 'released': {'released', 'reserved'}}
            if phase not in allowed[current] or phase == 'released' and previous is None:
                raise WorkflowError('邮箱已提交验证码、确认注册或缺少可靠轮次，不得自动释放或回退。')
            stamp = datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
            record = {'version': 1, 'code_hash': code_hash, 'profile': profile,
                      'round_id': round_id, 'phase': phase, 'updated_at': stamp}
            path = self.directory / 'mailbox-lifecycle' / (code_hash + '.json')
            if phase == 'released' and current != 'released':
                from mailbox_annotations import collect_registered_mailbox_hashes
                if code_hash in collect_registered_mailbox_hashes(self.directory):
                    raise WorkflowError('已有注册成功记录，邮箱永久已用，未释放。')
                audit = {'version': 1, 'lifecycle': record, 'payload': saved}
                write_json(self.directory / 'mailbox-released' / (code_hash + '-' + str(time.time_ns()) + '.json'), audit)
            # The lifecycle is authoritative; write it before removing secondary
            # history/index occupation so crashes cannot lose OTP protection.
            write_json(path, record)
            self.value = self._read_journal()
            if phase == 'released':
                self.value['entries'].pop(code_hash, None)
                usage = self.history.root / 'mailbox' / (code_hash + '.json')
                usage.unlink(missing_ok=True)
            else:
                self.history.remember('mailbox', code_hash)
                self.value['entries'][code_hash] = {'status': 'completed', 'code_hash': code_hash,
                        'profile': profile, 'source_line': saved['source_line'], 'completed_at': stamp}
            write_json(self.journal_path, self.value)
            return record

    def select(self, path='', resume_current=False, profile=None, code_hash=None):
        if path:
            from mailbox_invalid import sync_source_disabled
            sync_source_disabled({'emails_path': path, 'profile': profile or 'source',
                                  'source_mode': 'mailbox'}, self.directory)
        if resume_current:
            if not isinstance(profile, str) or not profile:
                raise WorkflowError('继续邮箱任务时必须指定原浏览器窗口。')
            value = latest_mailbox(profile, self.directory, code_hash)
            return MailboxTicket(str(path), value['source_line'], value['email'], value['pickup_url'],
                                 value['code_hash'], True, value)
        if code_hash is not None and (not isinstance(code_hash, str) or not HASH_RE.fullmatch(code_hash)):
            raise WorkflowError('人工验证前置记录的邮箱标识无效，未选择其他邮箱。')
        rows = read_mailboxes(path)
        with account_file_lock(self.directory / 'mailbox-progress.lock'):
            self.value = self._read_journal()
            occupied = self._occupied(rows)
            if code_hash is not None:
                if code_hash in occupied:
                    raise WorkflowError('前置记录绑定的邮箱已使用或被占用，请显式继续原任务。')
                for row in rows:
                    if row.code_hash == code_hash:
                        return row
                raise WorkflowError('前置记录绑定的邮箱已从 TXT 移除，请恢复原条目后继续；未选择其他邮箱。')
            for row in rows:
                if row.code_hash not in occupied:
                    return row
        raise WorkflowError('邮箱 TXT 中没有未使用的邮箱；已使用或已占用的条目已自动跳过。')

    def reserve(self, ticket, profile, round_id=None):
        if (not isinstance(ticket, MailboxTicket) or not _valid_email(ticket.email)
                or digest(ticket.email.lower()) != ticket.code_hash or not _valid_url(ticket.pickup_url)
                or not isinstance(profile, str) or not profile or re.search(r'[\x00-\x1f\x7f]', profile)
                or round_id is not None and (not isinstance(round_id, str) or not round_id)):
            raise WorkflowError('本轮邮箱、接码 URL 或窗口绑定无效，未占用其他邮箱。')
        with account_file_lock(self.directory / 'mailbox-progress.lock'):
            from mailbox_invalid import assert_mailbox_enabled
            assert_mailbox_enabled(self.directory, ticket.code_hash)
            from mailbox_invalid import invalid_record
            if invalid_record(self.directory,ticket.code_hash):
                raise WorkflowError('该邮箱已标记已被注册失效，永久跳过，不再领取或续用。')
            self.value = self._read_journal()
            existing = _results(self.directory)
            if ticket.pending is not None:
                saved = existing.get(ticket.code_hash)
                if (not saved or saved['profile'] != profile
                        or saved['email'].lower() != ticket.email.lower() or saved['pickup_url'] != ticket.pickup_url):
                    raise WorkflowError('续办邮箱与原任务不一致，未占用其他邮箱。')
                if round_id is not None:
                    self.ensure_owned(ticket.code_hash, profile, round_id)
                try:
                    record_cost(self.directory, ticket.code_hash)
                except MailboxCostError:
                    raise WorkflowError('邮箱已绑定，但成本记录未保存；请保留 data 后从原任务继续，不要新领邮箱。') from None
                return dict(saved)
            released = (lifecycle_record(self.directory, ticket.code_hash) or {}).get('phase') == 'released'
            if ticket.used or ticket.code_hash in self._occupied():
                raise WorkflowError('该邮箱已使用或被另一轮占用，请显式继续原任务。')
            stamp = datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
            value = {'version': 1, 'status': 'completed', 'phase': 'mailbox', 'source_kind': 'mailbox',
                     'source': 'mailbox_txt', 'profile': profile, 'email': ticket.email,
                     'pickup_url': ticket.pickup_url, 'code_hash': ticket.code_hash,
                     'source_line': ticket.line, 'source_id': digest(os.path.normcase(os.path.abspath(ticket.path))),
                     'reserved_ns': time.time_ns(), 'completed_at': stamp,
                     'actions': ['读取邮箱 TXT 并绑定本轮邮箱及接码 URL']}
            if round_id is not None:
                value['reservation_round_id'] = round_id
            folder = self.directory / 'mailbox-results'
            folder.mkdir(parents=True, exist_ok=True)
            result_path = folder / (ticket.code_hash + '.json')
            value['result_file'] = str(result_path)
            try:
                # A direct exclusive create is deliberate: an incomplete record
                # blocks reuse, and no other process can replace the owner.
                if released:
                    archive = self.directory / 'mailbox-released' / (ticket.code_hash + '-' + str(time.time_ns()) + '.json')
                    write_json(archive, {'version': 1, 'payload': existing[ticket.code_hash],
                                        'lifecycle': lifecycle_record(self.directory, ticket.code_hash)})
                    lifecycle_path = self.directory / 'mailbox-lifecycle' / (ticket.code_hash + '.json')
                    if round_id is not None:
                        # Persist the successor owner inside this allocator lock
                        # before replacing released payload. An older round can
                        # never reclaim a crash between allocation and handoff.
                        write_json(lifecycle_path, {'version': 1, 'code_hash': ticket.code_hash,
                                   'profile': profile, 'round_id': round_id, 'phase': 'reserved', 'updated_at': stamp})
                    else:
                        lifecycle_path.unlink()
                    write_json(result_path, value)
                else:
                    with result_path.open('x', encoding='utf-8', newline='\n') as stream:
                        stream.write(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
                        stream.flush()
                        os.fsync(stream.fileno())
                if round_id is not None and not released:
                    write_json(self.directory / 'mailbox-lifecycle' / (ticket.code_hash + '.json'),
                               {'version': 1, 'code_hash': ticket.code_hash, 'profile': profile,
                                'round_id': round_id, 'phase': 'reserved', 'updated_at': stamp})
            except FileExistsError:
                raise WorkflowError('该邮箱刚被另一轮占用，请显式继续原任务。') from None
            except OSError:
                raise WorkflowError('邮箱绑定记录未完整保存，已停止；请保留 data 目录后检查，避免重复使用。') from None
            ticket.pending = dict(value)
            # Charge after durable actual allocation, before secondary indexes.
            # Failure/release cannot refund it; same-email resume is idempotent.
            try:
                record_cost(self.directory, ticket.code_hash)
            except MailboxCostError:
                raise WorkflowError('邮箱已绑定，但成本记录未保存；请保留 data 后从原任务继续，不要新领邮箱。') from None
            # If either secondary write fails, the immutable full result still
            # provides exact recovery and remains visible to every new select.
            self.history.remember('mailbox', ticket.code_hash)
            self.value['entries'][ticket.code_hash] = {
                'status': 'completed', 'code_hash': ticket.code_hash, 'profile': profile,
                'source_line': ticket.line, 'completed_at': stamp,
                'result_file': str(result_path.relative_to(self.directory))}
            try:
                write_json(self.journal_path, self.value)
            except OSError:
                raise WorkflowError('邮箱已绑定并保留，但进度索引未保存；请从当前 GitHub 步骤继续，不要新开一轮。') from None
            return dict(value)

    def reserve_next(self, path, profile, preferred_hash=None, before_reserve=None, round_id=None):
        """Atomically allocate an available row after human verification finishes.

        Multiple browser workers may have observed the same read-only candidate
        before verification. A different profile occupying that candidate is
        therefore expected: choose the next unused TXT row under the same mutex
        as the reservation. A same-profile exact reservation is a continuation,
        and can be recovered even if its source row has since disappeared.

        The short ``before_reserve(ticket)`` callback persists the browser's
        updated preparation hash while still holding the allocator lock. If it
        fails, no new mailbox is consumed. A missing, unreserved preferred row
        fails instead of silently replacing an explicitly saved preparation.
        """
        if (not isinstance(profile, str) or not profile or re.search(r'[\x00-\x1f\x7f]', profile)
                or preferred_hash is not None and (not isinstance(preferred_hash, str)
                                                  or not HASH_RE.fullmatch(preferred_hash))
                or before_reserve is not None and not callable(before_reserve)
                or round_id is not None and (not isinstance(round_id, str) or not round_id)):
            raise WorkflowError('本轮邮箱分配或窗口绑定参数无效，未占用其他邮箱。')
        from mailbox_invalid import sync_source_disabled, disabled_record
        sync_source_disabled({'emails_path': path, 'profile': profile,
                              'source_mode': 'mailbox', 'workflow_round_id': round_id}, self.directory)
        with account_file_lock(self.directory / 'mailbox-progress.lock'):
            self.value = self._read_journal()
            existing = active_results(self.directory)
            from mailbox_invalid import invalid_record
            saved = existing.get(preferred_hash)
            owner = lifecycle_record(self.directory, preferred_hash) if preferred_hash else None
            if (saved and saved['profile'] == profile and
                    (round_id is None or owner and owner['round_id'] == round_id)
                    and not invalid_record(self.directory, preferred_hash)
                    and not disabled_record(self.directory, preferred_hash)):
                ticket = MailboxTicket(str(path), saved['source_line'], saved['email'], saved['pickup_url'],
                                       saved['code_hash'], True, saved)
            else:
                rows = read_mailboxes(path)
                occupied = self._occupied(rows)
                ticket = next((row for row in rows if row.code_hash not in occupied), None)
                if ticket is None:
                    raise WorkflowError('邮箱 TXT 中没有未使用的邮箱；已使用或已占用的条目已自动跳过。')
            if before_reserve is not None:
                before_reserve(ticket)
            # Windows named mutexes are reentrant for the owning thread. Keep
            # the outer lock across selection, preparation persistence, and the
            # existing strict writer so no second worker can take this row.
            return self.reserve(ticket, profile, round_id=round_id)


def preflight(settings, store, log):
    """Read the next unused mailbox without occupying it or making HTTP calls."""
    ticket = store.select(settings.get('emails_path') or settings.get('mailbox_path', ''))
    log(f'本轮将读取邮箱 TXT 第 {ticket.line} 行；人工验证完成后才绑定，不在日志显示邮箱或接码 URL。')
    return ticket
