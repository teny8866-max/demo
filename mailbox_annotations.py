"""Preserve user mailbox TXT bytes while appending the exact used suffix."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from account_records import account_file_lock
from pickup_annotations import (_decode, _ensure_unchanged, _read_snapshot,
                                PickupAnnotationError, MAX_BYTES)

MARKER = ':注册成功'
LEGACY_MARKER = ':已使用'
WORKBUDDY_FAILED_MARKER = '----workbuddy失败'
INVALID_MARKER = '----已被注册失效'
INVALID_MARKERS = (INVALID_MARKER, '----已注册失效', '----已被注册', '----已注册',
                   '----已被注册过', '----已注册过', '----失效', ':已被注册失效', ':已注册失效')
HASH_RE = re.compile(r'[0-9a-f]{64}')


class MailboxAnnotationError(RuntimeError):
    pass


def strip_invalid_marker(text):
    text = text.rstrip()
    for marker in INVALID_MARKERS:
        if text.endswith(marker):
            return text[:-len(marker)].rstrip(), True
    return text, False


def split_used_marker(text):
    """Return stripped row content and whether its exact trailing marker exists."""
    text = text.strip()
    text, invalid = strip_invalid_marker(text)
    failed = text.endswith(WORKBUDDY_FAILED_MARKER)
    if failed:
        text = text[:-len(WORKBUDDY_FAILED_MARKER)].rstrip()
    marker = MARKER if text.endswith(MARKER) else LEGACY_MARKER
    used = text.endswith(marker)
    if used:
        text = text[:-len(marker)].rstrip()
    return text, used or failed or invalid


def _hashes(values):
    if isinstance(values, str):
        values = [values]
    try:
        result = set(values)
    except TypeError:
        raise MailboxAnnotationError('邮箱标记需要完整邮箱摘要，未修改原 TXT。') from None
    if any(not isinstance(value, str) or HASH_RE.fullmatch(value) is None for value in result):
        raise MailboxAnnotationError('邮箱标记需要完整邮箱摘要，未修改原 TXT。')
    return result


def annotate_mailbox_file(path, hashes, *, require_match=True, workbuddy_failed=False, already_registered=False):
    """Mark every matching mailbox, preserving URL, spacing, BOM and newlines.

    Reports contain counts only. Unrelated malformed rows remain byte-identical.
    Runtime calls require a match; history backfill can accept absent old rows.
    """
    from mailbox_source import _valid_email, _valid_url
    wanted = _hashes(hashes)
    if not isinstance(path, (str, os.PathLike)) or not str(path).strip():
        raise MailboxAnnotationError('未选择邮箱 TXT，邮箱占用已保留，请恢复原文件后回写。')
    source = Path(os.path.expandvars(str(path))).expanduser()
    temporary = None
    try:
        source = source.resolve(strict=True)
        with account_file_lock(source):
            raw, original_stat = _read_snapshot(source)
            if not original_stat.st_mode & stat.S_IWRITE:
                raise MailboxAnnotationError('邮箱 TXT 为只读，邮箱占用已保留，请解除只读后回写。')
            text, encoding, bom = _decode(raw)
            lines = text.splitlines(keepends=True)
            matched = updated = 0
            matched_hashes = set()
            for index, line in enumerate(lines):
                content = line.rstrip('\r\n')
                ending = line[len(content):]
                original = content.rstrip()
                trailing = content[len(original):]
                bare, used = split_used_marker(content)
                original, invalid = strip_invalid_marker(original)
                failed = original.endswith(WORKBUDDY_FAILED_MARKER)
                if failed:
                    original = original[:-len(WORKBUDDY_FAILED_MARKER)]
                registered = original.endswith(MARKER)
                if original.endswith(LEGACY_MARKER):
                    original = original[:-len(LEGACY_MARKER)]
                legacy_used = False
                if '----已使用' in bare:
                    bare, suffix = bare.rsplit('----已使用', 1)
                    legacy_used = not suffix or suffix.startswith('----')
                values = bare.split('----', 1) if '----' in bare else bare.split(None, 1)
                if len(values) != 2:
                    continue
                email, url = (value.strip() for value in values)
                key = hashlib.sha256(email.lower().encode('utf-8')).hexdigest()
                if key not in wanted:
                    continue
                if not _valid_email(email) or not _valid_url(url) or legacy_used:
                    raise MailboxAnnotationError('待标记邮箱行格式无法安全回写，邮箱占用已保留，请核对原 TXT。')
                matched += 1
                matched_hashes.add(key)
                if invalid or already_registered:
                    annotated = original + (WORKBUDDY_FAILED_MARKER if failed else '') + INVALID_MARKER
                else:
                    annotated = original + ('' if registered else MARKER)
                    if failed or workbuddy_failed:
                        annotated += WORKBUDDY_FAILED_MARKER
                if annotated != content.rstrip():
                    lines[index] = annotated + trailing + ending
                    updated += 1
            if require_match and wanted - matched_hashes:
                raise MailboxAnnotationError('原邮箱 TXT 中缺少本轮邮箱行，邮箱占用已保留，请恢复原条目后回写。')
            report = {'status': 'updated' if updated else 'unchanged', 'matched_lines': matched,
                      'updated_lines': updated, 'matched_mailboxes': len(matched_hashes), 'encoding': encoding}
            if not updated:
                _ensure_unchanged(source, raw, original_stat)
                return report
            payload = bom + ''.join(lines).encode(encoding)
            if len(payload) > MAX_BYTES:
                raise MailboxAnnotationError('标注后邮箱 TXT 超过 32 MiB，邮箱占用已保留，未修改原文件。')
            temporary = source.with_name('.rm-' + secrets.token_hex(8) + '.tmp')
            with temporary.open('xb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, stat.S_IMODE(original_stat.st_mode))
            _ensure_unchanged(source, raw, original_stat)
            os.replace(temporary, source)
            temporary = None
            return report
    except MailboxAnnotationError:
        raise
    except (OSError, ValueError, UnicodeError, PickupAnnotationError):
        raise MailboxAnnotationError('邮箱 TXT 回写失败，邮箱占用及原文件已保留，请解除占用或恢复路径后重试。') from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def collect_registered_mailbox_hashes(data_root):
    """Only durable account-created or registered lifecycle facts qualify."""
    root = Path(data_root)
    directories = [root] + ([root / 'local'] if (root / 'local').is_dir() else [])
    for parent in list(directories):
        directories.extend(path for path in (parent / 'profiles').glob('*')
                           if path.is_dir() and HASH_RE.fullmatch(path.name))
    found = set()
    try:
        for directory in directories:
            for path in (directory / 'mailbox-lifecycle').glob('*.json'):
                from mailbox_source import lifecycle_record
                if lifecycle_record(directory, path.stem)['phase'] == 'registered':
                    found.add(path.stem)
            path = directory / 'github-progress.json'
            if path.exists():
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(value, dict) or not isinstance(value.get('accounts'), dict):
                    raise ValueError('Invalid signup journal')
                for key, entry in value['accounts'].items():
                    if HASH_RE.fullmatch(key) is None or not isinstance(entry, dict):
                        raise ValueError('Invalid account identity')
                    strong_confirmation = (entry.get('stage') in ('logged_in', 'repo_submitted', 'completed')
                                           or entry.get('workbuddy_gateway_confirmed') is True)
                    if entry.get('registration_confirmation') == 'pending_review' and not strong_confirmation:
                        # Older builds treated a generic /login redirect as
                        # verification success. Preserve its occupied identity,
                        # but do not turn that disputed timestamp into a public
                        # registration-success annotation.
                        continue
                    if (entry.get('account_created_at') or entry.get('stage') in
                            ('email_verified', 'logged_in', 'repo_submitted', 'completed')
                            or entry.get('workbuddy_gateway_confirmed') or entry.get('workbuddy_authorized')):
                        found.add(key)
        return found
    except (OSError, ValueError, TypeError, AttributeError):
        raise MailboxAnnotationError('注册成功记录无法完整读取，未标记原 TXT；请保留 data 后检查。') from None


def collect_otp_submitted_mailbox_hashes(data_root):
    """Legacy verification-submitted is uncertain, never reusable as pre-OTP."""
    root = Path(data_root)
    directories = [root] + ([root / 'local'] if (root / 'local').is_dir() else [])
    for parent in list(directories):
        directories.extend(path for path in (parent / 'profiles').glob('*')
                           if path.is_dir() and HASH_RE.fullmatch(path.name))
    found = set()
    try:
        for directory in directories:
            path = directory / 'github-progress.json'
            if path.exists():
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(value, dict) or not isinstance(value.get('accounts'), dict):
                    raise ValueError('Invalid signup journal')
                for key, entry in value['accounts'].items():
                    if HASH_RE.fullmatch(key) is None or not isinstance(entry, dict):
                        raise ValueError('Invalid account identity')
                    if (entry.get('stage') == 'verification_submitted' or entry.get('otp_submitted_at')
                            or entry.get('registration_confirmation') == 'pending_review'):
                        found.add(key)
        return found
    except (OSError, ValueError, TypeError, AttributeError):
        raise MailboxAnnotationError('旧验证码提交记录无法完整读取，未释放邮箱；请保留 data 后检查。') from None


def collect_workbuddy_failed_mailbox_hashes(data_root):
    """Confirmed WorkBuddy account failures, never generic page/network failures."""
    root = Path(data_root)
    registered = collect_registered_mailbox_hashes(root)
    directories = [root] + ([root / 'local'] if (root / 'local').is_dir() else [])
    for parent in list(directories):
        directories.extend(path for path in (parent / 'profiles').glob('*')
                           if path.is_dir() and HASH_RE.fullmatch(path.name))
    failed = set()
    try:
        for directory in directories:
            journal = directory / 'github-progress.json'
            if journal.exists():
                value = json.loads(journal.read_text(encoding='utf-8-sig'))
                if not isinstance(value, dict) or not isinstance(value.get('accounts'), dict):
                    raise ValueError('Invalid signup journal')
                for key, entry in value['accounts'].items():
                    if HASH_RE.fullmatch(key) is None or not isinstance(entry, dict):
                        raise ValueError('Invalid account identity')
                    if (entry.get('workbuddy_access_restricted') is True
                            or entry.get('workbuddy_authorization_failed') is True):
                        failed.add(key)
            for path in (directory / 'workbuddy-progress').glob('*.json'):
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                if (HASH_RE.fullmatch(path.stem) is None or not isinstance(value, dict)
                        or value.get('email_hash') != path.stem):
                    raise ValueError('Invalid WorkBuddy identity')
                if value.get('stage') == 'access_restricted' or value.get('authorization_failed') is True:
                    failed.add(path.stem)
        return failed & registered
    except (OSError, ValueError, TypeError, AttributeError):
        raise MailboxAnnotationError('WorkBuddy 失败事实无法完整读取，未标注原 TXT；请保留 data 后检查。') from None


def collect_used_mailbox_hashes(data_root, *, exclude_pickup_code_hash=None):
    """Read durable mailbox/account identities from main/local/profile records."""
    from roxy_helper import WorkflowError
    root = Path(data_root)
    directories = [root]
    if (root / 'local').is_dir():
        directories.append(root / 'local')
    for parent in list(directories):
        directories.extend(path for path in (parent / 'profiles').glob('*')
                           if path.is_dir() and HASH_RE.fullmatch(path.name))
    found = set()
    try:
        for directory in directories:
            for name, field in (('mailbox-progress.json', 'entries'), ('github-progress.json', 'accounts')):
                path = directory / name
                if not path.exists():
                    continue
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                entries = value.get(field) if isinstance(value, dict) else None
                if type(value.get('version')) is not int or value['version'] != 1 or not isinstance(entries, dict):
                    raise ValueError('Invalid business journal')
                for key, entry in entries.items():
                    if not HASH_RE.fullmatch(key) or not isinstance(entry, dict):
                        raise ValueError('Invalid business identity')
                    found.add(key)
            for path in (directory / 'mailbox-results').glob('*.json'):
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                from mailbox_source import _validate_result
                _validate_result(value, path.stem)
                found.add(path.stem)
            # Older pickup runs occupied an email before signup existed. These
            # email values are distinct from pickup-code hashes and remain used.
            from mailbox_source import _valid_email
            for path in (directory / 'pickup-results').glob('*.json'):
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(value, dict):
                    raise ValueError('Invalid pickup result')
                if exclude_pickup_code_hash and value.get('code_hash')==exclude_pickup_code_hash:
                    continue
                if value.get('status') == 'completed' and 'email' in value:
                    if not _valid_email(value['email']):
                        raise ValueError('Invalid occupied pickup email')
                    found.add(hashlib.sha256(value['email'].lower().encode('utf-8')).hexdigest())
            legacy_results = list((directory / 'github-results').glob('*.json'))
            if (directory / 'last-result.json').exists():
                legacy_results.append(directory / 'last-result.json')
            for path in legacy_results:
                value = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(value, dict):
                    raise ValueError('Invalid old account result')
                if value.get('email'):
                    if not _valid_email(value['email']):
                        raise ValueError('Invalid old account email')
                    found.add(hashlib.sha256(value['email'].lower().encode('utf-8')).hexdigest())
            folder = directory / 'usage-history' / 'mailbox'
            if folder.exists():
                from usage_history import UsageHistory
                found.update(UsageHistory(directory).hashes('mailbox'))
        released = set()
        for directory in directories:
            for path in (directory / 'mailbox-lifecycle').glob('*.json'):
                from mailbox_source import lifecycle_record
                if lifecycle_record(directory, path.stem)['phase'] == 'released':
                    released.add(path.stem)
        confirmed = collect_registered_mailbox_hashes(root)
        return (found - released) | confirmed
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, WorkflowError):
        raise MailboxAnnotationError('历史邮箱占用记录无法完整读取，未回写 TXT；请保留 data 后核对。') from None


def _mark_mailbox_state(settings, code_hash, log, gate=None, directory=None, *, phase='registered'):
    """Persist a phase-specific source mark and its independent durable receipt."""
    from roxy_helper import DATA, WorkflowError, write_json
    wanted = _hashes(code_hash)
    root = Path(directory if directory is not None else os.environ.get('ROXY_MAILBOX_DATA_DIR', str(DATA)))
    invalid = phase == 'already_registered'
    if invalid:
        from mailbox_invalid import invalid_record
        invalid_value = invalid_record(root,code_hash)
        if not invalid_value:
            raise WorkflowError('没有可信失效邮箱记录，未修改TXT。')
    elif code_hash not in collect_registered_mailbox_hashes(root):
        raise WorkflowError('尚未确认本邮箱注册成功，未标记 TXT；原占用资料保留。')
    failed = phase == 'workbuddy_failed'
    if failed and code_hash not in collect_workbuddy_failed_mailbox_hashes(root):
        raise WorkflowError('尚未确认本账号 WorkBuddy 注册或授权失败，未追加失败标注；原资料保留。')
    pending = root / ('mailbox-invalid-pending' if invalid else 'mailbox-workbuddy-failure-pending' if failed else 'mailbox-annotation-pending') / (code_hash + '.json')
    if gate:
        gate.check()
    source_key = 'codes' if invalid and invalid_value.get('source_kind')=='pickup' else 'emails'
    source_id = settings.get(source_key+'_source_id')
    remote = bool(source_id and settings.get('execution') == 'guest')
    if remote and (not isinstance(source_id, str) or HASH_RE.fullmatch(source_id) is None):
        raise WorkflowError('原邮箱 TXT 可信关联无效；邮箱占用已保留，请重新连接后继续。')
    local_receipt = None
    receipt_value = None
    if invalid:
        selected_id = source_id if remote else hashlib.sha256(os.path.normcase(os.path.abspath(
            os.path.expandvars(str(settings.get(source_key+'_path',''))))).encode('utf-8')).hexdigest()
        if selected_id != invalid_value['source_id']:
            raise WorkflowError('失效邮箱与所选原TXT不一致，已保留待回写状态。')
    if not remote:
        chosen = settings.get(source_key+'_path', '')
        if not isinstance(chosen, (str, os.PathLike)) or not str(chosen).strip():
            raise WorkflowError('未选择原邮箱 TXT，邮箱占用已保留；请恢复原路径或重新选择后继续。')
        original = Path(os.path.expandvars(str(chosen))).expanduser().absolute()
        source_id = hashlib.sha256(os.path.normcase(str(original)).encode('utf-8')).hexdigest()
        namespace = 'mailbox-invalid' if invalid else 'mailbox-workbuddy-failed' if failed else 'mailbox-registered'
        ident = hashlib.sha256((namespace + '\0' + source_id + '\0' + code_hash).encode()).hexdigest()
        local_receipt = root / 'mailbox-annotation-receipts' / (ident + '.json')
        receipt_value = {'version': 4 if invalid else 3 if failed else 2, 'phase': phase, 'id': ident, 'source_id': source_id,
                         'code_hash': code_hash, 'status': 'saved'}
        if local_receipt.exists():
            try:
                saved = json.loads(local_receipt.read_text(encoding='utf-8-sig'))
                if saved != receipt_value:
                    raise ValueError('Invalid mailbox source receipt')
            except (OSError, ValueError, TypeError):
                raise WorkflowError('原邮箱 TXT 已标记回执无法校验，邮箱占用已保留；请保留 data 后检查。') from None
            try:
                pending.unlink(missing_ok=True)
            except OSError:
                pass
            return {'status': 'saved', 'already_marked': True}
    try:
        write_json(pending, {'version': 1, 'phase': phase, 'code_hash': code_hash, 'status': 'pending',
                             'source_id': source_id if remote or invalid else None})
        remote_saved = False
        if remote:
            from vm_bridge import Bridge
            bridge = Bridge()
            def queued_status():
                return (bridge.queue_mailbox_annotation(code_hash, source_id, phase=phase) if failed or invalid
                        else bridge.queue_mailbox_annotation(code_hash, source_id))
            remote_saved = queued_status() == 'saved'
            if gate:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    gate.check()
                    if queued_status() == 'saved':
                        remote_saved = True
                        break
                    gate.wait(.15)
                else:
                    raise MailboxAnnotationError('等待宿主机邮箱 TXT 标记超时；占用和待回写请求已保留，请连接后续办。')
        else:
            if invalid:
                from mailbox_invalid import invalid_record,append_invalid_audit
                if invalid_value.get('source_kind')!='pickup':
                    annotate_mailbox_file(settings.get('emails_path',''),wanted,already_registered=True)
                append_invalid_audit(settings[source_key+'_path'],code_hash,invalid_value,data_root=root)
            elif failed:
                annotate_mailbox_file(settings.get('emails_path', ''), wanted, workbuddy_failed=True)
            else:
                annotate_mailbox_file(settings.get('emails_path', ''), wanted)
            write_json(local_receipt, receipt_value)
        if not remote or remote_saved:
            try:
                pending.unlink(missing_ok=True)
            except OSError:
                pass
        marker_text = INVALID_MARKER if invalid else MARKER + (WORKBUDDY_FAILED_MARKER if failed else '')
        if invalid and invalid_value.get('source_kind')=='pickup':
            log('失效提货邮箱已保存到宿主机记录TXT，提货码保持已使用。' if not remote or remote_saved else
                '失效提货邮箱已排队保存到宿主机记录TXT，永久停用记录保留。')
        else:
            log('已在所选原邮箱 TXT 对应条目后标记“' + marker_text + '”。' if not remote or remote_saved else
                '已排队回写宿主机原邮箱 TXT；邮箱占用和待写请求均已保留。')
    except MailboxAnnotationError as exc:
        raise WorkflowError(str(exc)) from None
    except (OSError, UnicodeError, ValueError):
        raise WorkflowError('邮箱 TXT 标记状态无法保存；邮箱占用已保留，请保留 data 后检查并继续原任务。') from None
    return {'status': 'saved' if not remote or remote_saved else 'queued'}


def mark_mailbox_registered(settings, code_hash, log, gate=None, directory=None):
    """Only confirmed registration can add the public source-TXT suffix."""
    return _mark_mailbox_state(settings, code_hash, log, gate, directory)


def mark_mailbox_workbuddy_failed(settings, code_hash, log, gate=None, directory=None):
    """Keep GitHub registration and append the user's exact WorkBuddy failure tag."""
    return _mark_mailbox_state(settings, code_hash, log, gate, directory, phase='workbuddy_failed')


def mark_mailbox_invalid(settings, code_hash, log, gate=None, directory=None):
    return _mark_mailbox_state(settings, code_hash, log, gate, directory, phase='already_registered')


def mark_mailbox_used(settings, code_hash, log, gate=None, directory=None):
    """Legacy callers cannot mark a reservation as a successful registration."""
    return mark_mailbox_registered(settings, code_hash, log, gate, directory)


def release_unregistered_mailbox(settings, code_hash, profile=None, round_id=None, *, directory=None):
    """Return only an exact pre-OTP reservation to the ordered pool."""
    from mailbox_source import MailboxStore, lifecycle_record, source_directory
    root = source_directory(directory)
    from mailbox_invalid import invalid_record
    from mailbox_invalid import disabled_record
    if invalid_record(root,code_hash) or disabled_record(root,code_hash):
        return {'status':'retained','phase':'already_registered_invalid'}
    profile = profile or settings.get('profile')
    round_id = round_id or settings.get('workflow_round_id')
    record = lifecycle_record(root, code_hash)
    if not record or record['phase'] != 'reserved':
        return {'status': 'retained', 'phase': record['phase'] if record else 'unverified'}
    if record['profile'] != profile or record['round_id'] != round_id:
        return {'status': 'retained', 'phase': 'other_owner'}
    value = MailboxStore(root).set_lifecycle(code_hash, profile, 'released', round_id=round_id)
    return {'status': 'released', 'phase': value['phase']}
