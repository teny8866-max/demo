"""Permanent per-mailbox purchase costs, independent of registration outcome.

Only normalized email SHA256 identities enter the ledger. Browsing an inventory
does not spend anything. Reservations and reliable historical business records
do; release, cancellation and retry never refund or duplicate their cost.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time
import uuid


UNIT_CENTS = 50
HASH_RE = re.compile(r'[0-9a-f]{64}')
_CACHE = {}
_CACHE_LOCK = threading.Lock()
_CACHE_SECONDS = 5.0
_FIELDS = frozenset(('version', 'email_hash', 'unit_cents'))


class MailboxCostError(RuntimeError):
    def __init__(self):
        super().__init__('邮箱成本记录无法完整核验，已有记录已保留，请保留 data 后检查。')


def cost_root(directory):
    """Collapse allocator local/profile paths onto their shared data root."""
    root = Path(directory).resolve()
    if root.parent.name == 'profiles' and HASH_RE.fullmatch(root.name):
        root = root.parent.parent
    if root.name == 'local':
        root = root.parent
    return root


def _hash(value):
    if not isinstance(value, str) or HASH_RE.fullmatch(value) is None:
        raise MailboxCostError()
    return value


def _read(path):
    try:
        if path.stat().st_size > 32 * 1024 * 1024:
            raise MailboxCostError()
        value = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(value, dict):
            raise MailboxCostError()
        return value
    except (OSError, ValueError, TypeError, UnicodeError):
        raise MailboxCostError() from None


def _entry(path):
    key = _hash(path.stem)
    value = _read(path)
    if (set(value) != _FIELDS or type(value.get('version')) is not int
            or value['version'] != 1 or value.get('email_hash') != key
            or type(value.get('unit_cents')) is not int or value['unit_cents'] != UNIT_CENTS):
        raise MailboxCostError()
    return key


def record_cost(directory, email_hash):
    """Durably charge a reserved email once; no raw mailbox or token is stored."""
    key = _hash(email_hash)
    root = cost_root(directory)
    folder = root / 'mailbox-costs'
    path = folder / (key + '.json')
    raw = (json.dumps({'version': 1, 'email_hash': key, 'unit_cents': UNIT_CENTS},
                      sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    temporary = None
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if path.exists():
            _entry(path)
            return False
        staging = folder / '.pending'
        staging.mkdir(exist_ok=True)
        temporary = staging / (uuid.uuid4().hex + '.tmp')
        with temporary.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            if os.name == 'nt':
                # Windows rename is atomic and fails if the destination exists.
                # It also works on HGFS, which need not support hard links.
                os.rename(temporary, path)
            else:
                os.link(temporary, path)
        except FileExistsError:
            _entry(path)
            return False
        with _CACHE_LOCK:
            _CACHE.pop(str(root), None)
        return True
    except OSError:
        raise MailboxCostError() from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def _directories(root):
    parents = [root]
    if (root / 'local').is_dir():
        parents.append(root / 'local')
    result = list(parents)
    for parent in parents:
        result.extend(path for path in (parent / 'profiles').glob('*')
                      if path.is_dir() and HASH_RE.fullmatch(path.name))
    return result


def _email_hash(email):
    # Legacy result emails were already validated by their mailbox/pickup reader.
    # Validate a minimal unambiguous address again without importing workflow code.
    if not isinstance(email, str):
        raise MailboxCostError()
    value = email.strip().lower()
    if (not 3 <= len(value) <= 254 or value.count('@') != 1
            or re.search(r'\s|[\x00-\x1f\x7f]', value)
            or not all(value.split('@')) or '.' not in value.split('@')[1]):
        raise MailboxCostError()
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _historical_hashes(root):
    """Read actual-use evidence, including failures/releases, never inventory TXT.

    GitHub journal keys and WorkBuddy email_hash are email identities by contract.
    A pickup result's code_hash is a pickup-code identity and is never charged.
    """
    found = set()
    for directory in _directories(root):
        for name, field in (('mailbox-progress.json', 'entries'), ('github-progress.json', 'accounts')):
            path = directory / name
            if not path.exists():
                continue
            value = _read(path)
            if (type(value.get('version')) is not int or value['version'] != 1
                    or not isinstance(value.get(field), dict)):
                raise MailboxCostError()
            for key, row in value[field].items():
                _hash(key)
                if not isinstance(row, dict) or not isinstance(row.get('profile'), str) or not row['profile']:
                    raise MailboxCostError()
                if field == 'entries':
                    if row.get('code_hash') != key or row.get('status') != 'completed':
                        raise MailboxCostError()
                elif not isinstance(row.get('stage'), str) or not row['stage']:
                    raise MailboxCostError()
                found.add(key)
        for path in (directory / 'mailbox-lifecycle').glob('*.json'):
            key, value = _hash(path.stem), _read(path)
            if (type(value.get('version')) is not int or value['version'] != 1
                    or value.get('code_hash') != key
                    or value.get('phase') not in ('reserved', 'otp_submitted', 'registered', 'released')
                    or not value.get('profile') or not value.get('round_id')):
                raise MailboxCostError()
            found.add(key)
        for path in (directory / 'mailbox-results').glob('*.json'):
            key, value = _hash(path.stem), _read(path)
            if (value.get('source_kind') != 'mailbox' or value.get('status') != 'completed'
                    or value.get('code_hash') != key or _email_hash(value.get('email')) != key
                    or type(value.get('reserved_ns')) is not int or value['reserved_ns'] <= 0):
                raise MailboxCostError()
            found.add(key)
        for folder in ('workbuddy-progress', 'workbuddy-results'):
            for path in (directory / folder).glob('*.json'):
                value = _read(path)
                # Only the explicit email identity qualifies. Never substitute
                # a generic result filename or an old pickup code_hash.
                key = value.get('email_hash')
                if key is not None:
                    _hash(key)
                    if not value.get('profile') or not value.get('username_hash') or not value.get('stage'):
                        raise MailboxCostError()
                    found.add(key)
        for folder in ('pickup-results', 'github-results'):
            for path in (directory / folder).glob('*.json'):
                value = _read(path)
                if value.get('email') and folder == 'pickup-results' and value.get('status') == 'completed':
                    found.add(_email_hash(value['email']))
                elif value.get('email') and folder == 'github-results' and value.get('source_kind') == 'mailbox':
                    key = _email_hash(value['email'])
                    if value.get('code_hash') != key or value.get('status') != 'completed':
                        continue
                    found.add(key)
        # Release archives survive replacement by a later reservation.
        for path in (directory / 'mailbox-released').glob('*.json'):
            value = _read(path).get('payload')
            if isinstance(value, dict) and value.get('source_kind') == 'mailbox':
                key = _email_hash(value.get('email'))
                if value.get('code_hash') != key or value.get('status') != 'completed':
                    raise MailboxCostError()
                found.add(key)
        for path in (directory / 'usage-history' / 'mailbox').glob('*.json'):
            key, value = _hash(path.stem), _read(path)
            if value.get('kind') != 'mailbox' or value.get('value_hash') != key:
                raise MailboxCostError()
            found.add(key)
    return found


def _ledger_folders(root):
    return (root / 'mailbox-costs', root / 'local' / 'mailbox-costs')


def _fingerprint(folders):
    result = []
    for folder in folders:
        try:
            stat = folder.stat()
            result.append((stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size))
        except FileNotFoundError:
            result.append(None)
    return tuple(result)


def summarize_costs(directory, backfill=True):
    """Return integer costs; UI calls False after its single startup backfill.

    False scans only small cost ledgers on directory changes (or every 5 seconds
    to cover delayed shared-folder metadata); it never rescans business history.
    """
    root = cost_root(directory)
    try:
        if backfill:
            for key in _historical_hashes(root):
                record_cost(root, key)
        folders = _ledger_folders(root)
        fingerprint = _fingerprint(folders)
        now = time.monotonic()
        with _CACHE_LOCK:
            cached = _CACHE.get(str(root))
        if cached and cached[0] == fingerprint and now - cached[1] < _CACHE_SECONDS:
            count = cached[2]
        else:
            keys = set()
            for folder in folders:
                for path in folder.glob('*'):
                    if path.name == '.pending' and path.is_dir():
                        continue
                    if not path.is_file() or path.suffix != '.json':
                        raise MailboxCostError()
                    keys.add(_entry(path))
            count = len(keys)
            with _CACHE_LOCK:
                _CACHE[str(root)] = (fingerprint, now, count)
        return {'mailbox_count': count, 'count': count, 'unit_cents': UNIT_CENTS,
                'total_cents': count * UNIT_CENTS}
    except OSError:
        raise MailboxCostError() from None
