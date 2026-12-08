"""Persistent occupied-value hashes, independent of input TXT locations or line order."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re

from account_records import account_file_lock
from roxy_helper import WorkflowError


KINDS = frozenset(('pickup', 'username', 'password', 'mailbox'))
HASH_PATTERN = re.compile(r'[0-9a-fA-F]{64}')
RECORD_FIELDS = frozenset(('version', 'kind', 'value_hash'))


class UsageHistory:
    """A record means occupied/used; resuming its original task is handled by the caller.

    Records contain no original values, source filenames or line numbers. Hashes
    are canonical lowercase SHA256 hex, including when a caller supplies uppercase.
    Invalid records stop selection rather than allowing an uncertain value to be
    reused. Every operation validates the records for its requested kind.
    """

    def __init__(self, directory):
        self.root = Path(directory) / 'usage-history'

    @staticmethod
    def _kind(kind):
        if not isinstance(kind, str) or kind not in KINDS:
            raise WorkflowError('使用记录类型必须为 pickup、username、password 或 mailbox。')
        return kind

    @staticmethod
    def _hash(value_hash):
        if not isinstance(value_hash, str) or HASH_PATTERN.fullmatch(value_hash) is None:
            raise WorkflowError('使用记录必须使用完整的64位 SHA256 十六进制摘要。')
        return value_hash.lower()

    def _directory(self, kind):
        return self.root / self._kind(kind)

    @staticmethod
    def _invalid():
        return WorkflowError('持久使用记录损坏或不完整，已停止以避免重复使用；请保留 usage-history 目录后检查。')

    def _read_record(self, path, kind, value_hash):
        try:
            row = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, ValueError):
            raise self._invalid() from None
        if (not isinstance(row, dict) or set(row) != RECORD_FIELDS
                or type(row.get('version')) is not int or row['version'] != 1
                or row.get('kind') != kind or row.get('value_hash') != value_hash):
            raise self._invalid()

    def _read_hashes(self, directory, kind):
        if not directory.exists():
            return set()
        try:
            paths = sorted(directory.iterdir())
        except OSError:
            raise self._invalid() from None
        found = set()
        for path in paths:
            # Records are created directly with their final hash name. An empty,
            # truncated, renamed or unexpected entry therefore needs inspection.
            if (not path.is_file() or path.suffix != '.json'
                    or re.fullmatch(r'[0-9a-f]{64}', path.stem) is None):
                raise self._invalid()
            self._read_record(path, kind, path.stem)
            found.add(path.stem)
        return found

    def hashes(self, kind):
        """Return the validated occupied hashes for this kind across all prior runs."""
        directory = self._directory(kind)
        try:
            # This lock uses an OS named mutex and does not create a lock file.
            with account_file_lock(directory / 'usage-history.lock'):
                return self._read_hashes(directory, kind)
        except OSError:
            raise WorkflowError('无法读取持久使用记录，已停止以避免重复使用。') from None

    def contains(self, kind, value_hash):
        """Return whether a valid occupied record exists, failing closed on corruption."""
        kind = self._kind(kind)
        value_hash = self._hash(value_hash)
        return value_hash in self.hashes(kind)

    def remember(self, kind, value_hash):
        """Reserve a value permanently: True if newly recorded, False if already used.

        The existing record is never overwritten or removed. A failed write may
        leave an incomplete record, which deliberately blocks subsequent selection
        until it has been inspected instead of treating the value as unused.
        """
        kind = self._kind(kind)
        value_hash = self._hash(value_hash)
        directory = self._directory(kind)
        path = directory / (value_hash + '.json')
        try:
            with account_file_lock(directory / 'usage-history.lock'):
                if value_hash in self._read_hashes(directory, kind):
                    return False
                directory.mkdir(parents=True, exist_ok=True)
                try:
                    stream = path.open('x', encoding='utf-8', newline='\n')
                except FileExistsError:
                    # An independent writer using another alias of a shared path
                    # may race despite OS mutex naming. Never overwrite its entry.
                    self._read_record(path, kind, value_hash)
                    return False
                with stream:
                    row = {'version': 1, 'kind': kind, 'value_hash': value_hash}
                    stream.write(json.dumps(row, ensure_ascii=True, sort_keys=True,
                                            separators=(',', ':')) + '\n')
                    stream.flush()
                    os.fsync(stream.fileno())
                return True
        except OSError:
            raise WorkflowError('无法写入持久使用记录，已停止；已有记录已保留，避免重复使用。') from None
