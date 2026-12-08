"""Generate account credentials and append the user's requested account records."""
from __future__ import annotations

import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import secrets
import string
import hashlib
import stat
import time
from contextlib import contextmanager


AUTHORIZED_MARKER = '----已成功授权'
AUTHORIZATION_FAILED_MARKER = '----授权失败----邮箱停用'
ACCOUNT_STATUS_SUFFIXES = ('', AUTHORIZED_MARKER, AUTHORIZATION_FAILED_MARKER,
                           AUTHORIZED_MARKER + AUTHORIZATION_FAILED_MARKER)


def _decode_account_text(raw):
    if raw.startswith(b'\xff\xfe'):
        return raw[2:].decode('utf-16-le'), 'utf-16-le', b'\xff\xfe'
    if raw.startswith(b'\xfe\xff'):
        return raw[2:].decode('utf-16-be'), 'utf-16-be', b'\xfe\xff'
    if raw.startswith(b'\xef\xbb\xbf'):
        return raw[3:].decode('utf-8'), 'utf-8', b'\xef\xbb\xbf'
    try:
        return raw.decode('utf-8'), 'utf-8', b'\xef\xbb\xbf' if not raw else b''
    except UnicodeDecodeError:
        return raw.decode('gb18030'), 'gb18030', b''


def generate_credentials():
    tail = [secrets.choice(string.ascii_lowercase) for _ in range(5)]
    tail.extend(secrets.choice(string.digits) for _ in range(4))
    secrets.SystemRandom().shuffle(tail)
    username = secrets.choice(string.ascii_lowercase) + ''.join(tail)

    categories = (string.ascii_lowercase, string.ascii_uppercase, string.digits, '!@#$%&*?')
    password = [secrets.choice(category) for category in categories]
    alphabet = ''.join(categories)
    password.extend(secrets.choice(alphabet) for _ in range(16))
    secrets.SystemRandom().shuffle(password)
    return username, ''.join(password)


def desktop_account_file():
    shell = C.WinDLL('shell32', use_last_error=True)
    function = shell.SHGetFolderPathW
    function.argtypes = (W.HWND, C.c_int, W.HANDLE, W.DWORD, W.LPWSTR)
    function.restype = C.c_long
    buffer = C.create_unicode_buffer(32768)
    if function(None, 0x10, None, 0, buffer) < 0 or not buffer.value:
        raise RuntimeError('无法定位当前 Windows 用户的桌面文件夹。')
    return Path(buffer.value) / 'github账号.txt'


class RecordLockTimeout(OSError):
    """A busy internal record is distinct from a locked account TXT."""


@contextmanager
def account_file_lock(path, *, timeout=300, gate=None, on_wait=None):
    resources = {
        'mailbox-progress.lock': '共享邮箱记录',
        'pickup-mailbox-inputs.lock': '提货邮箱绑定',
        'pickup-allocation.lock': '提货分配记录',
        'usage-history.lock': '历史使用记录',
    }
    resource = resources.get(Path(path).name, '共享记录' if Path(path).suffix == '.lock' else '文档记录')
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.argtypes = (C.c_void_p, W.BOOL, W.LPCWSTR)
    kernel.CreateMutexW.restype = W.HANDLE
    kernel.WaitForSingleObject.argtypes = (W.HANDLE, W.DWORD)
    kernel.ReleaseMutex.argtypes = (W.HANDLE,)
    kernel.CloseHandle.argtypes = (W.HANDLE,)
    identity = hashlib.sha256(os.path.normcase(str(Path(path).resolve())).encode('utf-8')).hexdigest()
    handle = kernel.CreateMutexW(None, False, 'Local\\RoxyAccountFile_' + identity)
    if not handle:
        raise OSError('无法锁定账号记录文件。')
    acquired = False
    try:
        started = time.monotonic()
        next_notice = started + 2
        while not acquired:
            if gate is not None:
                gate.check()
            result = kernel.WaitForSingleObject(handle, 100)
            if result in (0, 128):
                acquired = True
                break
            if result != 258:
                raise OSError(resource + '锁异常，原记录已保留。')
            now = time.monotonic()
            if now - started >= timeout:
                raise RecordLockTimeout(resource + '锁排队等待超时；原领取和账号记录已保留，可继续原任务。')
            if on_wait is not None and now >= next_notice:
                try:
                    on_wait(resource + f'锁正在排队（{int(now-started)}秒）；保留本轮资料，未重新领取。')
                except OSError:
                    pass
                next_notice = now + 10
        if gate is not None:
            gate.check()
        yield
    finally:
        if acquired:
            kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)


def append_account_record(path, username, password, email, created_at, authorized=False):
    """Append the account once or update its existing line after OAuth succeeds."""
    values = (username, password, email, created_at)
    if any(not isinstance(value, str) or not value or '\r' in value or '\n' in value
           for value in values):
        raise ValueError('账号记录包含空值或换行，请核对本轮资料。')
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    row = '----'.join(values)
    marker = '----已成功授权'
    with account_file_lock(path):
        raw = path.read_bytes() if path.is_file() else b''
        text, encoding, bom = _decode_account_text(raw)
        record_prefix = '----'.join((username, password, email)) + '----'
        lines = text.splitlines(keepends=True)
        for index, line in enumerate(lines):
            content = line.rstrip('\r\n')
            if not content.startswith(record_prefix):
                continue
            suffix = content[len(record_prefix):]
            status = suffix[19:]
            if len(suffix) < 19 or status not in ACCOUNT_STATUS_SUFFIXES:
                continue
            # Export replay must never erase a failure or silently reactivate a
            # user-excluded account, even if a stale request says authorized.
            if AUTHORIZATION_FAILED_MARKER in status or not authorized or status == marker:
                return False
            ending = line[len(content):]
            lines[index] = content + marker + ending
            updated = ''.join(lines)
            break
        else:
            separator = '' if not text or text.endswith(('\n', '\r')) else '\r\n'
            updated = text + separator + row + (marker if authorized else '') + '\r\n'
        payload = bom + updated.encode(encoding)
        temporary = path.with_name(path.name + '.' + secrets.token_hex(6) + '.tmp')
        try:
            with temporary.open('xb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            return True
        finally:
            temporary.unlink(missing_ok=True)


def mark_account_authorization_failed(path, username, password, email, created_at):
    """Mark one existing exact account row; never create an unknown account.

    A previous authorization-success tag is retained as history when present.
    Ordinary exports cannot remove this failure or the mailbox exclusion.
    The caller must explicitly reconcile any future authorization recovery.
    """
    values = (username, password, email, created_at)
    if any(not isinstance(value, str) or not value or any(c in value for c in '\r\n\0')
           or '----' in value for value in values):
        raise ValueError('账号标注参数无效，未修改账号文档。')
    source = Path(path)
    temporary = None
    try:
        source = source.resolve(strict=True)
        with account_file_lock(source):
            metadata = source.stat()
            if not metadata.st_mode & stat.S_IWRITE:
                raise RuntimeError('账号文档为只读，未修改授权失败标注。')
            raw = source.read_bytes()
            text, encoding, bom = _decode_account_text(raw)
            row = '----'.join(values)
            lines = text.splitlines(keepends=True)
            matches = []
            for index, line in enumerate(lines):
                content = line.rstrip('\r\n')
                if content == row or content.startswith(row + '----'):
                    matches.append((index, content, line[len(content):], content[len(row):]))
            if len(matches) != 1:
                raise ValueError('未找到唯一匹配的已有账号记录，未修改账号文档。')
            index, content, ending, suffix = matches[0]
            if suffix not in ACCOUNT_STATUS_SUFFIXES:
                raise ValueError('已有账号状态后缀无法安全识别，未修改账号文档。')
            if AUTHORIZATION_FAILED_MARKER in suffix:
                return {'status': 'unchanged', 'line': index + 1, 'authorization_failed': True,
                        'mailbox_excluded': True}
            lines[index] = content + AUTHORIZATION_FAILED_MARKER + ending
            payload = bom + ''.join(lines).encode(encoding)
            temporary = source.with_name('.ra-' + secrets.token_hex(8) + '.tmp')
            with temporary.open('xb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, metadata.st_mode)
            if source.read_bytes() != raw:
                raise ValueError('账号文档在标注前发生变化，未覆盖外部修改。')
            os.replace(temporary, source)
            temporary = None
            return {'status': 'updated', 'line': index + 1, 'authorization_failed': True,
                    'mailbox_excluded': True}
    except (OSError, UnicodeError):
        raise RuntimeError('账号授权失败标注未完成，请保留原文档并检查文件访问。') from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
