"""Add or update the user's used-code suffix without exporting original codes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import secrets
import stat

from account_records import account_file_lock


MARKER = '----已使用----'
PENDING_ACCOUNT = '待关联'
HASH_RE = re.compile(r'[0-9a-fA-F]{64}')
ACCOUNT_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?')
MAX_BYTES = 32 * 1024 * 1024


class PickupAnnotationError(RuntimeError):
    """A file annotation failed while preserving the original source file."""


def _account(value):
    if (not isinstance(value, str) or not value or value != value.strip()
            or (value != PENDING_ACCOUNT and (not ACCOUNT_RE.fullmatch(value) or '--' in value))):
        raise PickupAnnotationError('对应账号必须为有效的 GitHub 用户名或“待关联”，未修改提货码 TXT。')
    return value


def _split_annotation(line):
    if not isinstance(line, str) or any(character in line for character in '\r\n\x00'):
        raise PickupAnnotationError('提货码 TXT 行内容无法安全识别，未修改原文件。')
    if MARKER not in line:
        if '----已使用' in line:
            raise PickupAnnotationError('提货码 TXT 的已使用标注不完整，请保留原文件并核对。')
        return line, None
    prefix, suffix = line.split(MARKER, 1)
    return prefix, _account(suffix.strip())


def parse_pickup_line(line):
    """Internal parser: return the original code and an optional used annotation.

    The caller must keep the first return value out of public reports/logs.
    An incomplete marker fails closed instead of becoming a new redeemable code.
    """
    prefix, account = _split_annotation(line)
    return prefix.strip(), account


def _decode(raw):
    if raw.startswith(b'\xff\xfe'):
        encoding, bom = 'utf-16-le', b'\xff\xfe'
    elif raw.startswith(b'\xfe\xff'):
        encoding, bom = 'utf-16-be', b'\xfe\xff'
    elif raw.startswith(b'\xef\xbb\xbf'):
        encoding, bom = 'utf-8', b'\xef\xbb\xbf'
    else:
        bom = b''
        try:
            text = raw.decode('utf-8')
            if '\x00' in text:
                raise UnicodeError('unexpected NUL')
            return text, 'utf-8', bom
        except UnicodeError:
            encoding = 'gb18030'
    try:
        text = raw[len(bom):].decode(encoding)
        if '\x00' in text:
            raise UnicodeError('unexpected NUL')
        if bom + text.encode(encoding) != raw:
            raise UnicodeError('non-roundtrip encoding')
        return text, encoding, bom
    except UnicodeError:
        raise PickupAnnotationError('提货码 TXT 编码无法识别，未修改原文件，请另存为 UTF-8 后继续回写。') from None


def _stamp(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _read_snapshot(path):
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise PickupAnnotationError('提货码路径不是普通 TXT 文件，未修改。')
    if before.st_size > MAX_BYTES:
        raise PickupAnnotationError('提货码 TXT 超过 32 MiB，未修改。')
    raw = path.read_bytes()
    after = path.stat()
    if _stamp(before) != _stamp(after) or len(raw) != after.st_size:
        raise PickupAnnotationError('提货码 TXT 正在被其他程序修改，未覆盖；请稍后继续回写。')
    return raw, after


def _ensure_unchanged(path, raw, original_stat):
    current, current_stat = _read_snapshot(path)
    if _stamp(current_stat) != _stamp(original_stat) or current != raw:
        raise PickupAnnotationError('提货码 TXT 在回写前发生变化，未覆盖；请稍后继续回写。')


def annotate_pickup_file(path, code_hash, account):
    """Mark every matching SHA256 code line, atomically and without returning it.

    Existing pending/username labels can be updated for the same code. A later
    pending-only notification never overwrites an already associated username.
    Each unchanged line retains its bytes, BOM, whitespace and line terminator.
    Cooperative writers use a named mutex; external changes are detected again
    immediately before the same-directory atomic replacement.
    """
    if not isinstance(code_hash, str) or HASH_RE.fullmatch(code_hash) is None:
        raise PickupAnnotationError('提货码标识必须为完整 SHA256 摘要，未修改 TXT。')
    code_hash = code_hash.lower()
    account = _account(account)
    if not isinstance(path, (str, os.PathLike)) or not str(path).strip():
        raise PickupAnnotationError('未指定提货码 TXT 路径，无法回写已使用标注。')
    source = Path(os.path.expandvars(str(path))).expanduser()
    temporary = None
    try:
        source = source.resolve(strict=True)
        with account_file_lock(source):
            raw, original_stat = _read_snapshot(source)
            if not original_stat.st_mode & stat.S_IWRITE:
                raise PickupAnnotationError('提货码 TXT 为只读，未修改；请解除只读后继续回写。')
            text, encoding, bom = _decode(raw)
            matched = updated = 0
            lines = text.splitlines(keepends=True)
            for index, line in enumerate(lines):
                content = line.rstrip('\r\n')
                ending = line[len(content):]
                # Invalid unrelated lines remain untouched; the requested line
                # is located only by its original code's full SHA256 digest.
                prefix = content.split(MARKER, 1)[0]
                if hashlib.sha256(prefix.strip().encode('utf-8')).hexdigest() != code_hash:
                    continue
                prefix, existing = _split_annotation(content)
                matched += 1
                desired = existing if account == PENDING_ACCOUNT and existing not in (None, PENDING_ACCOUNT) else account
                if existing == desired:
                    continue
                lines[index] = prefix + MARKER + desired + ending
                updated += 1
            if not matched:
                raise PickupAnnotationError('原提货码 TXT 中未找到本轮码的匹配行，未修改文件；请恢复该行后继续回写。')
            report = {'status': 'updated' if updated else 'unchanged', 'matched_lines': matched,
                      'updated_lines': updated, 'account': account, 'encoding': encoding}
            if not updated:
                _ensure_unchanged(source, raw, original_stat)
                return report
            payload = bom + ''.join(lines).encode(encoding)
            if len(payload) > MAX_BYTES:
                raise PickupAnnotationError('标注后提货码 TXT 将超过 32 MiB，未修改；请先拆分文件后继续回写。')
            temporary = source.with_name(source.name + '.roxy-' + secrets.token_hex(8) + '.tmp')
            with temporary.open('xb') as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.chmod(temporary, stat.S_IMODE(original_stat.st_mode))
            _ensure_unchanged(source, raw, original_stat)
            os.replace(temporary, source)
            temporary = None
            return report
    except PickupAnnotationError:
        raise
    except (OSError, ValueError, UnicodeError):
        raise PickupAnnotationError('提货码 TXT 回写失败，文件可能被占用、只读或已移动；原文件未被截断，请解除占用后重试。') from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
