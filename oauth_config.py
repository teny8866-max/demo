"""Store the external authorization API key for the current Windows user."""
import os
from pathlib import Path

from secret_store import transform


def save_oauth_key(directory, key):
    key = key.strip()
    if not key.startswith('sk-ext-') or len(key) < 16 or any(character.isspace() for character in key):
        raise ValueError('请填写有效的专用外部账号接口 Key。')
    path = Path(directory) / 'workbuddy-api-key.bin'
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.new')
    try:
        temporary.write_bytes(transform(key.encode('utf-8')))
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load_oauth_key(directory):
    path = Path(directory) / 'workbuddy-api-key.bin'
    try:
        key = transform(path.read_bytes(), decrypt=True).decode('utf-8') if path.is_file() else os.environ.get('WB_EXTERNAL_API_KEY', '')
    except (OSError, RuntimeError, UnicodeError):
        raise RuntimeError('请在当前 Windows 用户下重新保存 WorkBuddy 外部账号接口 Key。') from None
    if not key:
        raise RuntimeError('请在 OAuth 设置中保存专用外部账号接口 Key。')
    return key
