"""Windows user-scoped DPAPI storage for manually corrected form credentials."""
from __future__ import annotations
import ctypes as C
from ctypes import wintypes as W
import json
from pathlib import Path


class Blob(C.Structure):
    _fields_ = [('size', W.DWORD), ('data', C.POINTER(C.c_ubyte))]


def transform(raw, decrypt=False):
    crypt = C.WinDLL('crypt32', use_last_error=True)
    kernel = C.WinDLL('kernel32', use_last_error=True)
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    function.argtypes = [C.POINTER(Blob), W.LPCWSTR if not decrypt else C.c_void_p,
                         C.c_void_p, C.c_void_p, C.c_void_p, W.DWORD, C.POINTER(Blob)]
    function.restype = W.BOOL
    kernel.LocalFree.argtypes = [C.c_void_p]
    kernel.LocalFree.restype = C.c_void_p
    buffer = (C.c_ubyte * len(raw)).from_buffer_copy(raw)
    source, target = Blob(len(raw), buffer), Blob()
    if not function(C.byref(source), None, None, None, None, 1, C.byref(target)):
        raise RuntimeError('无法读取当前 Windows 用户保存的凭据，请在原虚拟机用户下继续。')
    try:
        return C.string_at(target.data, target.size)
    finally:
        kernel.LocalFree(target.data)


def save_secret(directory, key, username, password):
    path = Path(directory) / 'github-secrets' / (key + '.bin')
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps({'username': username, 'password': password}, ensure_ascii=False).encode('utf-8')
    path.write_bytes(transform(raw))
    return str(path.relative_to(directory))


def load_secret(directory, relative):
    root = Path(directory).resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise ValueError('凭据文件路径不属于程序 data。')
    return json.loads(transform(path.read_bytes(), decrypt=True).decode('utf-8'))
