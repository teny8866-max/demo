"""VMware shared-folder setup and optional console bootstrap, invoked only by the user."""
from __future__ import annotations
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import re
import subprocess
import time


def command(args, timeout=20):
    result = subprocess.run(args, capture_output=True, timeout=timeout,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError('VMware 未完成共享目录配置，请确认所选虚拟机正在运行并已安装 VMware Tools。')
    return result


def prepare_share(settings, directory):
    vmrun, vmx = Path(settings['vmrun_path']), Path(settings['vmx_path'])
    share = settings.get('share_name', 'NexWorkflow392')
    if not vmrun.is_file() or not vmx.is_file():
        raise RuntimeError('请先选择本机 vmrun.exe 和目标虚拟机的 .vmx 文件。')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,50}', share):
        raise RuntimeError('共享名称仅支持英文字母、数字、连字符和下划线。')
    command([str(vmrun), 'enableSharedFolders', str(vmx), 'runtime'])
    result = subprocess.run([str(vmrun), 'addSharedFolder', str(vmx), share, str(directory)],
                            capture_output=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW)
    # Existing task-owned share names are updated to this installation directory.
    command([str(vmrun), 'setSharedFolderState', str(vmx), share, str(directory), 'writable'])
    return share


def bootstrap_console(settings, cancel_event=None):
    from roxy_helper import user32, windows, window_text, process_path
    vmx = Path(settings['vmx_path'])
    raw = vmx.read_bytes()
    try:
        config = raw.decode('utf-8-sig')
    except UnicodeError:
        config = raw.decode('gb18030')
    match = re.search(r'^displayName\s*=\s*"([^"]+)"', config, re.M)
    name = match[1] if match else vmx.stem
    candidates = [h for h in windows() if user32.IsWindowVisible(h)
                  and Path(process_path(h)).name.lower() == 'vmware.exe'
                  and 'VMware Workstation' in window_text(h)
                  and window_text(h).startswith(name)]
    if len(candidates) != 1:
        raise RuntimeError('请在 VMware 中选中目标虚拟机标签页后，再点击连接。也可在虚拟机手动运行 Start-GuestAgent.cmd。')
    hwnd = candidates[0]
    user32.SetForegroundWindow.argtypes = [W.HWND]
    user32.SetForegroundWindow.restype = W.BOOL
    user32.ShowWindow.argtypes = [W.HWND, C.c_int]
    user32.GetForegroundWindow.restype = W.HWND
    user32.keybd_event.argtypes = [W.BYTE, W.BYTE, W.DWORD, C.c_size_t]
    user32.VkKeyScanW.argtypes = [W.WCHAR]
    user32.VkKeyScanW.restype = C.c_short
    user32.MapVirtualKeyW.argtypes = [W.UINT,W.UINT]
    user32.MapVirtualKeyW.restype = W.UINT
    user32.ShowWindow(hwnd, 9)
    user32.SetForegroundWindow(hwnd)
    time.sleep(.2)
    if user32.GetForegroundWindow() != hwnd:
        raise RuntimeError('无法将 VMware 置为活动窗口，未发送启动按键；请手动运行虚拟机执行端。')

    def key(vk, up=False):
        flags=(2 if up else 0)|(1 if vk in (0x5b,0x5c) else 0)
        user32.keybd_event(vk,user32.MapVirtualKeyW(vk,0),flags,0)

    def tap(vk):
        key(vk)
        time.sleep(.025)
        key(vk, True)

    def chord(mod, vk):
        key(mod)
        tap(vk)
        key(mod, True)

    chord(0x11, 0x47)  # VMware: grab keyboard input in the selected guest.
    time.sleep(.2)
    chord(0x5b, 0x52)
    time.sleep(1)
    chord(0x11, 0x41)
    share = settings.get('share_name', 'NexWorkflow392')
    text = f'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "\\\\vmware-host\\Shared Folders\\{share}\\Start-GuestAgent.ps1"'
    for char in text:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError('已取消执行端启动，未提交启动命令。')
        value = user32.VkKeyScanW(char)
        if value == -1:
            raise RuntimeError('执行端启动命令含无法输入的字符，请手动启动执行端。')
        shift = bool(value & 0x100)
        if shift:
            key(0x10)
        tap(value & 0xff)
        if shift:
            key(0x10, True)
        time.sleep(.035)
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError('已取消执行端启动。')
    tap(0x0d)
