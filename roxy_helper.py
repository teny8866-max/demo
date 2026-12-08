"""RoxyBrowser single-run cache helper. Python + offline OCR + HWND messages."""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import queue
import re
import sys
import tempfile
import threading
import time
import traceback
import unicodedata
from dataclasses import dataclass
from contextlib import contextmanager

BASE = Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent
DATA = Path(os.environ.get('ROXY_DATA_DIR', str(BASE / 'data'))).resolve()
DATA.mkdir(parents=True, exist_ok=True)
os.environ['TEMP'] = str(DATA)
os.environ['TMP'] = str(DATA)
os.environ['PYTHONPYCACHEPREFIX'] = str(DATA / 'pycache')
user32 = C.WinDLL('user32', use_last_error=True)
gdi32 = C.WinDLL('gdi32', use_last_error=True)
kernel32 = C.WinDLL('kernel32', use_last_error=True)
try:
    user32.SetProcessDpiAwarenessContext(C.c_void_p(-4))
except (AttributeError, OSError):
    user32.SetProcessDPIAware()

ENUMPROC = C.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)
user32.EnumWindows.argtypes = [ENUMPROC, W.LPARAM]
user32.EnumChildWindows.argtypes = [W.HWND, ENUMPROC, W.LPARAM]
user32.GetWindowRect.argtypes = [W.HWND, C.POINTER(W.RECT)]
user32.GetClientRect.argtypes = [W.HWND, C.POINTER(W.RECT)]
user32.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, C.c_int]
user32.GetClassNameW.argtypes = [W.HWND, W.LPWSTR, C.c_int]
user32.GetWindowThreadProcessId.argtypes = [W.HWND, C.POINTER(W.DWORD)]
user32.GetWindowThreadProcessId.restype = W.DWORD
user32.IsWindow.argtypes = [W.HWND]
user32.IsWindowVisible.argtypes = [W.HWND]
user32.IsIconic.argtypes = [W.HWND]
user32.ScreenToClient.argtypes = [W.HWND, C.POINTER(W.POINT)]
user32.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
user32.PostMessageW.restype = W.BOOL
user32.GetWindowDC.argtypes = [W.HWND]
user32.GetWindowDC.restype = W.HDC
user32.ReleaseDC.argtypes = [W.HWND, W.HDC]
user32.PrintWindow.argtypes = [W.HWND, W.HDC, W.UINT]
user32.PrintWindow.restype = W.BOOL
user32.RegisterHotKey.argtypes = [W.HWND, C.c_int, W.UINT, W.UINT]
user32.UnregisterHotKey.argtypes = [W.HWND, C.c_int]
gdi32.CreateCompatibleDC.argtypes = [W.HDC]
gdi32.CreateCompatibleDC.restype = W.HDC
gdi32.CreateCompatibleBitmap.argtypes = [W.HDC, C.c_int, C.c_int]
gdi32.CreateCompatibleBitmap.restype = W.HBITMAP
gdi32.SelectObject.argtypes = [W.HDC, W.HGDIOBJ]
gdi32.SelectObject.restype = W.HGDIOBJ
gdi32.DeleteObject.argtypes = [W.HGDIOBJ]
gdi32.DeleteDC.argtypes = [W.HDC]
gdi32.GetDIBits.argtypes = [W.HDC, W.HBITMAP, W.UINT, W.UINT, W.LPVOID, W.LPVOID, W.UINT]
kernel32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
kernel32.OpenProcess.restype = W.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)]
kernel32.CloseHandle.argtypes = [W.HANDLE]
kernel32.CreateMutexW.argtypes = [W.LPVOID, W.BOOL, W.LPCWSTR]
kernel32.CreateMutexW.restype = W.HANDLE


class Cancelled(Exception):
    pass


class WorkflowError(Exception):
    pass


class AccessRestricted(WorkflowError):
    def __init__(self):
        super().__init__('GitHub 暂时限制当前设备或网络访问，已暂停并保留本轮邮箱、接码 URL 和注册资料。访问恢复后可从对应 GitHub 步骤继续。')


class Gate:
    def __init__(self):
        self.event = threading.Event()
        self.lock = threading.RLock()

    def stop(self):
        with self.lock:
            self.event.set()

    def check(self):
        if self.event.is_set():
            raise Cancelled('已停止；未继续发送后续操作。')

    def wait(self, seconds):
        if self.event.wait(seconds):
            self.check()

    def step(self, name):
        self.check()
        progress = getattr(self, 'progress', None)
        if progress:
            progress.enter(name)


def norm(text):
    text = unicodedata.normalize('NFKC', text).lower()
    return re.sub(r'\s+', '', text).translate(str.maketrans({'−': '-', '—': '-', '‐': '-', '–': '-'}))


@contextmanager
def cache_operation_lock(gate):
    """Roxy's shared manager dialogs must be operated by one worker at a time."""
    kernel32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
    kernel32.WaitForSingleObject.restype = W.DWORD
    kernel32.ReleaseMutex.argtypes = [W.HANDLE]
    handle = kernel32.CreateMutexW(None, False, 'Local\\CodexRoxyManagerOperations')
    if not handle:
        raise WorkflowError('无法取得 Roxy 主界面操作锁，未操作其他窗口。')
    acquired = False
    try:
        while True:
            gate.check()
            state = kernel32.WaitForSingleObject(handle, 100)
            if state in (0, 0x80):
                acquired = True
                break
            if state != 0x102:
                raise WorkflowError('Roxy 主界面操作锁异常，已停止当前窗口。')
        gate.check()
        yield
    finally:
        if acquired:
            kernel32.ReleaseMutex(handle)
        kernel32.CloseHandle(handle)


@dataclass
class TextBox:
    text: str
    score: float
    left: float
    top: float
    right: float
    bottom: float

    @property
    def center(self):
        return (round((self.left + self.right) / 2), round((self.top + self.bottom) / 2))


def find_text(rows, text, *, exact=False, min_score=.65):
    target = norm(text)
    matches = [r for r in rows if r.score >= min_score and
               (norm(r.text) == target if exact else target in norm(r.text))]
    return sorted(matches, key=lambda r: (len(norm(r.text)) - len(target), -r.score))


def window_text(hwnd, class_name=False):
    buf = C.create_unicode_buffer(1024)
    (user32.GetClassNameW if class_name else user32.GetWindowTextW)(hwnd, buf, len(buf))
    return buf.value


def windows(parent=None):
    found = []
    @ENUMPROC
    def callback(hwnd, _):
        found.append(int(hwnd))
        return True
    if parent:
        user32.EnumChildWindows(parent, callback, 0)
    else:
        user32.EnumWindows(callback, 0)
    return found


def process_path(hwnd):
    pid = W.DWORD()
    user32.GetWindowThreadProcessId(hwnd, C.byref(pid))
    handle = kernel32.OpenProcess(0x1000, False, pid.value)
    if not handle:
        return ''
    try:
        buf = C.create_unicode_buffer(32768)
        size = W.DWORD(len(buf))
        return buf.value if kernel32.QueryFullProcessImageNameW(handle, 0, buf, C.byref(size)) else ''
    finally:
        kernel32.CloseHandle(handle)


class BITMAPINFOHEADER(C.Structure):
    _fields_ = [('biSize', W.DWORD), ('biWidth', W.LONG), ('biHeight', W.LONG),
                ('biPlanes', W.WORD), ('biBitCount', W.WORD), ('biCompression', W.DWORD),
                ('biSizeImage', W.DWORD), ('biXPelsPerMeter', W.LONG), ('biYPelsPerMeter', W.LONG),
                ('biClrUsed', W.DWORD), ('biClrImportant', W.DWORD)]


class NativeWindow:
    min_capture_width = 700
    min_capture_height = 400
    """Read pixels and send client messages to this Roxy HWND only."""
    def __init__(self, gate, log):
        self.gate, self.log = gate, log
        found = [h for h in windows() if user32.IsWindowVisible(h) and
                 window_text(h).startswith('RoxyBrowser v')]
        if len(found) != 1:
            raise WorkflowError('请保留一个 RoxyBrowser 主窗口，并进入“窗口管理”。')
        self.hwnd = found[0]
        children = [h for h in windows(self.hwnd) if window_text(h, True) == 'Chrome_RenderWidgetHostHWND']
        if len(children) != 1:
            raise WorkflowError('没有找到唯一的 Roxy 渲染窗口句柄，已停止。')
        self.render = children[0]
        self.pid = W.DWORD()
        user32.GetWindowThreadProcessId(self.hwnd, C.byref(self.pid))
        self.log(f'已绑定 Roxy HWND={self.hwnd}，渲染 HWND={self.render}；使用窗口消息操作。')
        if user32.IsIconic(self.hwnd):
            raise WorkflowError('Roxy 主窗口已最小化，请恢复窗口后再开始。')
        self.last_rect = None

    def rect(self):
        self.gate.check()
        if not user32.IsWindow(self.hwnd) or not user32.IsWindow(self.render):
            raise WorkflowError('Roxy 窗口句柄已失效，请重新开始。')
        pid = W.DWORD()
        user32.GetWindowThreadProcessId(self.hwnd, C.byref(pid))
        if pid.value != self.pid.value or user32.IsIconic(self.hwnd):
            raise WorkflowError('Roxy 窗口状态已改变，已停止。')
        r = W.RECT()
        if not user32.GetWindowRect(self.hwnd, C.byref(r)):
            raise WorkflowError('无法读取 Roxy 窗口位置。')
        return (r.left, r.top, r.right, r.bottom)

    def capture(self):
        from PIL import Image, ImageStat
        r = self.rect()
        width, height = r[2] - r[0], r[3] - r[1]
        if width < self.min_capture_width or height < self.min_capture_height or width * height > 40_000_000:
            raise WorkflowError('Roxy 窗口尺寸不适合识别，请恢复正常大小。')
        src = user32.GetWindowDC(self.hwnd)
        mem = gdi32.CreateCompatibleDC(src)
        bitmap = gdi32.CreateCompatibleBitmap(src, width, height)
        old = gdi32.SelectObject(mem, bitmap)
        try:
            if not user32.PrintWindow(self.hwnd, mem, 2):
                raise WorkflowError('Roxy 句柄截图失败。')
            # GetDIBits requires the bitmap not to be selected into a device context.
            gdi32.SelectObject(mem, old)
            header = BITMAPINFOHEADER(C.sizeof(BITMAPINFOHEADER), width, -height, 1, 32, 0,
                                      width * height * 4, 0, 0, 0, 0)
            pixels = C.create_string_buffer(width * height * 4)
            if not gdi32.GetDIBits(mem, bitmap, 0, height, pixels, C.byref(header), 0):
                raise WorkflowError('无法读取 Roxy 截图像素。')
            image = Image.frombytes('RGB', (width, height), pixels.raw, 'raw', 'BGRX')
        finally:
            gdi32.SelectObject(mem, old)
            gdi32.DeleteObject(bitmap)
            gdi32.DeleteDC(mem)
            user32.ReleaseDC(self.hwnd, src)
        self.gate.check()
        if max(ImageStat.Stat(image.resize((64, 48))).stddev) < 3:
            raise WorkflowError('Roxy 返回空白截图，已停止。')
        self.last_rect = r
        return image

    def point_message(self, x, y, click=True):
        with self.gate.lock:
            self.gate.check()
            r = self.rect()
            if self.last_rect != r:
                raise WorkflowError('识别后 Roxy 窗口发生移动或缩放，已停止以避免误点。')
            if not (0 <= x < r[2] - r[0] and 0 <= y < r[3] - r[1]):
                raise WorkflowError('目标点超出 Roxy 窗口。')
            pt = W.POINT(r[0] + round(x), r[1] + round(y))
            if not user32.ScreenToClient(self.render, C.byref(pt)):
                raise WorkflowError('窗口坐标转换失败。')
            cr = W.RECT()
            user32.GetClientRect(self.render, C.byref(cr))
            if not (0 <= pt.x < cr.right and 0 <= pt.y < cr.bottom):
                raise WorkflowError('目标点超出 Roxy 渲染区域。')
            lp = (pt.x & 0xffff) | ((pt.y & 0xffff) << 16)
            if not user32.PostMessageW(self.render, 0x200, 0, lp):
                raise WorkflowError('无法向 Roxy 发送鼠标移动消息。')
            if click:
                if not user32.PostMessageW(self.render, 0x201, 1, lp):
                    raise WorkflowError('无法向 Roxy 发送点击消息。')
                user32.PostMessageW(self.render, 0x202, 0, lp)

    def click(self, box):
        self.point_message(*box.center)

    def escape(self):
        with self.gate.lock:
            self.gate.check()
            user32.PostMessageW(self.render, 0x100, 0x1b, 0x00010001)
            user32.PostMessageW(self.render, 0x101, 0x1b, 0xc0010001)


class OCR:
    def __init__(self):
        import rapidocr
        from rapidocr import RapidOCR
        models = Path(rapidocr.__file__).parent / 'models'
        self.engine = RapidOCR(params={
            'Global.log_level': 'error', 'Global.use_cls': False, 'Global.max_side_len': 2400,
            'Global.text_score': .60, 'Det.limit_side_len': 960,
            'Det.model_path': str(models / 'PP-OCRv6_det_small.onnx'),
            'Rec.model_path': str(models / 'PP-OCRv6_rec_small.onnx'),
            'EngineConfig.onnxruntime.intra_op_num_threads': 2,
            'EngineConfig.onnxruntime.inter_op_num_threads': 1,
        })
        from PIL import Image
        self.read(Image.new('RGB', (320, 100), 'white'))

    def read(self, image):
        out = self.engine(image)
        if out.txts is None:
            return []
        rows = []
        for points, text, score in zip(out.boxes, out.txts, out.scores):
            xs, ys = points[:, 0], points[:, 1]
            rows.append(TextBox(str(text), float(score), float(min(xs)), float(min(ys)),
                                float(max(xs)), float(max(ys))))
        return rows


def selected_blue(image, box):
    import numpy as np
    crop = image.crop((max(0, int(box.left) - 24), max(0, int(box.top) - 4),
                       min(image.width, int(box.right) + 3), min(image.height, int(box.bottom) + 4)))
    p = np.asarray(crop).astype('int16')
    return int(((p[:, :, 2] > 170) & (p[:, :, 1] > 100) & (p[:, :, 0] < 100) &
                (p[:, :, 2] - p[:, :, 0] > 80)).sum()) >= 15


class Workflow:
    def __init__(self, ocr, gate, log, profile, retries=5, window=None):
        self.ocr, self.gate, self.log = ocr, gate, log
        self.profile, self.retries = profile, retries
        self.backend = None
        settings = getattr(gate, 'browser_settings', {})
        if settings.get('browser_provider') == 'nex':
            from nex_backend import NexWorkflow
            self.backend = NexWorkflow(gate, log, {**settings, 'profile': profile})
            self.window = None
            self.last_image, self.last_rows = None, []
            self.actions = self.backend.actions
            return
        if settings.get('browser_provider') == 'simprint':
            from browser_backend import SimprintWorkflow
            self.backend = SimprintWorkflow(gate, log, {**settings, 'profile': profile})
            self.window = None
            self.last_image, self.last_rows = None, []
            self.actions = self.backend.actions
            return
        self.window = window or NativeWindow(gate, log)
        self.last_image, self.last_rows = None, []
        self.actions = []

    def scan(self):
        self.gate.check()
        self.last_image = self.window.capture()
        self.last_rows = self.ocr.read(self.last_image)
        self.gate.check()
        return self.last_rows

    def required(self, rows, text, exact=False):
        found = find_text(rows, text, exact=exact)
        if not found:
            raise WorkflowError(f'没有识别到“{text}”，已停止。')
        return found[0]

    def refine_dialog(self, rows):
        """Read the modal alone so short white text on blue is not missed."""
        title = self.required(rows, '清空窗口缓存')
        scale = max(.8, min(2.5, (title.bottom - title.top) / 18))
        image = self.last_image
        left = max(0, round(image.width / 2 - 300 * scale))
        top = max(0, round(image.height / 2 - 225 * scale))
        right = min(image.width, round(image.width / 2 + 300 * scale))
        bottom = min(image.height, round(image.height / 2 + 245 * scale))
        self.gate.check()
        local = self.ocr.read(image.crop((left, top, right, bottom)))
        self.gate.check()
        extra = [TextBox(r.text, r.score, r.left + left, r.top + top,
                         r.right + left, r.bottom + top) for r in local]
        self.last_rows = rows + extra
        return self.last_rows

    def target_button(self, rows, label='打开窗口'):
        names = find_text(rows, self.profile, exact=True, min_score=.75)
        if len(names) != 1:
            raise WorkflowError(f'没有识别到唯一的目标窗口“{self.profile}”；请让该行在“窗口管理”列表中可见。')
        cy = names[0].center[1]
        buttons = [b for b in find_text(rows, label) if abs(b.center[1] - cy) <= max(20, (b.bottom - b.top) * 1.3)]
        if len(buttons) != 1:
            raise WorkflowError(f'目标行没有唯一的“{label}”按钮；请确认目标窗口当前已关闭。')
        return buttons[0]

    def act(self, name, box):
        self.gate.check()
        self.window.click(box)
        self.actions.append(name)

    def open_menu(self):
        self.window.escape()
        self.gate.wait(.3)
        rows = self.scan()
        if find_text(rows, '清除所有缓存'):
            raise WorkflowError('已有清缓存对话框打开，请先取消后重新开始。')
        button = self.target_button(rows)
        self.log('1/5 打开目标行“三点”菜单，等待识别“窗口操作”。')
        operation = None
        for attempt in range(1, self.retries + 1):
            rows = self.scan() if attempt > 1 else rows
            button = self.target_button(rows)
            try:
                dpi = user32.GetDpiForWindow(self.window.hwnd) / 96
            except (AttributeError, TypeError):
                dpi = 1
            self.window.point_message(self.last_image.width - 49 * dpi, button.center[1])
            self.actions.append('更多菜单')
            self.gate.wait(.45)
            rows = self.scan()
            matches = find_text(rows, '窗口操作')
            if matches:
                operation = matches[0]
                break
            self.log(f'未出现“窗口操作”，重试 {attempt}/{self.retries}。')
            self.gate.wait(.3)
        if operation is None:
            raise WorkflowError('多次点击后仍未出现“窗口操作”，已停止。')

        return operation

    def open_dialog(self):
        rows = self.scan()
        if find_text(rows, '清空窗口缓存') and find_text(rows, '清除所有缓存'):
            return
        operations = find_text(rows, '窗口操作')
        operation = operations[0] if operations else self.open_menu()
        self.log('2/5 点击“窗口操作” → “清除缓存”。')
        self.act('窗口操作', operation)
        cache = None
        for _ in range(3):
            self.gate.wait(.35)
            rows = self.scan()
            matches = find_text(rows, '清除缓存', min_score=.75)
            if matches:
                cache = matches[0]
                break
            ops = find_text(rows, '窗口操作')
            if ops:
                self.window.point_message(*ops[0].center, click=False)
        if cache is None:
            raise WorkflowError('“窗口操作”中没有识别到“清除缓存”。')
        self.act('清除缓存', cache)

    def select_all_cache(self):
        self.log('3/5 选择“清除所有缓存”，核对选中状态。')
        for _ in range(4):
            self.gate.wait(.4)
            rows = self.scan()
            if find_text(rows, '清空窗口缓存') and find_text(rows, '清除所有缓存'):
                break
        all_cache = self.required(rows, '清除所有缓存')
        self.required(rows, '清空窗口缓存')
        if not selected_blue(self.last_image, all_cache):
            self.act('清除所有缓存', all_cache)
        self.gate.wait(.35)
        rows = self.scan()
        all_cache = self.required(rows, '清除所有缓存')
        if not selected_blue(self.last_image, all_cache):
            raise WorkflowError('无法确认“清除所有缓存”已选中，未点击保存。')

    def save_cache(self):
        rows = self.scan()
        self.required(rows, '清空窗口缓存')
        all_cache = self.required(rows, '清除所有缓存')
        if not selected_blue(self.last_image, all_cache):
            raise WorkflowError('请先选择“清除所有缓存”，再从保存步骤继续。')
        if not find_text(rows, '保存', exact=True):
            self.log('正在局部放大识别清缓存对话框中的保存按钮。')
            rows = self.refine_dialog(rows)
        save = self.required(rows, '保存', exact=True)
        if save.center[1] <= all_cache.center[1]:
            raise WorkflowError('保存按钮位置不符合清缓存对话框，已停止。')

        self.log('4/5 点击保存，等待清缓存对话框关闭。')
        self.act('保存', save)
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            self.gate.wait(.5)
            rows = self.scan()
            bad = [r.text for r in rows if any(s in norm(r.text) for s in
                   ('清除失败', '清理失败', '保存失败', '操作失败', '网络异常'))]
            if bad:
                raise WorkflowError('Roxy 返回失败信息：' + '；'.join(bad))
            if not find_text(rows, '清除所有缓存') and not find_text(rows, '清空窗口缓存'):
                button = self.target_button(rows)
                break
        else:
            raise WorkflowError('保存后未确认清缓存对话框关闭，未继续打开窗口。')

    def open_browser(self):
        from browser_pickup import BrowserNotOpen, browser_info, find_browser_window
        try:
            existing = browser_info(self.profile, self.gate)
        except BrowserNotOpen:
            existing = None
        if existing:
            self.proof = f'已核对目标浏览器 HWND={existing["hwnd"]}'
            self.log(self.proof + '，保留当前窗口。')
            return
        rows = self.scan()
        button = self.target_button(rows)
        self.log('点击目标行“打开窗口”，等待同名浏览器及调试接口就绪。')
        self.act('打开窗口', button)
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            self.gate.wait(.5)
            try:
                hwnd = find_browser_window(self.profile, self.gate)
            except BrowserNotOpen:
                hwnd = None
            if hwnd is not None:
                bound = browser_info(self.profile, self.gate, hwnd=hwnd)
                proof = f'已核对同名浏览器 HWND={bound["hwnd"]} 及本地调试接口'
                break
            rows = self.scan()
            if any(s in norm(r.text) for r in rows for s in ('打开失败', '启动失败', '操作失败')):
                raise WorkflowError('Roxy 提示打开窗口失败。')
        else:
            raise WorkflowError(f'已发送打开消息，但未确认同名浏览器“{self.profile}”及调试接口就绪；没有重复点击，可从打开浏览器步骤继续。')
        self.log('已打开目标窗口：' + proof + '。')
        self.proof = proof

    def run(self, start_step='browser_open'):
        if self.backend is not None:
            return self.backend.run(start_step)
        with cache_operation_lock(self.gate):
            return self._run_locked(start_step)

    def _run_locked(self, start_step='browser_open'):
        from flow_progress import CACHE_STEPS, RETIRED_CACHE_STEPS
        if start_step not in CACHE_STEPS + RETIRED_CACHE_STEPS:
            raise WorkflowError('打开浏览器起始步骤无效。')
        self.log(f'打开目标窗口 {self.profile}；不清理缓存。')
        self.gate.step('browser_open')
        self.open_browser()
        return {'status': 'completed', 'profile': self.profile, 'proof': self.proof,
                'actions': self.actions, 'hwnd': self.window.hwnd, 'render_hwnd': self.window.render}

    def evidence(self, stem='last-error'):
        if self.last_image is not None:
            self.last_image.save(DATA / f'{stem}.png')
            (DATA / f'{stem}-ocr.json').write_text(json.dumps([
                vars(r) for r in self.last_rows], ensure_ascii=False, indent=2), encoding='utf-8')


DEFAULTS = {'profile': '1', 'retries': 5,
            'browser_provider': 'nex', 'simprint_root': 'auto',
            'simprint_proxy_name': '', 'simprint_require_proxy': True,
            'nex_user_data_dir': 'auto', 'nex_api_port': 'auto', 'nex_team_id': 'auto',
            'mode': 'all', 'codes_path': '', 'username_path': '', 'password_path': '',
            'source_mode': 'pickup', 'emails_path': '',
            'zhike_base_url': 'https://api.zkaiusfree.com',
            'credentials_random': True,
            'oauth_enabled': True, 'oauth_base_url': '',
            'restriction_recovery_once': False,
            'restriction_reopen_once': True,
            'repo_enabled': True, 'repo_name': 'my-first-repo', 'repo_random': True, 'repo_private': True,
            'execution': 'host', 'resume_step': 'auto', 'keep_form': True,
            'typing_mode': 'chars', 'typing_delay_ms': 150, 'field_pause_seconds': 1.5,
            'vmrun_path': '', 'vmx_path': '',
            'share_name': 'NexWorkflow392',
            'start_hotkey': {'key': 'F6', 'ctrl': False, 'alt': False, 'shift': False},
            'stop_hotkey': {'key': 'F7', 'ctrl': False, 'alt': False, 'shift': False}}


def default_input_files():
    directory = DATA / 'inputs'
    directory.mkdir(parents=True, exist_ok=True)
    fallback = directory / '邮箱.txt'
    if not fallback.exists():
        fallback.touch()
    codes_fallback = directory / '提货码.txt'
    if not codes_fallback.exists():
        codes_fallback.touch()
    return {'emails_path': str(fallback), 'codes_path': str(codes_fallback)}


def close_roxy_browser(profile, gate):
    """Close only the already validated browser window of this Roxy profile."""
    from browser_pickup import BrowserNotOpen, browser_info
    from browser_backend import selected, close_browser
    if selected(profile):
        return close_browser(profile, gate)
    gate.check()
    try:
        info = browser_info(profile, gate)
    except BrowserNotOpen:
        return
    hwnd = info['hwnd']
    if not user32.PostMessageW(hwnd, 0x0010, 0, 0):
        raise WorkflowError('未能关闭本轮目标浏览器，已保留资料。')
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        gate.check()
        if (not user32.IsWindow(hwnd) or not user32.IsWindowVisible(hwnd)
                or window_text(hwnd).strip() != profile or Path(process_path(hwnd)).name.lower() != 'roxychrome.exe'):
            return
        gate.wait(.3)
    raise WorkflowError('目标浏览器尚未关闭，请确认窗口状态后继续。')


def mark_pickup_used(settings, code_hash, account, log, gate=None):
    """Update the selected TXT locally or ask its host owner to do so."""
    if not settings.get('codes_path'):
        return
    if not re.fullmatch(r'[0-9a-f]{64}', str(code_hash)):
        raise WorkflowError('缺少本轮提货码标识，已保留进度，未修改 TXT。')
    if settings.get('account_export_to_host'):
        from vm_bridge import Bridge
        bridge = Bridge()
        if gate:
            gate.check()
        state = bridge.queue_pickup_annotation(code_hash, account, settings.get('codes_source_id'))
        if state != 'saved':
            log('提货码TXT补写已排队；已领取记录保留，继续后续步骤。')
            return
    else:
        from pickup_annotations import annotate_pickup_file, PickupAnnotationError
        try:
            annotate_pickup_file(settings['codes_path'], code_hash, account)
        except (PickupAnnotationError, OSError, ValueError):
            raise WorkflowError('提货码使用记录已保留，但原 TXT 标记未写入；请确认文件可写后从原步骤继续。') from None
    log('提货码 TXT 已标记“已使用”，账号待关联。' if account == '待关联' else
        '提货码 TXT 的对应账号已更新为本轮 GitHub 用户名。')


class CombinedWorkflow:
    def __init__(self, ocr, gate, log, settings):
        self.ocr, self.gate, self.log, self.settings = ocr, gate, log, settings
        from browser_backend import configure
        configure(settings)
        gate.browser_settings = settings
        self.cache_flow = self.pickup_flow = self.signup_flow = self.github_preparation = None
        self.current_result = {}
        self.reopen_actions = []

    @property
    def actions(self):
        return (self.reopen_actions + (self.cache_flow.actions if self.cache_flow else [])
                + (self.github_preparation.actions if self.github_preparation else [])
                + (self.pickup_flow.actions if self.pickup_flow else [])
                + (self.signup_flow.actions if self.signup_flow else []))

    def apply_browser_layout(self):
        if not self.settings.get('layout_enabled'):
            return
        from browser_pickup import browser_info
        from window_layout import apply_layout
        info = browser_info(self.settings['profile'], self.gate)
        summary = apply_layout(info['hwnd'], self.settings, self.gate, self.log)
        if summary and summary.get('deferred_minimized'):
            self.log('目标浏览器已最小化，未抢焦点恢复；请手动恢复后从打开窗口步骤继续完成布局。')

    def mark_current_mailbox(self, result):
        if result.get('source_kind') != 'mailbox':
            return
        from mailbox_source import MailboxStore, source_directory
        # Reservation is a private, temporary concurrency lock. Only the
        # account-created hook may add a public registration-success suffix.
        if self.settings.get('workflow_round_id'):
            MailboxStore(source_directory()).ensure_owned(result['code_hash'], self.settings['profile'],
                                                          self.settings['workflow_round_id'])

    def release_before_otp(self):
        if self.current_result.get('source_kind') != 'mailbox' or not self.current_result.get('code_hash'):
            return None
        from mailbox_annotations import release_unregistered_mailbox
        value = release_unregistered_mailbox(self.settings, self.current_result['code_hash'],
                                            self.settings['profile'], self.settings.get('workflow_round_id'))
        if value.get('status') == 'released':
            self.log('本轮在提交邮箱验证码前中断，临时邮箱占用已释放；原 TXT 不添加注册标识。')
        return value

    def run_mailbox_with_reopen(self):
        """Reopen this exact profile once per round, retaining durable bindings."""
        from flow_progress import OAUTH_STEPS
        from mailbox_invalid import MailboxAlreadyRegistered, MailboxDisabled, invalid_record, disabled_record
        from mailbox_source import source_directory
        from pickup_source import PickupMailboxUnavailable, read_binding
        while True:
            # Local file locks and guest/host disconnections leave durable work
            # to retry, without making the excluded mailbox available again.
            from mailbox_annotations import mark_mailbox_invalid
            for pending in (source_directory() / 'mailbox-invalid').glob('*.json'):
                try:
                    request = invalid_record(source_directory(), pending.stem)
                    from vm_bridge import _pickup_source_id
                    kind = request.get('source_kind','mailbox') if request else 'mailbox'
                    source_key = 'codes' if kind == 'pickup' else 'emails'
                    expected_source = (self.settings.get(source_key+'_source_id') if self.settings.get('execution') == 'guest'
                                       else _pickup_source_id(self.settings.get(source_key+'_path', '')))
                    if not request or request.get('source_id') != expected_source:
                        continue
                    mark_mailbox_invalid(self.settings, pending.stem, self.log, directory=source_directory())
                except (WorkflowError, OSError, ValueError, TypeError):
                    self.log('失效邮箱 TXT 或宿主机审计仍待回写；永久停用不受影响。')
            try:
                return self.run_mailbox() if self.settings.get('source_mode') == 'mailbox' else self.run_pickup()
            except MailboxDisabled as exc:
                if not disabled_record(source_directory(), exc.code_hash):
                    raise
                self.gate.check()
                self.log('当前邮箱已永久停用，不再复用旧任务；仅此窗口按顺序读取下一未用条目。')
                self.restart_after_source_skip('user_disabled_mailbox_skipped', exc.code_hash)
            except PickupMailboxUnavailable as exc:
                bound=read_binding(source_directory(),exc.code_hash)
                if (bound['profile']!=self.settings['profile'] or bound['round_id']!=self.settings.get('workflow_round_id')
                        or bound['email_hash']!=exc.email_hash or bound['adopted']):
                    raise WorkflowError('重复提货邮箱与本轮绑定无法确认，未换码。') from None
                self.gate.check()
                self.log('该提货码返回的邮箱已被占用或使用；保留原领取记录，按顺序换下一个未用提货码。')
                self.restart_after_source_skip('pickup_mailbox_unavailable',exc.code_hash)
            except MailboxAlreadyRegistered as exc:
                saved = invalid_record(source_directory(), exc.code_hash)
                delivered_invalid = (self.current_result.get('source_kind') == 'pickup'
                                     and self.current_result.get('mailbox_hash') == exc.code_hash)
                if (not saved or exc.profile != self.settings['profile']
                        or not delivered_invalid and (saved['profile'] != exc.profile or saved['round_id'] != exc.round_id)
                        or exc.round_id != self.settings.get('workflow_round_id')):
                    raise WorkflowError('失效邮箱与本轮窗口绑定不一致，未改领邮箱。') from None
                self.gate.check()
                try:
                    mark_mailbox_invalid(self.settings, exc.code_hash, self.log, directory=source_directory())
                except WorkflowError:
                    self.log('失效邮箱 TXT 与审计已保留待回写，继续下一邮箱。')
                self.log('已永久跳过已被注册失效邮箱；从 TXT 第一行向后取下一个未使用提货码，重新开始流程。'
                         if self.settings.get('source_mode') == 'pickup' else
                         '已永久跳过已被注册失效邮箱；从 TXT 第一行向后取下一个未使用邮箱，重新开始流程。')
                self.restart_after_source_skip('mailbox_invalid_skipped',exc.code_hash,saved['attempted_at'])
            except AccessRestricted:
                if not self.settings.get('restriction_reopen_once', True):
                    raise
                self.gate.check()
                recovery_path = DATA / 'restriction-reopen.json'
                identity = self.settings.get('workflow_round_id') or 'legacy-round'
                record = {}
                if recovery_path.is_file():
                    try:
                        record = json.loads(recovery_path.read_text(encoding='utf-8-sig'))
                        if (not isinstance(record, dict) or record.get('version') != 1
                                or record.get('profile') != self.settings['profile']
                                or type(record.get('attempts')) is not int):
                            raise ValueError('Invalid reopen checkpoint')
                    except (OSError, ValueError):
                        raise WorkflowError('窗口重开记录无法读取，已保留本轮资料；请核对后显式继续。') from None
                if record.get('round_id') == identity and record.get('attempts', 0) >= 1:
                    self.log('本轮已自动重开一次，访问仍受限；已停止并保留原邮箱、账号和步骤。')
                    raise
                record = {'version': 1, 'profile': self.settings['profile'], 'round_id': identity,
                          'attempts': 1, 'status': 'reopening',
                          'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
                write_json(recovery_path, record)
                self.log('检测到临时访问限制，仅关闭并重开本目标窗口一次；不清理缓存，保留本轮邮箱和账号。')
                close_roxy_browser(self.settings['profile'], self.gate)
                self.reopen_actions.append('访问受限：关闭本目标窗口一次')
                self.cache_flow = Workflow(self.ocr, self.gate, self.log,
                                           self.settings['profile'], self.settings.get('retries', 5))
                self.cache_flow.run('browser_open')
                self.apply_browser_layout()
                self.reopen_actions.append('访问受限：重开本目标窗口一次')
                progress = getattr(self.gate, 'progress', None)
                stopped_step = progress.value.get('current') if progress else None
                # A completed GitHub account continues authorization; submitted
                # registration is observed on its original identity, never
                # reset to a new form or assigned another mailbox.
                if self.signup_flow and self.signup_flow.account.entry:
                    stage = self.signup_flow.account.entry.get('stage')
                    if stage == 'completed':
                        mode, selected = 'oauth', 'oauth_open'
                    elif stage in ('reserved', 'credentials_reserved', 'form_filled'):
                        mode, selected = 'github', 'github_fill'
                    else:
                        mode, selected = 'github', 'auto'
                else:
                    mode, selected = 'github', 'github_human'
                if stopped_step in OAUTH_STEPS:
                    mode, selected = 'oauth', 'oauth_open'
                self.settings = {**self.settings, 'run_intent': 'resume', 'mode': mode,
                                 'resume_step': selected, 'resume_workflow_status': 'stopped',
                                 'resume_workflow_current': 'github_human'}
                record.update(status='reopened', finished_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
                write_json(recovery_path, record)

    def restart_after_source_skip(self,event,code_hash,stamp=None):
        progress=getattr(self.gate,'progress',None)
        if progress:
            from flow_progress import steps_for_source
            progress.active=None
            progress.value['steps']={key:{'status':'pending'} for key,_ in steps_for_source(self.settings.get('source_mode'))}
            progress.value['history'].append({'event':event,'code_hash':code_hash,
                                             'time':stamp or time.strftime('%Y-%m-%d %H:%M:%S')})
            progress.value['history']=progress.value['history'][-500:]
            progress.value.update(status='running',current=None,message='已跳过不可用条目，开始下一条。')
            progress.write()
        self.settings={**self.settings,'run_intent':'new','mode':'all','resume_step':'auto'}
        self.settings.pop('active_pickup_code_hash',None)
        self.current_result={}
        self.signup_flow=self.github_preparation=None

    def run(self):
        if self.settings.get('source_mode', 'pickup') not in ('pickup', 'mailbox'):
            raise WorkflowError('账号来源无效，请选择提货码或邮箱TXT。')
        if self.settings.get('run_intent') == 'resume' and self.settings.get('resume_step', 'auto') != 'auto':
            from direct_steps import run_selected
            return run_selected(self)
        return self.run_mailbox_with_reopen()

    def bind_pickup_mailbox(self, result):
        if not self.settings.get('workflow_round_id'):
            return result  # Readable compatibility with older unversioned jobs.
        from pickup_source import bind_mailbox, PickupMailboxUnavailable
        from mailbox_source import source_directory
        from mailbox_invalid import invalid_record, MailboxAlreadyRegistered
        value = bind_mailbox(source_directory(), result, self.settings, gate=self.gate, log=self.log)
        self.current_result = dict(value)
        if invalid_record(source_directory(), value['mailbox_hash']):
            self.log('提货返回的邮箱已有永久失效记录，保留该提货码的已使用记录并跳过。')
            raise MailboxAlreadyRegistered(value['mailbox_hash'], self.settings['profile'], self.settings['workflow_round_id'])
        if value.get('mailbox_unavailable'):
            raise PickupMailboxUnavailable(value['code_hash'],value['mailbox_hash'],
                                           self.settings['profile'],self.settings['workflow_round_id'])
        return value

    def run_pickup(self):
        from browser_pickup import BrowserNotOpen, BrowserPickup, PickupStore, browser_info, preflight, digest
        from github_signup import GithubSignup, GithubSignupPreparation, SignupStore, latest_pickup
        from flow_progress import CACHE_STEPS, PICKUP_STEPS, GITHUB_STEPS, OAUTH_STEPS
        if self.settings.get('run_intent') == 'new':
            self.settings = {**self.settings, 'mode': 'all', 'resume_step': 'auto'}
            self.log('入口：新建一轮，先打开 GitHub 注册页并等待人工验证，再使用本轮提货码。')
        else:
            self.log('入口：按所选执行范围与步骤显式继续，保留本轮已提取资料。')
        mode = self.settings.get('mode', 'full')
        if mode not in ('all', 'github', 'oauth', 'full', 'web', 'cache'):
            raise WorkflowError('执行流程设置无效，请重新选择。')
        selected = self.settings.get('resume_step', 'auto')
        if selected != 'auto' and selected not in CACHE_STEPS + PICKUP_STEPS + GITHUB_STEPS + OAUTH_STEPS:
            raise WorkflowError('所选起始步骤无效。')
        resume_signup = selected in GITHUB_STEPS + OAUTH_STEPS or (selected == 'auto' and mode in ('github', 'oauth'))
        session = {}
        if self.settings.get('run_intent') != 'new' and (DATA / 'github-session.json').exists():
            session = json.loads((DATA / 'github-session.json').read_text(encoding='utf-8-sig'))
            if session.get('profile') != self.settings['profile']:
                session = {}
        # A human-verification checkpoint can precede the first mailbox. Only a
        # bound, unfinished signup session is an existing account continuation.
        preparation_path = DATA / 'github-preparation.json'
        preparation_record = {}
        if self.settings.get('run_intent') != 'new' and preparation_path.exists():
            preparation_record = json.loads(preparation_path.read_text(encoding='utf-8-sig'))
            if preparation_record.get('profile') != self.settings['profile']:
                preparation_record = {}
        round_id = self.settings.get('workflow_round_id')
        if round_id:
            if session and session.get('workflow_round_id') not in (None, round_id):
                session = {}
            if preparation_record and preparation_record.get('workflow_round_id') not in (None, round_id):
                preparation_record = {}
        unbound_preparation = (preparation_record.get('stage') in ('waiting_human', 'ready')
                               and preparation_record.get('pickup_code_hash')
                               and preparation_record.get('pickup_code_hash') != session.get('pickup_code_hash'))
        prepared_pickup = None
        if selected in ('github_human', 'github_fill', 'github_submit') and unbound_preparation:
            # Pickup can finish before signup takes ownership of the tab. A
            # crash in that interval must still recover that exact mailbox.
            try:
                prepared_pickup = latest_pickup(self.settings['profile'],
                                                code_hash=preparation_record['pickup_code_hash'])
            except WorkflowError:
                pass
        preparation_resume = (selected in ('github_human',)+tuple(PICKUP_STEPS) and (unbound_preparation or
                              not session.get('pickup_code_hash') or session.get('stage') != 'running'))
        if prepared_pickup:
            preparation_resume = False
            resume_signup = True
        if preparation_resume:
            resume_signup = False
            mode = 'all'
        if resume_signup:
            if not prepared_pickup and (not session.get('pickup_code_hash') or
                                       round_id and session.get('workflow_round_id')!=round_id):
                raise WorkflowError('没有精确绑定本轮账号的提货记录，未使用旧轮邮箱。')
            result = prepared_pickup or latest_pickup(self.settings['profile'], code_hash=session.get('pickup_code_hash'))
            if not prepared_pickup and session.get('email_hash')!=digest(result['email'].lower()):
                raise WorkflowError('提货结果与本轮已保存邮箱不一致，未继续其他账号。')
            result = self.bind_pickup_mailbox(result)
            self.current_result = dict(result)
            self.settings = {**self.settings, 'active_pickup_code_hash': result.get('code_hash')}
            if prepared_pickup:
                # The durable pickup result can predate signup-session writing.
                # Explicit refill must choose this mailbox rather than an older
                # completed account that was left in the previous session file.
                session = {'profile': self.settings['profile'],
                           'email_hash': digest(result['email'].lower()),
                           'pickup_code_hash': result.get('code_hash'),
                           'target_id': preparation_record.get('target_id'), 'stage': 'running',
                           'source_kind': 'pickup', 'workflow_round_id': round_id}
                write_json(DATA / 'github-session.json', session)
            try:
                browser_info(self.settings['profile'], self.gate)
                needs_open = False
            except BrowserNotOpen:
                needs_open = True
            if selected in CACHE_STEPS or needs_open:
                self.log('恢复本轮已保存的邮箱，重新打开窗口后继续 GitHub 步骤。')
                self.cache_flow = Workflow(self.ocr, self.gate, self.log,
                                           self.settings['profile'], self.settings['retries'])
                self.cache_flow.run(selected if selected in CACHE_STEPS else 'browser_open')
            signup_settings = dict(self.settings)
            if mode == 'oauth' and selected == 'auto':
                signup_settings['resume_step'] = 'oauth_open'
            if prepared_pickup and selected == 'github_human':
                self.signup_flow = GithubSignup(self.ocr, self.gate, self.log, signup_settings, result,
                                                preparation=preparation_record)
            else:
                self.signup_flow = GithubSignup(self.ocr, self.gate, self.log, signup_settings, result)
            result = self.signup_flow.run()
            result['actions'] = self.actions
            return result
        if mode == 'all':
            # Validate optional TXT credentials without reserving or consuming them.
            SignupStore().select('preflight-unused@example.invalid', self.settings)
        ticket = store = None
        if mode != 'cache':
            store = PickupStore()
            prep_hash = (preparation_record.get('pickup_code_hash') if
                         preparation_resume or self.settings.get('run_intent')=='resume' and selected in PICKUP_STEPS else None)
            from pickup_source import claim_record, reserve_next
            claim = claim_record(store.shared_root,prep_hash) if prep_hash and round_id else None
            if claim and claim['profile']==self.settings['profile'] and claim['round_id']==round_id:
                ticket = reserve_next(store,self.settings.get('codes_path',''),self.settings['profile'],round_id,prep_hash)
            elif prep_hash and prep_hash in store.value['entries']:
                ticket = store.select(self.settings.get('codes_path', ''), resume_current=True,
                                      profile=self.settings['profile'], code_hash=prep_hash)
                self.log('继续人工验证前置步骤绑定的原提货任务，不选择其他提货码。')
            else:
                ticket = preflight(self.settings, store, self.log)
                if prep_hash and ticket.code_hash != prep_hash and not round_id:
                    raise WorkflowError('人工验证前置记录绑定的提货码已变化，请保留原 TXT 后继续；未使用新提货码。')
            if (self.settings.get('run_intent') == 'resume' and not ticket.pending
                    and (mode == 'web' or selected in PICKUP_STEPS)
                    and not (preparation_record.get('stage') == 'ready'
                             and preparation_record.get('pickup_code_hash') == ticket.code_hash)):
                raise WorkflowError('没有与本次续办匹配的提货记录或已验证前置页；如需新任务，请点击“新建一轮”。')
        if selected in CACHE_STEPS or (selected == 'auto' and mode != 'web' and not (ticket and ticket.pending)):
            self.cache_flow = Workflow(self.ocr, self.gate, self.log, self.settings['profile'], self.settings['retries'])
            result = self.cache_flow.run(selected if selected in CACHE_STEPS else 'browser_open')
            self.apply_browser_layout()
            if mode == 'cache':
                return result
        if preparation_resume:
            try:
                browser_info(self.settings['profile'], self.gate)
            except BrowserNotOpen:
                self.cache_flow = Workflow(self.ocr, self.gate, self.log,
                                           self.settings['profile'], self.settings['retries'])
                self.cache_flow.run('browser_open')
        prepared = None
        if mode == 'all' and (not ticket.pending or preparation_resume):
            # Preflight has only read the next code. No pickup action is possible
            # until the original GitHub form passes the human-verification gate.
            prep_settings = {**self.settings, 'preparation_code_hash': ticket.code_hash}
            self.github_preparation = GithubSignupPreparation(self.ocr, self.gate, self.log, prep_settings)
            self.gate.step('github_human')
            try:
                prepared = self.github_preparation.run()
            finally:
                self.github_preparation.close()
            if (not isinstance(prepared, dict) or prepared.get('version') != 1
                    or prepared.get('stage') != 'ready'
                    or prepared.get('profile') != self.settings['profile']
                    or prepared.get('pickup_code_hash') != ticket.code_hash
                    or not isinstance(prepared.get('target_id'), str) or not prepared['target_id']
                    or type(prepared.get('port')) is not int or not 1 <= prepared['port'] <= 65535
                    or not isinstance(prepared.get('browser_id'), str)
                    or not re.fullmatch('[0-9a-f]{64}', prepared['browser_id'])):
                raise WorkflowError('GitHub 人工验证与本轮窗口绑定尚未确认，已停止；未使用提货码。')
            if round_id:
                from pickup_source import reserve_next
                def retarget_code(candidate):
                    prepared['pickup_code_hash'] = candidate.code_hash
                    write_json(DATA / 'github-preparation.json', prepared)
                ticket = reserve_next(store,self.settings.get('codes_path',''),self.settings['profile'],
                                      round_id,ticket.code_hash,before_reserve=retarget_code)
        if ticket.pending:
            self.log('本轮有已提交记录，保留当前浏览器并继续核对原任务。')
        self.pickup_flow = BrowserPickup(self.gate, self.log, self.settings['profile'], store, ticket,
            annotation_callback=lambda code_hash, account: mark_pickup_used(
                self.settings, code_hash, account, self.log, self.gate))
        result = self.pickup_flow.run(selected if selected in PICKUP_STEPS else 'pickup_prepare')
        result = self.bind_pickup_mailbox(result)
        self.current_result = dict(result)
        # Persist mailbox ownership before constructing or reconnecting signup.
        # A failure in that interval must never restore the previous round.
        if mode == 'all':
            write_json(DATA / 'github-session.json', {'profile': self.settings['profile'],
                       'email_hash': digest(result['email'].lower()),
                       'pickup_code_hash': result.get('code_hash'),
                       'target_id': prepared.get('target_id') if prepared else None, 'stage': 'running',
                       'source_kind': 'pickup', 'workflow_round_id': round_id})
        if mode == 'all':
            signup_settings = {**self.settings, 'resume_step': 'github_fill'} if prepared else self.settings
            if prepared:
                self.signup_flow = GithubSignup(self.ocr, self.gate, self.log, signup_settings, result,
                                                preparation=prepared)
            else:
                self.signup_flow = GithubSignup(self.ocr, self.gate, self.log, signup_settings, result)
            result = self.signup_flow.run()
        result['actions'] = self.actions
        return result

    def run_mailbox(self):
        """Direct TXT mailboxes; no pickup site, code selection or claim requests."""
        from browser_pickup import BrowserNotOpen, browser_info, digest
        from github_signup import GithubSignup, GithubSignupPreparation, SignupStore, latest_pickup
        from mailbox_source import MailboxStore, latest_mailbox, source_directory
        from flow_progress import CACHE_STEPS, GITHUB_STEPS, OAUTH_STEPS, RETIRED_CACHE_STEPS

        fresh = self.settings.get('run_intent') == 'new'
        shared_mailboxes = source_directory()
        from mailbox_invalid import sync_source_disabled, assert_mailbox_enabled
        sync_source_disabled(self.settings, shared_mailboxes)
        if fresh:
            self.settings = {**self.settings, 'mode': 'all', 'resume_step': 'auto'}
            self.log('入口：新建一轮，先打开 GitHub 注册页并等待人工验证，再读取本轮邮箱。')
        else:
            self.log('入口：继续所选步骤，沿用本轮已保存的邮箱、接码 URL 和注册资料。')
        mode = self.settings.get('mode', 'all')
        selected = self.settings.get('resume_step', 'auto')
        if selected in RETIRED_CACHE_STEPS:
            selected = 'browser_open'
            self.settings['resume_step'] = selected
        if mode not in ('all', 'github', 'oauth', 'cache'):
            raise WorkflowError('执行流程设置无效，请重新选择邮箱流程。')
        if selected not in ['auto', 'mailbox_load'] + CACHE_STEPS + GITHUB_STEPS + OAUTH_STEPS:
            raise WorkflowError('所选起始步骤无效，请重新选择新版步骤。')

        def checkpoint(name):
            path = DATA / name
            if not path.exists():
                return {}
            try:
                saved = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(saved, dict):
                    raise ValueError('not an object')
            except (OSError, ValueError):
                raise WorkflowError('本轮步骤记录无法读取，请保留 data 目录后核对；未选择其他邮箱。') from None
            return saved if saved.get('profile') == self.settings['profile'] else {}

        if mode == 'cache':
            if selected != 'auto' and selected not in CACHE_STEPS:
                raise WorkflowError('清缓存模式请选择缓存或打开浏览器步骤。')
            self.cache_flow = Workflow(self.ocr, self.gate, self.log,
                                       self.settings['profile'], self.settings['retries'])
            result = self.cache_flow.run('browser_open')
            self.apply_browser_layout()
            return result

        session = checkpoint('github-session.json') if not fresh else {}
        preparation = checkpoint('github-preparation.json') if not fresh else {}
        round_id = self.settings.get('workflow_round_id')
        if round_id:
            # New rounds must never inherit a completed account or preparation
            # from an older round of the same named browser.
            if session.get('workflow_round_id') != round_id:
                session = {}
            if preparation.get('workflow_round_id') != round_id:
                preparation = {}
        pre_mailbox_steps = CACHE_STEPS + ['github_human', 'mailbox_load']
        continuing_preparation = bool(
            not fresh and selected in pre_mailbox_steps
            and self.settings.get('resume_workflow_status') in ('failed', 'stopped', 'running')
            and self.settings.get('resume_workflow_current') in pre_mailbox_steps)
        if (continuing_preparation and session.get('stage') == 'completed'
                and not (round_id and session.get('workflow_round_id') == round_id)):
            # Legacy 341 checkpoints have no round IDs. A failed new opening
            # must not revive the completed session left by an earlier round.
            session = {}
        pending_preparation = (preparation.get('source_kind') == 'mailbox'
                               and preparation.get('stage') in ('waiting_human', 'ready')
                               and preparation.get('pickup_code_hash')
                               and preparation.get('pickup_code_hash') != session.get('pickup_code_hash'))
        preparation_steps = ('github_human', 'mailbox_load', 'github_fill', 'github_submit')
        recovering_preparation = bool(not fresh and selected in preparation_steps and pending_preparation)
        bound_hash = (preparation['pickup_code_hash'] if recovering_preparation
                      else session.get('pickup_code_hash'))
        bound_kind = 'mailbox' if recovering_preparation else session.get('source_kind')
        if not fresh and bound_hash and bound_kind == 'mailbox':
            assert_mailbox_enabled(shared_mailboxes, bound_hash)
            from mailbox_invalid import invalid_record, MailboxAlreadyRegistered
            invalid = invalid_record(shared_mailboxes, bound_hash)
            if invalid:
                from mailbox_annotations import mark_mailbox_invalid
                try:
                    mark_mailbox_invalid(self.settings, bound_hash, self.log, directory=shared_mailboxes)
                except WorkflowError:
                    self.log('原失效邮箱的 TXT 与审计仍待回写；永久停用记录保留。')
                raise MailboxAlreadyRegistered(bound_hash, invalid['profile'], invalid['round_id'])
        result = None
        if not fresh and bound_hash:
            # Exact identity only: a missing session must never select the most
            # recent mailbox belonging to a different task on this profile.
            try:
                result = latest_mailbox(self.settings['profile'], directory=shared_mailboxes,
                                        code_hash=bound_hash, round_id=round_id)
            except WorkflowError:
                if bound_kind != 'mailbox' and not recovering_preparation:
                    result = latest_pickup(self.settings['profile'], directory=DATA, code_hash=bound_hash)
                elif not recovering_preparation:
                    raise
                else:
                    # A ready preparation is written before reservation so it
                    # can recover a crash before the session was saved. Once
                    # occupation is durable, a missing payload must not cause
                    # allocation of another email to this same interrupted run.
                    saved_store = MailboxStore(shared_mailboxes)
                    owner = saved_store.value['entries'].get(bound_hash, {}).get('profile')
                    if owner == self.settings['profile'] or (
                            owner is None and saved_store.history.contains('mailbox', bound_hash)):
                        raise WorkflowError('本轮邮箱已占用，但原邮箱资料缺失或损坏；请保留 data 后恢复记录，未改取下一邮箱。') from None
            if result and not recovering_preparation and session.get('email_hash') != digest(result['email'].lower()):
                raise WorkflowError('本轮邮箱与保存的任务绑定不一致，已停止；未使用其他邮箱。')

        def open_browser_if_needed(start=None):
            if start is None:
                try:
                    browser_info(self.settings['profile'], self.gate)
                    self.apply_browser_layout()
                    return
                except BrowserNotOpen:
                    start = 'browser_open'
            self.cache_flow = Workflow(self.ocr, self.gate, self.log,
                                       self.settings['profile'], self.settings['retries'])
            self.cache_flow.run(start)
            self.apply_browser_layout()

        def bind_result(value, carrier=None):
            write_json(DATA / 'github-session.json', {
                'profile': self.settings['profile'], 'email_hash': digest(value['email'].lower()),
                'pickup_code_hash': value['code_hash'], 'source_kind': value.get('source_kind', 'pickup'),
                'target_id': (carrier or {}).get('target_id'), 'stage': 'running',
                'workflow_round_id': round_id})

        if result:
            self.current_result = dict(result)
            self.mark_current_mailbox(result)
            self.settings = {**self.settings, 'active_pickup_code_hash': result['code_hash']}
            if recovering_preparation:
                bind_result(result, preparation)
            open_browser_if_needed(selected if selected in CACHE_STEPS else None)
            signup_settings = dict(self.settings)
            if selected in CACHE_STEPS or selected == 'mailbox_load':
                signup_settings['resume_step'] = 'auto'
            if mode == 'oauth' and selected == 'auto':
                signup_settings['resume_step'] = 'oauth_open'
            # Once the mailbox is reserved, an explicit continuation may bind a
            # manually reopened signup tab. GithubSignup validates that tab and
            # confirmed account stages rather than requiring a stale browser ID.
            self.signup_flow = GithubSignup(self.ocr, self.gate, self.log, signup_settings, result)
            self.log('已恢复本轮邮箱和接码 URL；不会读取下一行邮箱。')
            completed = self.signup_flow.run()
            completed['actions'] = self.actions
            return completed

        if not fresh and not (continuing_preparation or (
                recovering_preparation and selected in ('github_human', 'mailbox_load'))):
            raise WorkflowError('没有与所选步骤绑定的本轮邮箱；请点击“新建一轮”，或从人工验证步骤继续尚未占用邮箱的任务。')

        store = MailboxStore(shared_mailboxes)
        ticket = store.select(self.settings.get('emails_path', ''))
        self.log(f'邮箱 TXT 第 {ticket.line} 行可读取；人工验证完成前不占用该邮箱。')
        SignupStore(DATA).select('preflight-unused@example.invalid', self.settings)
        if fresh:
            open_browser_if_needed('browser_open')
        else:
            open_browser_if_needed(selected if selected in CACHE_STEPS else None)
        preparation_hash = bound_hash if recovering_preparation else ticket.code_hash
        prep_settings = {**self.settings, 'preparation_code_hash': preparation_hash,
                         'resume_step': 'github_human' if recovering_preparation else 'auto'}
        self.github_preparation = GithubSignupPreparation(self.ocr, self.gate, self.log, prep_settings)
        self.gate.step('github_human')
        try:
            prepared = self.github_preparation.run()
        finally:
            self.github_preparation.close()
        if (not isinstance(prepared, dict) or prepared.get('version') != 1
                or prepared.get('stage') != 'ready' or prepared.get('source_kind') != 'mailbox'
                or prepared.get('profile') != self.settings['profile']
                or prepared.get('pickup_code_hash') != preparation_hash
                or (round_id and prepared.get('workflow_round_id') != round_id)
                or not isinstance(prepared.get('target_id'), str) or not prepared['target_id']
                or type(prepared.get('port')) is not int or not 1 <= prepared['port'] <= 65535
                or not isinstance(prepared.get('browser_id'), str)
                or not re.fullmatch('[0-9a-f]{64}', prepared['browser_id'])):
            raise WorkflowError('GitHub 人工验证与本轮窗口绑定尚未确认，未占用邮箱。')
        self.gate.step('mailbox_load')
        def retarget(candidate):
            # The preview does not occupy a mailbox. In every execution mode,
            # allocate the first currently available row only after CAPTCHA,
            # persisting its exact tab binding under the allocation lock.
            prepared['pickup_code_hash'] = candidate.code_hash
            write_json(DATA / 'github-preparation.json', prepared)
        result = store.reserve_next(self.settings.get('emails_path', ''), self.settings['profile'],
                                    preferred_hash=preparation_hash, before_reserve=retarget,
                                    round_id=round_id)
        self.current_result = dict(result)
        self.mark_current_mailbox(result)
        self.log(f'已保存邮箱 TXT 第 {result["source_line"]} 行作为本轮邮箱与接码 URL。')
        # Save the exact mailbox before constructing signup. If that write or
        # construction fails, the preparation hash recovers this same result.
        bind_result(result, prepared)
        self.settings = {**self.settings, 'active_pickup_code_hash': result['code_hash']}
        self.signup_flow = GithubSignup(self.ocr, self.gate, self.log,
                                       {**self.settings, 'resume_step': 'github_fill'}, result,
                                       preparation=prepared)
        completed = self.signup_flow.run()
        completed['actions'] = self.actions
        return completed

    def evidence(self, stem='last-error'):
        if self.cache_flow:
            self.cache_flow.evidence(stem)


def hotkey_code(spec):
    key = spec['key'].upper()
    if re.fullmatch(r'F([1-9]|1[0-2])', key):
        vk = 0x6f + int(key[1:])
    elif re.fullmatch('[A-Z0-9]', key):
        vk = ord(key)
    else:
        raise ValueError('快捷键支持 F1–F12、A–Z 和 0–9。')
    modifiers = (2 if spec.get('ctrl') else 0) | (1 if spec.get('alt') else 0) | (4 if spec.get('shift') else 0)
    if modifiers == 0 and len(key) == 1:
        raise ValueError('字母或数字快捷键请至少搭配 Ctrl、Alt 或 Shift，避免影响正常输入。')
    return modifiers | 0x4000, vk


def hotkey_label(spec):
    return '+'.join([k for k, field in [('Ctrl', 'ctrl'), ('Alt', 'alt'), ('Shift', 'shift')]
                     if spec.get(field)] + [spec['key']])


class Hotkeys(threading.Thread):
    def __init__(self, callback):
        super().__init__(daemon=True)
        self.callback = callback
        self.commands = queue.Queue()
        self.current = None

    def apply(self, start, stop):
        codes = (hotkey_code(start), hotkey_code(stop))
        if codes[0] == codes[1]:
            raise ValueError('开始与停止快捷键不能相同。')
        event, result = threading.Event(), []
        self.commands.put(('set', codes, event, result))
        if not event.wait(3):
            raise RuntimeError('快捷键线程没有响应。')
        if result[0]:
            raise ValueError(result[0])

    @staticmethod
    def register(codes):
        for ident, (modifiers, vk) in enumerate(codes, 1):
            if not user32.RegisterHotKey(None, ident, modifiers, vk):
                error = C.get_last_error()
                for previous in range(1, ident):
                    user32.UnregisterHotKey(None, previous)
                return f'快捷键注册失败（Windows {error}），可能已被其他程序占用。'
        return ''

    def run(self):
        msg = W.MSG()
        # Create this thread's message queue before accepting registration requests.
        user32.PeekMessageW(C.byref(msg), None, 0, 0, 0)
        try:
            while True:
                try:
                    command = self.commands.get_nowait()
                except queue.Empty:
                    command = None
                if command:
                    if command[0] == 'quit':
                        break
                    _, codes, event, result = command
                    for ident in (1, 2):
                        user32.UnregisterHotKey(None, ident)
                    failure = self.register(codes)
                    if failure:
                        if self.current:
                            rollback = self.register(self.current)
                            if rollback:
                                failure += ' 旧快捷键也未能恢复，请使用界面按钮。'
                    else:
                        self.current = codes
                    result.append(failure)
                    event.set()
                while user32.PeekMessageW(C.byref(msg), None, 0, 0, 1):
                    if msg.message == 0x312:
                        self.callback('start' if msg.wParam == 1 else 'stop')
                time.sleep(.015)
        finally:
            for ident in (1, 2):
                user32.UnregisterHotKey(None, ident)


def write_json(path, value):
    path = Path(path)
    payload = json.dumps(value, ensure_ascii=False, indent=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    # HGFS resolves the guest UNC name to a longer host path. Appending the
    # target's hash plus PID/thread/time exceeded that backend's path budget.
    # An exclusively created short name preserves same-directory replacement.
    descriptor, temporary = tempfile.mkstemp(prefix='.rj-', suffix='.tmp', dir=path.parent)
    temp = Path(temporary)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            stream.write(payload)
        # Antivirus and HGFS readers can briefly deny replacement of an open file.
        for attempt in range(30):
            try:
                os.replace(temp, path)
                return
            except OSError:
                if attempt < 29:
                    time.sleep(.05)
        # Retain the existing HGFS fallback for filesystems without replacement.
        path.write_text(payload, encoding='utf-8')
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass


class Logger:
    def __init__(self, callback=None):
        self.callback = callback
        self.lock = threading.Lock()

    def __call__(self, message):
        line = time.strftime('%Y-%m-%d %H:%M:%S ') + message
        with self.lock:
            with (DATA / 'helper.log').open('a', encoding='utf-8') as stream:
                stream.write(line + '\n')
        if self.callback:
            self.callback(line)


def run_cli(args):
    log = Logger()
    gate, flow = Gate(), None
    try:
        ocr = OCR()
        if args.ocr_image:
            from PIL import Image
            with Image.open(args.ocr_image) as image:
                rows = ocr.read(image.convert('RGB'))
            result = {'status': 'ok', 'rows': [vars(r) for r in rows]}
        else:
            settings = {**DEFAULTS, **default_input_files()}
            try:
                settings.update(json.loads((BASE / 'settings.json').read_text(encoding='utf-8-sig')))
            except FileNotFoundError:
                pass
            settings['profile'] = args.profile
            if args.mode:
                settings['mode'] = args.mode
            for key in ('emails_path', 'codes_path', 'username_path', 'password_path'):
                if getattr(args, key, None):
                    settings[key] = getattr(args, key)
            flow = CombinedWorkflow(ocr, gate, log, settings)
            result = flow.run()
            flow.evidence('last-success')
    except Cancelled as exc:
        result = {'status': 'stopped', 'message': str(exc)}
    except Exception as exc:
        result = {'status': 'failed', 'message': str(exc), 'traceback': traceback.format_exc(),
                  'actions': flow.actions if flow else []}
        if flow:
            flow.evidence()
        log(str(exc))
    write_json(args.report or DATA / 'last-result.json', result)
    return 0 if result['status'] in ('ok', 'completed') else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ocr-image')
    parser.add_argument('--run-once', action='store_true')
    parser.add_argument('--profile', default='1')
    parser.add_argument('--report')
    parser.add_argument('--auto-start', action='store_true')
    parser.add_argument('--simprint-smoke-report')
    parser.add_argument('--simprint-root', default='auto')
    parser.add_argument('--nex-check-report')
    parser.add_argument('--nex-user-data-dir', default='auto')
    parser.add_argument('--nex-api-port', default='auto')
    parser.add_argument('--nex-team-id', default='auto')
    parser.add_argument('--nex-open-check', action='store_true')
    parser.add_argument('--guest-agent', action='store_true')
    parser.add_argument('--bridge-worker', nargs=2, metavar=('BATCH_ID', 'INDEX'))
    parser.add_argument('--stop-guest-agent', action='store_true')
    parser.add_argument('--mode', choices=['all', 'github', 'oauth', 'cache'])
    parser.add_argument('--emails-path')
    parser.add_argument('--codes-path')
    parser.add_argument('--username-path')
    parser.add_argument('--password-path')
    args = parser.parse_args()
    if args.nex_check_report:
        from nex_check import run_check
        return run_check(args)
    if args.simprint_smoke_report:
        from simprint_smoke import run_smoke
        try:
            from browser_backend import resolve_root
            run_smoke(resolve_root({'simprint_root': args.simprint_root}), Path(args.simprint_smoke_report))
            return 0
        except Exception:
            # The deployment script reads the neutral smoke report. Never open
            # a modal GUI on a command-line failure and leave setup hanging.
            return 1
    if args.bridge_worker:
        from multi_window import run_worker
        return run_worker(args.bridge_worker[0], int(args.bridge_worker[1]))
    if args.guest_agent:
        from vm_bridge import run_guest_agent
        return run_guest_agent()
    if args.stop_guest_agent:
        from vm_bridge import Bridge
        Bridge().send('shutdown')
        return 0
    if args.ocr_image or args.run_once:
        return run_cli(args)
    mutex = kernel32.CreateMutexW(None, False, 'Local\\CodexRoxyCacheHelper_20261203')
    if C.get_last_error() == 183:
        user32.MessageBoxW(None, '助手已经在运行，请使用已打开的窗口。', 'Roxy 清缓存助手', 0x40)
        return 0
    try:
        from automation_gui import App
        App(args.auto_start).run()
    finally:
        kernel32.CloseHandle(mutex)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        (DATA / 'startup-error.txt').write_text(traceback.format_exc(), encoding='utf-8')
        user32.MessageBoxW(None, '启动失败，详细信息已写入 data\\startup-error.txt。', 'Roxy 清缓存助手', 0x10)
        raise
