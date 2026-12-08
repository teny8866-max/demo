"""Place only the requested guest browser in its stable grid cell, without focus."""
from __future__ import annotations

import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager

from roxy_helper import WorkflowError

user32 = C.WinDLL('user32', use_last_error=True)
SWP_NOZORDER, SWP_NOACTIVATE, SWP_NOOWNERZORDER = 0x0004, 0x0010, 0x0200
PLACEMENT_FLAGS = SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER
_applied = {}


class MONITORINFO(C.Structure):
    _fields_ = [('cbSize', W.DWORD), ('rcMonitor', W.RECT), ('rcWork', W.RECT), ('dwFlags', W.DWORD)]


user32.IsWindow.argtypes = [W.HWND]
user32.IsIconic.argtypes = [W.HWND]
user32.GetWindowRect.argtypes = [W.HWND, C.POINTER(W.RECT)]
user32.GetWindowThreadProcessId.argtypes = [W.HWND, C.POINTER(W.DWORD)]
user32.MonitorFromPoint.argtypes = [W.POINT, W.DWORD]
user32.MonitorFromPoint.restype = W.HANDLE
user32.GetMonitorInfoW.argtypes = [W.HANDLE, C.POINTER(MONITORINFO)]
user32.SetWindowPos.argtypes = [W.HWND, W.HWND, C.c_int, C.c_int, C.c_int, C.c_int, W.UINT]
user32.SetWindowPos.restype = W.BOOL
if hasattr(user32, 'GetDpiForWindow'):
    user32.GetDpiForWindow.argtypes = [W.HWND]
    user32.GetDpiForWindow.restype = W.UINT
if hasattr(user32, 'SetThreadDpiAwarenessContext'):
    user32.SetThreadDpiAwarenessContext.argtypes = [C.c_void_p]
    user32.SetThreadDpiAwarenessContext.restype = C.c_void_p


@contextmanager
def physical_coordinates():
    previous = None
    setter = getattr(user32, 'SetThreadDpiAwarenessContext', None)
    if setter:
        previous = setter(C.c_void_p(-4))
    try:
        yield
    finally:
        if setter and previous:
            setter(C.c_void_p(previous))


def primary_work_area():
    """The guest OS supplies physical screen/work-area coordinates at runtime."""
    monitor = user32.MonitorFromPoint(W.POINT(0, 0), 1)
    info = MONITORINFO(cbSize=C.sizeof(MONITORINFO))
    if not monitor or not user32.GetMonitorInfoW(monitor, C.byref(info)):
        raise WorkflowError('无法读取当前系统主显示器工作区；没有修改浏览器大小。')
    rect = info.rcWork
    value = (rect.left, rect.top, rect.right, rect.bottom)
    if value[2] <= value[0] or value[3] <= value[1]:
        raise WorkflowError('当前系统工作区尺寸无效；没有修改浏览器大小。')
    return value


def quadrant_rect(work_area, slot):
    if type(slot) is not int or not 0 <= slot < 4:
        raise WorkflowError('四窗布局位置必须为 0 到 3，未移动浏览器。')
    left, top, right, bottom = work_area
    middle_x, middle_y = left + (right-left)//2, top + (bottom-top)//2
    return ((left, middle_x)[slot % 2], (top, middle_y)[slot // 2],
            (middle_x, right)[slot % 2], (middle_y, bottom)[slot // 2])


def window_rect(hwnd):
    value = W.RECT()
    if not user32.GetWindowRect(hwnd, C.byref(value)):
        raise WorkflowError('无法核对目标浏览器位置，未移动其他窗口。')
    return value.left, value.top, value.right, value.bottom


def grid_rect(work_area, slot, capacity):
    if type(capacity) is not int or not 1 <= capacity <= 10 or type(slot) is not int or not 0 <= slot < capacity:
        raise WorkflowError('窗口排列位置或数量无效。')
    if capacity <= 4:
        return quadrant_rect(work_area, slot), (2, 2)
    columns, rows = (capacity + 1) // 2, 2
    left, top, right, bottom = work_area
    column, row = slot % columns, slot // columns
    return (left+(right-left)*column//columns, top+(bottom-top)*row//rows,
            left+(right-left)*(column+1)//columns, top+(bottom-top)*(row+1)//rows), (columns, rows)


def apply_layout(hwnd, settings, gate=None, log=None):
    """Use a stable layout_slot over worker index; no resolution/focus changes.

    The caller has already authenticated this HWND against the profile. The
    stable grid never changes because another worker finishes or a
    single profile is resumed. Repeated calls for this HWND/PID/work area are
    inert, preserving any manual move since the initial placement.
    """
    controlled_execution = (settings.get('execution') in ('local', 'host') or (
        settings.get('execution') == 'guest' and settings.get('controller_execution') == 'host'))
    if not controlled_execution or settings.get('layout_enabled') is not True:
        return None
    count = settings.get('window_count', 1)
    slot = settings.get('layout_slot', settings.get('window_index', 0))
    if type(count) is not int or not 1 <= count <= 10:
        raise WorkflowError('自动排列最多支持10个浏览器。')
    if type(slot) is not int or not 0 <= slot < 10:
        raise WorkflowError('目标窗口缺少有效的排列位置，未移动浏览器。')
    slots = settings.get('profile_slots') or {}
    capacity = max([count, slot+1] + [value+1 for value in slots.values() if type(value) is int and 0 <= value < 10])
    if gate:
        gate.check()
    if not user32.IsWindow(hwnd):
        raise WorkflowError('目标浏览器句柄已失效，未移动任何窗口。')
    pid = W.DWORD()
    user32.GetWindowThreadProcessId(hwnd, C.byref(pid))
    with physical_coordinates():
        work = primary_work_area()
        desired, grid = grid_rect(work, slot, capacity)
        dpi_reader = getattr(user32, 'GetDpiForWindow', None)
        dpi = int(dpi_reader(hwnd) or 96) if dpi_reader else 96
        current = window_rect(hwnd)
        summary = {'rect': list(current), 'requested_rect': list(desired),
                   'work_area': list(work), 'dpi': dpi, 'slot': slot, 'grid': list(grid)}
        signature = (int(pid.value), slot, work, dpi, grid)
        if _applied.get(int(hwnd)) == signature:
            return {**summary, 'applied': False, 'already_applied': True}
        if user32.IsIconic(hwnd):
            # A minimized browser stays minimized. Restoring it can interrupt
            # the user's currently active verification window.
            return {**summary, 'applied': False, 'deferred_minimized': True}
        if gate:
            gate.check()
        if current != desired:
            left, top, right, bottom = desired
            if not user32.SetWindowPos(hwnd, None, left, top, right-left, bottom-top, PLACEMENT_FLAGS):
                raise WorkflowError('目标浏览器四格布局失败，未切换前台或修改分辨率。')
            current = window_rect(hwnd)
            if current != desired:
                if capacity <= 4:
                    raise WorkflowError('目标浏览器未接受四格尺寸，请保留窗口后核对；没有调整其他窗口。')
                # Some Chromium versions enforce a minimum width larger than
                # a ten-cell slot. Keep the accepted size with partial overlap;
                # layout cannot terminate a valid browser task.
                if log:
                    log('浏览器最小尺寸大于排列格，保留系统接受的尺寸继续执行。')
        if len(_applied) >= 256:
            _applied.clear()
        _applied[int(hwnd)] = signature
        if log:
            log(f'当前浏览器位置 {slot+1}/{capacity}：{desired[2]-desired[0]}×{desired[3]-desired[1]}，DPI={dpi}；未激活窗口。')
        return {**summary, 'rect': list(current), 'applied': True}
