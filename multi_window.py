"""Isolated per-profile workflow processes supervised by the VM bridge agent.

Only signed requests create workers. Browser/session journals remain isolated by
profile; mailbox allocation and the host export/OAuth queues share their existing
atomic stores. Cancellation stops workers without closing their browser windows.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W

from roxy_helper import BASE, DATA, Cancelled, Gate, Logger, WorkflowError


MAX_WINDOWS = 10


@contextmanager
def profile_execution_lock(profile, gate, *, timeout=None):
    """Serialize the same profile across batch workers and ordinary executions."""
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.argtypes = (C.c_void_p, W.BOOL, W.LPCWSTR)
    kernel.CreateMutexW.restype = W.HANDLE
    kernel.WaitForSingleObject.argtypes = (W.HANDLE, W.DWORD)
    kernel.WaitForSingleObject.restype = W.DWORD
    kernel.ReleaseMutex.argtypes = (W.HANDLE,)
    kernel.CloseHandle.argtypes = (W.HANDLE,)
    identity = hashlib.sha256(profile.strip().casefold().encode('utf-8')).hexdigest()
    handle = kernel.CreateMutexW(None, False, 'Local\\RoxyProfileWorkflow_' + identity)
    if not handle:
        raise WorkflowError('无法锁定目标窗口，请停止重复任务后续办。')
    acquired = False
    deadline = None if timeout is None else time.monotonic() + timeout
    try:
        while not acquired:
            gate.check()
            result = kernel.WaitForSingleObject(handle, 100)
            if result in (0, 128):
                acquired = True
            elif result != 258:
                raise WorkflowError('目标窗口执行锁异常，未继续发送操作。')
            if not acquired and deadline is not None and time.monotonic() >= deadline:
                raise WorkflowError('目标窗口执行端尚未退出，已保留当前检查点。')
        yield
    finally:
        if acquired:
            kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)


def validated_profiles(settings):
    values = settings.get('profiles')
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_WINDOWS:
        raise ValueError('并发窗口数量必须为 1 到 10。')
    result = []
    for value in values:
        if (not isinstance(value, str) or not value.strip() or len(value.strip()) > 120
                or re.search(r'[\x00-\x1f\x7f]', value)):
            raise ValueError('请填写每个目标窗口的准确名称，名称不能留空或包含换行。')
        result.append(value.strip())
    if len({value.casefold() for value in result}) != len(result):
        raise ValueError('并发目标窗口名称不能重复。')
    return result


def profile_data_directory(root, profile):
    return Path(root) / 'profiles' / hashlib.sha256(profile.encode('utf-8')).hexdigest()


def batch_path(bridge, kind, ident, index=None):
    if re.fullmatch(r'[0-9a-f]{32}', str(ident)) is None:
        raise ValueError('并发任务标识无效。')
    if index is None:
        return bridge.root / kind / (ident + '.json')
    if type(index) is not int or not 0 <= index < MAX_WINDOWS:
        raise ValueError('并发窗口编号无效。')
    return bridge.root / kind / ident / (str(index) + '.json')


def publish_progress(bridge, ident, index, profile, value):
    # Only workflow state, never the mailbox response or secret/session files.
    public = {'profile': profile, 'index': index,
              'status': value.get('status', 'running'), 'current': value.get('current'),
              'message': value.get('message', '')}
    public['execution_id'] = ident
    for key in ('round_id', 'worker_pid', 'worker_started_at', 'worker_finished_at'):
        if key in value:
            public[key] = value[key]
    bridge.save(batch_path(bridge, 'batch-progress', ident, index), public)


def _safe_log(log, message):
    """A diagnostic sink must never turn one window error into a batch stop."""
    if log is None:
        return
    try:
        log(message)
    except Exception:
        pass


def _safe_publish_progress(bridge, ident, index, profile, value, log=None):
    """Publish one window's state without coupling it to sibling workers."""
    try:
        publish_progress(bridge, ident, index, profile, value)
        return True
    except Exception as exc:
        _safe_log(log, f'[{profile}] 窗口进度写入失败；不影响其他窗口继续：{type(exc).__name__}。')
        return False


def _safe_save_window_result(bridge, ident, index, profile, result, log=None):
    """Persist one terminal result; a per-window I/O error remains per-window."""
    try:
        bridge.save(batch_path(bridge, 'batch-results', ident, index),
                    {'id': ident, 'index': index, 'profile': profile, 'result': result})
        return True
    except Exception as exc:
        _safe_log(log, f'[{profile}] 窗口结果写入失败；其他窗口继续：{type(exc).__name__}。')
        return False


def _safe_interrupted_profile_result(bridge, ident, index, profile, status='failed',
                                     reason='worker_exit', *, message=None, log=None):
    """Build a terminal row even when checkpoint repair for one profile fails."""
    try:
        return interrupted_profile_result(bridge, ident, index, profile, status, reason,
                                          message=message)
    except Exception as exc:
        _safe_log(log, f'[{profile}] 窗口检查点收尾失败；已生成隔离失败结果：{type(exc).__name__}。')
        return {'profile': profile, 'status': status,
                'message': message or '此窗口收尾未完成，已保留可见进度；其他窗口继续。',
                'actions': [], 'execution_id': ident,
                'interruption_reason': reason, 'checkpoint_preserved': True}


class WorkerGate(Gate):
    def __init__(self, bridge, ident, index, profile):
        super().__init__()
        self.bridge, self.ident, self.index, self.profile = bridge, ident, index, profile
        self.last_checked, self.last_lease_update, self.lease_signature = 0, time.monotonic(), None
        self.worker_metadata = {'worker_pid': os.getpid(),
                                'worker_started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}

    @property
    def progress(self):
        return getattr(self, '_progress', None)

    @progress.setter
    def progress(self, tracker):
        self._progress = tracker
        tracker.value.update(execution_id=self.ident, **self.worker_metadata)
        def publish(value):
            value.update(execution_id=self.ident, **self.worker_metadata)
            publish_progress(self.bridge, self.ident, self.index, self.profile, value)
        tracker.callback = publish
        tracker.write()

    def check(self):
        now = time.monotonic()
        # HGFS/MUP was on the actual crash path while opening a lease file.
        # One read per second retains the 15s safety lease without repeatedly
        # opening the same shared control files at every cancellation check.
        if now - self.last_checked >= 1:
            self.last_checked = now
            profile_stop=self.bridge.root/'profile-stops'/(hashlib.sha256(self.profile.encode()).hexdigest()+'.json')
            if profile_stop.is_file():
                try:
                    stop=self.bridge.read(profile_stop)
                    current=getattr(self,'_progress',None)
                    if (stop.get('stop') is True and stop.get('profile')==self.profile and stop.get('execution_id')==self.ident
                            and current and stop.get('round_id')==current.value.get('round_id')):
                        self.stop()
                except (OSError,ValueError,KeyError):
                    self.stop()
            stopped = batch_path(self.bridge, 'batch-stops', self.ident)
            if stopped.is_file():
                try:
                    stop = self.bridge.read(stopped)
                    if stop.get('id') == self.ident and stop.get('stop') is True:
                        self.stop()
                except (OSError, ValueError, KeyError):
                    # A corrupted signed control channel cannot authorize input.
                    self.stop()
            try:
                lease = self.bridge.read(self.bridge.root / 'leases' / (self.ident + '.json'))
                signature = (lease.get('id'), lease.get('sequence'))
                if signature[0] == self.ident and signature != self.lease_signature:
                    self.lease_signature, self.last_lease_update = signature, now
            except (OSError, ValueError, KeyError):
                pass
            if now - self.last_lease_update > 15:
                self.stop()
        super().check()

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while True:
            self.check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self.event.wait(min(.15, remaining))

    def step(self, name):
        super().step(name)


def interrupted_profile_result(bridge, ident, index, profile, status='failed',
                               reason='worker_exit', *, directory=None, message=None):
    """Terminalize only this execution's checkpoint; never reuse an older result."""
    from roxy_helper import write_json
    directory = Path(directory) if directory is not None else profile_data_directory(bridge.root.parent, profile)
    message = message or '此窗口执行端已中断，邮箱与账号资料保留；请核对原任务后继续。'
    result = {'profile': profile, 'status': status, 'message': message,
              'actions': [], 'execution_id': ident, 'interruption_reason': reason}
    workflow = directory / 'workflow-progress.json'
    try:
        # An already resumed successor owns the same OS mutex. Do not wait for
        # it or let an older batch replace its current checkpoint.
        with profile_execution_lock(profile, Gate(), timeout=0):
            value = json.loads(workflow.read_text(encoding='utf-8-sig'))
            if (not isinstance(value, dict) or value.get('profile') != profile
                    or value.get('execution_id') != ident):
                return result
            round_id = value.get('round_id')
            result.update(current_step=value.get('current'), round_id=round_id, workflow_round_id=round_id)
            for key in ('worker_pid', 'worker_started_at'):
                if key in value:
                    result[key] = value[key]
            result['worker_finished_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            previous = {}
            try:
                previous = json.loads((directory / 'last-result.json').read_text(encoding='utf-8-sig'))
            except (OSError, ValueError):
                pass
            if (isinstance(previous, dict) and previous.get('profile') == profile
                    and previous.get('execution_id') == ident and previous.get('round_id') == round_id):
                if previous.get('status') in ('completed', 'failed', 'stopped'):
                    return previous
                for key in ('email', 'pickup_url', 'username', 'repo_url', 'account_output_file', 'code_hash'):
                    if key in previous:
                        result[key] = previous[key]
            if value.get('status') != 'running':
                # Preserve completed/abandoned or manually reviewed records.
                result['checkpoint_preserved'] = True
                return result
            value.update(status=status, message=message, interruption_reason=reason,
                         worker_finished_at=result['worker_finished_at'])
            step = (value.get('steps') or {}).get(value.get('current'))
            if isinstance(step, dict) and step.get('status') == 'running':
                step.update(status=status, message=message, finished_at=time.strftime('%Y-%m-%d %H:%M:%S'))
            history = value.setdefault('history', [])
            if isinstance(history, list):
                history.append({'step': value.get('current'), 'event': 'interrupted', 'reason': reason,
                                'execution_id': ident, 'time': time.strftime('%Y-%m-%d %H:%M:%S')})
                value['history'] = history[-500:]
            write_json(workflow, value)
            # A crash before OTP input can release only a verified same-round
            # mailbox. OTP write-ahead/registered records remain occupied.
            try:
                from mailbox_annotations import release_unregistered_mailbox
                from mailbox_source import MailboxStore, lifecycle_record
                allocator = Path(getattr(bridge, 'mailbox_root', bridge.root.parent))
                for binding_name in ('github-session.json', 'github-preparation.json'):
                    try:
                        binding = json.loads((directory / binding_name).read_text(encoding='utf-8-sig'))
                    except (OSError, ValueError):
                        continue
                    key = binding.get('pickup_code_hash')
                    if (binding.get('profile') == profile and binding.get('source_kind') == 'mailbox'
                            and binding.get('workflow_round_id') == round_id and isinstance(key, str)):
                        store = MailboxStore(allocator)
                        if lifecycle_record(allocator, key) is None:
                            store.set_lifecycle(key, profile, 'reserved', round_id=round_id)
                        release_unregistered_mailbox({'profile': profile, 'workflow_round_id': round_id},
                                                     key, directory=allocator)
                        break
            except (OSError, ValueError, TypeError, RuntimeError, WorkflowError):
                result['mailbox_release_pending'] = True
            write_json(directory / 'last-result.json', result)
    except WorkflowError:
        result.update(checkpoint_preserved=True, retry_checkpoint=True)
    except (OSError, ValueError, TypeError):
        # Failure to repair a checkpoint must still terminate the supervisor's
        # UI job and must never trigger a new mailbox selection.
        result['checkpoint_preserved'] = True
    return result


def run_worker(ident, index):
    """EXE --bridge-worker entry. Its runtime environment is set before import."""
    from vm_bridge import Bridge
    bridge = Bridge()
    request = bridge.read(batch_path(bridge, 'batch-requests', ident))
    if request.get('id') != ident or request.get('command') != 'batch_worker':
        raise ValueError('并发执行配置无法校验。')
    profiles = validated_profiles(request['settings'])
    if type(index) is not int or not 0 <= index < len(profiles):
        raise ValueError('并发窗口编号无效。')
    profile = profiles[index]
    expected = profile_data_directory(bridge.root.parent, profile)
    if DATA.resolve() != expected.resolve():
        raise ValueError('并发工作目录与目标窗口不匹配。')
    settings = {**request['settings'], 'profile': profile, 'parallel_enabled': False,
                'window_index': index, 'window_count': len(profiles)}
    slots = settings.get('profile_slots') or {name: slot for slot, name in enumerate(profiles)}
    slot = slots.get(profile)
    if type(slot) is not int or not 0 <= slot < MAX_WINDOWS:
        raise ValueError('目标窗口的排列位置无效，请重新保存窗口列表。')
    settings['layout_slot'] = slot
    gate = WorkerGate(bridge, ident, index, profile)
    events = bridge.root / 'batch-events' / ident / (str(index) + '.jsonl')
    events.parent.mkdir(parents=True, exist_ok=True)

    def event(message):
        with events.open('a', encoding='utf-8', newline='\n') as stream:
            stream.write(json.dumps({'message': message}, ensure_ascii=False) + '\n')

    log = Logger(event)
    log(f'独立执行端已启动（PID {os.getpid()}）；目标窗口：{profile}。')
    publish_progress(bridge, ident, index, profile,
                     {'status': 'running', 'current': None, **gate.worker_metadata})
    interrupted = None
    interruption_status = 'failed'
    try:
        from flow_progress import execute
        result = execute(settings, gate, log)
        if (not isinstance(result, dict) or result.get('profile') != profile
                or result.get('status') not in ('completed', 'failed', 'stopped')
                or result.get('execution_id', ident) != ident
                or gate.progress and result.get('round_id') != gate.progress.value.get('round_id')):
            interrupted = 'invalid_worker_result'
    except Cancelled:
        interrupted, interruption_status = 'worker_cancelled', 'stopped'
    except Exception:
        interrupted = 'worker_exception'
    if interrupted:
        result = interrupted_profile_result(bridge, ident, index, profile, interruption_status, interrupted)
    result['execution_id'] = ident
    result.update(**gate.worker_metadata,
                  worker_finished_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    if gate.progress and result.get('round_id') == gate.progress.value.get('round_id'):
        from roxy_helper import write_json
        write_json(DATA / 'last-result.json', result)
    log(f'独立执行端结束（PID {os.getpid()}）；结果：{result["status"]}。')
    publish_progress(bridge, ident, index, profile,
                     {'status': result['status'], 'current': result.get('current_step'),
                      'message': result.get('message', ''), **gate.worker_metadata,
                      'worker_finished_at': result['worker_finished_at']})
    bridge.save(batch_path(bridge, 'batch-results', ident, index),
                {'id': ident, 'index': index, 'profile': profile, 'result': result})
    return 0


def worker_command(ident, index):
    if getattr(sys, 'frozen', False):
        return [sys.executable, '--bridge-worker', ident, str(index)]
    return [sys.executable, str(BASE / 'roxy_helper.py'), '--bridge-worker', ident, str(index)]


def worker_environment(bridge, profile):
    environment = dict(os.environ)
    directory = profile_data_directory(bridge.root.parent, profile)
    directory.mkdir(parents=True, exist_ok=True)
    environment.update(ROXY_DATA_DIR=str(directory),
                       ROXY_MAILBOX_DATA_DIR=str(getattr(bridge, 'mailbox_root', bridge.root.parent)),
                       ROXY_BRIDGE_DIR=str(bridge.root), TEMP=str(directory), TMP=str(directory))
    return environment


def _read_worker_events(bridge, ident, index, offset, log, profile):
    path = bridge.root / 'batch-events' / ident / (str(index) + '.jsonl')
    if not path.is_file():
        return offset
    try:
        with path.open('rb') as stream:
            stream.seek(offset)
            while True:
                raw = stream.readline()
                if not raw or not raw.endswith(b'\n'):
                    return offset
                event = json.loads(raw.decode('utf-8'))
                # Advance the offset before invoking the diagnostic callback.
                # A broken UI/log sink must not make this window's event replay
                # escape into the batch supervisor.
                offset = stream.tell()
                try:
                    log('[' + profile + '] ' + event['message'])
                except Exception:
                    pass
    except (OSError, ValueError, KeyError):
        return offset


def aggregate_results(windows):
    statuses = [value['status'] for value in windows]
    status = ('completed' if all(value == 'completed' for value in statuses) else
              'failed' if 'failed' in statuses else 'stopped')
    return {'status': status, 'windows': windows, 'actions': [],
            'message': f'并发任务结束：{sum(value == "completed" for value in statuses)}/{len(windows)} 个窗口完成。'}


def run_batch(bridge, ident, settings, gate, log):
    """Supervise isolated workers; one child startup/flow failure is per-profile."""
    profiles = validated_profiles(settings)
    bridge.save(batch_path(bridge, 'batch-requests', ident),
                {'id': ident, 'command': 'batch_worker', 'settings': settings})
    workers, offsets, stopped_at = [None] * len(profiles), {}, None
    startup_results = {}
    poll_failures = {}
    launch_failed = False
    cancellation_requested = False

    def worker_running(index, profile):
        process = workers[index]
        if process is None:
            return False
        try:
            return process.poll() is None
        except Exception as exc:
            # A process-handle error belongs to that profile. Retire only this
            # worker and let the remaining handles keep being supervised.
            if index not in poll_failures:
                poll_failures[index] = type(exc).__name__
                _safe_log(log, f'[{profile}] 执行端状态读取失败；只停止此窗口：{type(exc).__name__}。')
                try:
                    process.terminate()
                except Exception:
                    pass
            return False

    def any_workers_running():
        # Evaluate every process handle each pass; ``any(generator)`` alone
        # short-circuits at the first live worker and can hide another worker's
        # process-handle failure until much later.
        states = [worker_running(index, profile) for index, profile in enumerate(profiles)]
        return any(states)

    for index, profile in enumerate(profiles):
        if gate.event.is_set():
            cancellation_requested = True
            for pending_index in range(index, len(profiles)):
                pending_profile = profiles[pending_index]
                result = {'profile': pending_profile, 'status': 'stopped',
                          'message': '批次在此窗口启动前收到全局停止请求；未启动此窗口。',
                          'actions': [], 'execution_id': ident}
                startup_results[pending_index] = result
                _safe_save_window_result(bridge, ident, pending_index, pending_profile, result, log)
                _safe_publish_progress(bridge, ident, pending_index, pending_profile,
                                       {'status': 'stopped', 'message': result['message']}, log)
            break
        _safe_publish_progress(bridge, ident, index, profile,
                               {'status': 'pending', 'message': '独立执行端正在启动。'}, log)
        try:
            process = subprocess.Popen(worker_command(ident, index), cwd=str(BASE),
                                       env=worker_environment(bridge, profile),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL,
                                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            workers[index] = process
            pid = getattr(process, 'pid', None)
            if type(pid) is int:
                _safe_log(log, f'[{profile}] 已启动独立进程 PID {pid}；管理器操作排队，浏览器流程分别执行。')
        except Exception:
            # A single process creation failure must not cancel already-running
            # profiles or prevent later profiles in this batch from starting.
            launch_failed = True
            message = '此窗口独立执行端无法启动；其他窗口继续运行，可单独从断点续办。'
            result = {'profile': profile, 'status': 'failed', 'message': message,
                      'actions': [], 'execution_id': ident, 'interruption_reason': 'worker_start_failed'}
            startup_results[index] = result
            _safe_save_window_result(bridge, ident, index, profile, result, log)
            _safe_publish_progress(bridge, ident, index, profile,
                                   {'status': 'failed', 'message': message}, log)
            _safe_log(log, f'[{profile}] 独立执行端启动失败；其他窗口继续。')
    try:
        while any_workers_running():
            if gate.event.is_set() and stopped_at is None:
                stopped_at = time.monotonic()
                bridge.save(batch_path(bridge, 'batch-stops', ident), {'id': ident, 'stop': True})
            for index, profile in enumerate(profiles):
                if workers[index] is not None:
                    try:
                        offsets[index] = _read_worker_events(
                            bridge, ident, index, offsets.get(index, 0), log, profile)
                    except Exception as exc:
                        # Event observation is best effort. The child process
                        # and its checkpoint remain independent of the logger.
                        _safe_log(log, f'[{profile}] 事件读取失败，继续等待该窗口：{type(exc).__name__}。')
            if stopped_at is not None and time.monotonic() - stopped_at > 20:
                for process in workers:
                    if process is not None:
                        try:
                            if process.poll() is None:
                                process.terminate()
                        except Exception:
                            pass
            time.sleep(.15)
    except Exception:
        # This is a batch-supervisor/bridge failure, not a child workflow error;
        # fail closed because workers can no longer receive valid cancellation
        # or publication state.
        cancellation_requested = gate.event.is_set()
        launch_failed = not cancellation_requested
        gate.stop()
        bridge.save(batch_path(bridge, 'batch-stops', ident), {'id': ident, 'stop': True})
        deadline = time.monotonic() + 20
        while any_workers_running() and time.monotonic() < deadline:
            time.sleep(.15)
        for index, process in enumerate(workers):
            if process is not None and worker_running(index, profiles[index]):
                try:
                    process.terminate()
                except Exception:
                    pass
        _safe_log(log, '并发监督或桥接通道异常，已停止尚在运行的窗口；各窗口检查点已保留。')
    finally:
        for process in workers:
            if process is None:
                continue
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except Exception:
                    pass
            except Exception:
                # A broken child handle must not suppress sibling results.
                try:
                    process.kill()
                except Exception:
                    pass
    windows = []
    for index, profile in enumerate(profiles):
        if index in startup_results:
            result = startup_results[index]
            _safe_publish_progress(bridge, ident, index, profile,
                                   {'status': result['status'], 'current': None,
                                    'message': result.get('message', '')}, log)
            windows.append(result)
            continue
        if index in poll_failures:
            result = _safe_interrupted_profile_result(
                bridge, ident, index, profile, 'failed', 'worker_poll_failed',
                message='此窗口执行端状态无法读取，已隔离停止；其他窗口继续运行。', log=log)
            _safe_save_window_result(bridge, ident, index, profile, result, log)
            _safe_publish_progress(bridge, ident, index, profile,
                                   {'status': 'failed', 'message': result['message']}, log)
            windows.append(result)
            continue
        try:
            _read_worker_events(bridge, ident, index, offsets.get(index, 0), log, profile)
        except Exception as exc:
            _safe_log(log, f'[{profile}] 最终事件读取失败；继续收尾该窗口：{type(exc).__name__}。')
        try:
            row = bridge.read(batch_path(bridge, 'batch-results', ident, index))
            if (not isinstance(row, dict) or row.get('id') != ident
                    or row.get('index') != index or row.get('profile') != profile):
                raise ValueError('Batch result mismatch.')
            result = row['result']
            if (not isinstance(result, dict) or result.get('profile') != profile
                    or result.get('status') not in ('completed', 'failed', 'stopped')):
                raise ValueError('Batch result mismatch.')
            if result.get('execution_id', ident) != ident:
                raise ValueError('Batch execution mismatch.')
            checkpoint = profile_data_directory(bridge.root.parent, profile) / 'workflow-progress.json'
            if checkpoint.is_file():
                current = json.loads(checkpoint.read_text(encoding='utf-8-sig'))
                if (current.get('execution_id') == ident and current.get('round_id')
                        and result.get('round_id') != current['round_id']):
                    raise ValueError('Batch round mismatch.')
        except Exception:
            stopped = gate.event.is_set() and not launch_failed
            message = '此窗口执行端已退出，检查点与浏览器保留，可显式续办。'
            result = _safe_interrupted_profile_result(
                bridge, ident, index, profile, 'stopped' if stopped else 'failed',
                'worker_exit', message=message, log=log)
            _safe_save_window_result(bridge, ident, index, profile, result, log)
        if not isinstance(result, dict):
            result = _safe_interrupted_profile_result(
                bridge, ident, index, profile, 'failed', 'invalid_worker_result', log=log)
        _safe_publish_progress(bridge, ident, index, profile,
                               {'status': result.get('status', 'failed'),
                                'current': result.get('current_step'),
                                'message': result.get('message', ''),
                                **{key: result[key] for key in ('worker_pid', 'worker_started_at', 'worker_finished_at')
                                   if key in result}}, log)
        windows.append(result)
    result = aggregate_results(windows)
    if launch_failed:
        result.update(status='failed', message='有窗口独立执行端未能启动；其他窗口已继续运行，各窗口状态与检查点见窗口列表。')
    return result
