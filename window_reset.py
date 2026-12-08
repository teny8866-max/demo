"""Back up and retire exactly one idle window's current task, never its history."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import shutil
from datetime import datetime, timedelta, timezone

from roxy_helper import Gate, WorkflowError, write_json

CURRENT_FILES = ('github-session.json', 'github-preparation.json', 'pickup-progress.json',
                 'restriction-reopen.json', 'manual-completion.json', 'user-abandoned.json', 'last-result.json')
HEX32 = re.compile(r'[0-9a-f]{32}')
HEX64 = re.compile(r'[0-9a-f]{64}')


def _load(path):
    if not path.exists():
        return {}
    value = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(value, dict):
        raise WorkflowError('此窗口的任务记录无法读取，未清理其他数据。')
    return value


def reset_window_task(root, profile, expected, reset_id, *, mailbox_root=None):
    from multi_window import profile_data_directory, profile_execution_lock
    from mailbox_invalid import disable_mailbox
    if (not isinstance(profile, str) or not profile.strip() or len(profile) > 120
            or re.search(r'[\x00-\x1f\x7f]', profile) or not isinstance(reset_id, str)
            or not HEX32.fullmatch(reset_id) or not isinstance(expected, dict)
            or expected.get('profile') != profile or not HEX32.fullmatch(str(expected.get('round_id')))):
        raise WorkflowError('单窗口清理缺少准确窗口和原轮次，未修改任务。')
    root = Path(root).resolve()
    allocator = Path(mailbox_root).resolve() if mailbox_root is not None else root
    directory = profile_data_directory(root, profile)
    receipt_path = root / 'window-reset-receipts' / (reset_id + '.json')
    with profile_execution_lock(profile, Gate(), timeout=0):
        receipt = _load(receipt_path)
        if receipt:
            if receipt.get('profile') != profile or receipt.get('expected') != expected:
                raise WorkflowError('单窗口清理回执与原任务不同，已停止。')
            return receipt
        workflow_path = directory / 'workflow-progress.json'
        workflow = _load(workflow_path)
        recovering = workflow.get('reset_id') == reset_id and workflow.get('status') == 'abandoned'
        if not recovering and any(workflow.get(key) != expected.get(key) for key in ('profile', 'round_id', 'status', 'current')):
            raise WorkflowError('此窗口的任务已变化，请重新选择窗口后清理。')
        if workflow.get('status') not in ('failed', 'stopped', 'running', 'abandoned'):
            raise WorkflowError('仅可清理已停止或失败窗口的当前任务。')
        backup = directory / 'task-backups' / reset_id
        plan_path = backup / 'reset-plan.json'
        plan = _load(plan_path)
        if recovering and not plan:
            raise WorkflowError('清理回执缺少原备份，请保留记录后核对。')
        if plan:
            if plan.get('expected') != expected or plan.get('profile') != profile:
                raise WorkflowError('清理备份属于其他任务，未覆盖。')
        else:
            key = None
            kind = workflow.get('source_mode', 'mailbox')
            for name in ('github-session.json', 'github-preparation.json'):
                binding = _load(directory / name)
                if binding.get('profile') != profile or binding.get('workflow_round_id') != workflow['round_id']:
                    continue
                candidate = binding.get('pickup_code_hash')
                if not isinstance(candidate, str) or not HEX64.fullmatch(candidate):
                    continue
                kind = binding.get('source_kind', kind)
                if kind == 'mailbox':
                    key = candidate
                elif kind == 'pickup':
                    from pickup_source import read_binding
                    delivered = read_binding(allocator, candidate)
                    if delivered['profile'] != profile or delivered['round_id'] != workflow['round_id']:
                        raise WorkflowError('当前邮箱属于其他窗口或轮次，未停用。')
                    key = delivered['email_hash']
                break
            backup.mkdir(parents=True, exist_ok=True)
            files = []
            for name in ('workflow-progress.json',) + CURRENT_FILES:
                source = directory / name
                if source.is_file():
                    shutil.copy2(source, backup / name)
                    raw = source.read_bytes()
                    if (backup / name).read_bytes() != raw:
                        raise WorkflowError('单窗口备份未完成，未清理当前任务。')
                    files.append({'name': name, 'sha256': hashlib.sha256(raw).hexdigest()})
            plan = {'version': 1, 'profile': profile, 'expected': expected, 'files': files,
                    'mailbox_hash': key, 'source_kind': kind, 'reset_id': reset_id}
            write_json(plan_path, plan)
        if plan.get('mailbox_hash'):
            # Write permanent exclusion before retiring the old session. Cost,
            # OTP boundaries, account records and all other windows stay intact.
            disable_mailbox(allocator, plan['mailbox_hash'], profile, workflow['round_id'])
        for name in CURRENT_FILES:
            (directory / name).unlink(missing_ok=True)
        cleared = {**workflow, 'status': 'abandoned', 'current': None,
                   'steps': {}, 'reset_id': reset_id,
                   'message': '已备份并清理此窗口旧任务，旧邮箱永久停用，准备下一未用条目。'}
        write_json(workflow_path, cleared)
        receipt = {'version': 1, 'status': 'cleared', 'profile': profile, 'expected': expected,
                   'reset_id': reset_id, 'mailbox_hash': plan.get('mailbox_hash'),
                   'source_kind': plan['source_kind'], 'history_preserved': True, 'costs_preserved': True,
                   'cleared_at': datetime.now(timezone(timedelta(hours=8))).isoformat()}
        write_json(receipt_path, receipt)
        return receipt
