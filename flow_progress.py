"""Persistent, inspectable workflow checkpoints. They never erase business journals."""
from __future__ import annotations
import json
from pathlib import Path
import time
import uuid

MAILBOX_FLOW_STEPS = [
    ('browser_open', '01 打开并排列目标浏览器'), ('github_human', '02 打开 GitHub 并等待人工验证'),
    ('mailbox_load', '03 读取本轮邮箱和接码 URL'),
    ('github_fill', '04 逐字段填写 GitHub 资料'), ('github_submit', '05 保留当前资料，核验并提交'),
    ('github_save', '06 尝试保存密码（可跳过）'), ('github_verify', '07 填写邮箱验证码并等待跳转'),
    ('github_login', '08 登录 GitHub'), ('github_repo', '09 创建自己的仓库（可选）'),
    ('oauth_link', '10 获取 WorkBuddy 授权链接'), ('oauth_open', '11 新标签页打开授权链接'),
    ('oauth_terms', '12 勾选服务与隐私两项条款'), ('oauth_provider', '13 通过 GitHub 继续'),
    ('oauth_authorize', '14 核对账号并点击 Authorize'), ('oauth_success', '15 确认 Login Successful'),
    ('oauth_gateway', '16 确认网关账号入库'), ('oauth_record', '17 更新账号授权状态'),
]
STEPS = [
    ('browser_open', '01 打开并排列目标浏览器'), ('github_human', '02 打开 GitHub 并等待人工验证'),
    ('pickup_prepare', '03 填写本轮提货码'), ('pickup_submit', '04 校验并领取账号'),
    ('pickup_wait', '05 核对本轮发货'), ('pickup_export', '06 读取邮箱和接码 URL'),
    ('github_fill', '07 逐字段填写 GitHub 资料'), ('github_submit', '08 核验并提交注册'),
    ('github_save', '09 尝试保存密码（可跳过）'), ('github_verify', '10 填写邮箱验证码并等待跳转'),
    ('github_login', '11 登录 GitHub'), ('github_repo', '12 创建自己的仓库（可选）'),
    ('oauth_link', '13 获取 WorkBuddy 授权链接'), ('oauth_open', '14 新标签页打开授权链接'),
    ('oauth_terms', '15 勾选服务与隐私两项条款'), ('oauth_provider', '16 通过 GitHub 继续'),
    ('oauth_authorize', '17 核对账号并点击 Authorize'), ('oauth_success', '18 确认 Login Successful'),
    ('oauth_gateway', '19 确认网关账号入库'), ('oauth_record', '20 更新账号授权状态'),
]
LABELS = {**dict(MAILBOX_FLOW_STEPS), **dict(STEPS)}


def steps_for_source(source_mode):
    return MAILBOX_FLOW_STEPS if source_mode == 'mailbox' else STEPS


def source_for_resume(settings, root):
    """Resolve the original source before the host mirrors any input file."""
    if settings.get('run_intent') != 'resume':
        return settings.get('source_mode','pickup')
    from multi_window import profile_data_directory
    profile = settings.get('profile','')
    for directory in (profile_data_directory(root,profile), Path(root)):
        try:
            workflow=json.loads((directory/'workflow-progress.json').read_text(encoding='utf-8-sig'))
            if workflow.get('profile')!=profile:continue
            if workflow.get('source_mode') in ('pickup','mailbox'):
                return workflow['source_mode']
            for name in ('github-session.json','github-preparation.json'):
                path=directory/name
                if not path.exists():continue
                row=json.loads(path.read_text(encoding='utf-8-sig'))
                if (row.get('profile')==profile and row.get('workflow_round_id')==workflow.get('round_id')
                        and row.get('source_kind') in ('pickup','mailbox')):
                    return row['source_kind']
        except (OSError,ValueError,AttributeError):
            continue
    return settings.get('source_mode','pickup')
RETIRED_CACHE_STEPS = ['cache_menu', 'cache_dialog', 'cache_select', 'cache_save']
LABELS.update({key: '旧版缓存步骤（已移除）' for key in RETIRED_CACHE_STEPS})
CACHE_STEPS = ['browser_open']
MAILBOX_STEPS = ['mailbox_load']
PICKUP_STEPS = ['pickup_prepare', 'pickup_submit', 'pickup_wait', 'pickup_export']
GITHUB_STEPS = ['github_human', 'github_fill', 'github_submit', 'github_save',
                'github_verify', 'github_login', 'github_repo']
OAUTH_STEPS = ['oauth_link', 'oauth_open', 'oauth_provider', 'oauth_terms',
               'oauth_authorize', 'oauth_success', 'oauth_gateway', 'oauth_record']
STATUS_LABELS = {'pending': '待执行', 'running': '进行中', 'completed': '已完成',
                 'failed': '未完成', 'stopped': '已停止', 'skipped': '已核对跳过',
                 'abandoned': '用户已终止'}


class StepTracker:
    def __init__(self, directory, profile='', callback=None):
        self.path = Path(directory) / 'workflow-progress.json'
        self.callback = callback
        self.value = {'version': 1, 'profile': profile, 'status': 'pending', 'current': None,
                      'steps': {key: {'status': 'pending'} for key, _ in STEPS}, 'history': []}
        if self.path.exists():
            saved = json.loads(self.path.read_text(encoding='utf-8-sig'))
            if saved.get('version') != 1:
                raise ValueError('步骤记录版本无法识别，请保留原 data 目录。')
            if saved.get('profile') == profile:
                saved['steps'] = {**self.value['steps'], **saved.get('steps', {})}
                if saved.get('current') in RETIRED_CACHE_STEPS:
                    saved['current'] = 'browser_open'
                self.value.update(saved)
        self.active = None

    def write(self):
        from roxy_helper import write_json
        write_json(self.path, self.value)
        if self.callback:
            self.callback(self.value)

    def enter(self, key):
        if key not in LABELS:
            raise ValueError('未知步骤。')
        if self.active == key:
            return
        if self.active:
            self.value['steps'][self.active].update(status='completed', finished_at=time.strftime('%Y-%m-%d %H:%M:%S'))
        self.active = key
        stamp = time.strftime('%Y-%m-%d %H:%M:%S')
        self.value.update(status='running', current=key)
        self.value['steps'][key] = {'status': 'running', 'started_at': stamp}
        self.value['history'].append({'step': key, 'event': 'started', 'time': stamp})
        self.value['history'] = self.value['history'][-500:]
        self.write()

    def skip(self, key, message):
        if self.active != key:
            self.enter(key)
        stamp = time.strftime('%Y-%m-%d %H:%M:%S')
        self.value['steps'][key].update(status='skipped', finished_at=stamp, message=message)
        self.value['history'].append({'step': key, 'event': 'skipped', 'time': stamp, 'message': message})
        self.active = None
        self.write()

    def finish(self, status, message=''):
        if self.active:
            step = self.value['steps'][self.active]
            step.update(status='completed' if status == 'completed' else status,
                        finished_at=time.strftime('%Y-%m-%d %H:%M:%S'), message=message)
            self.value['history'].append({'step': self.active, 'event': status,
                                          'time': step['finished_at'], 'message': message})
        self.value.update(status=status, message=message)
        self.write()


def execute(settings, gate, log, ocr=None):
    """Shared entry for local GUI and the invisible VM execution agent."""
    from multi_window import profile_execution_lock
    from roxy_helper import Cancelled
    try:
        with profile_execution_lock(settings['profile'], gate):
            return _execute(settings, gate, log, ocr)
    except Cancelled as exc:
        # Cancellation while waiting for a duplicate-profile lock has not
        # started a new checkpoint and must not overwrite its active owner.
        return {'status': 'stopped', 'message': str(exc), 'profile': settings['profile'], 'actions': []}


def _execute(settings, gate, log, ocr=None):
    from roxy_helper import DATA, OCR, CombinedWorkflow, AccessRestricted, Cancelled, write_json
    tracker = StepTracker(DATA, settings['profile'])
    settings = dict(settings)
    from browser_backend import configure, checkpoint_provider
    provider = settings.get('browser_provider', 'roxy')
    if (settings.get('run_intent') != 'new' and tracker.value.get('round_id')
            and checkpoint_provider(tracker.value) != provider):
        return {'status': 'failed', 'profile': settings['profile'], 'actions': [],
                'message': '原轮任务属于其他浏览器，请切回原浏览器续办；切换浏览器后可新建一轮。'}
    configure(settings)
    gate.browser_settings = settings
    if settings.get('resume_step') in RETIRED_CACHE_STEPS:
        settings['resume_step'] = 'browser_open'
    context = settings.get('resume_context')
    direct_selected = settings.get('run_intent') == 'resume' and settings.get('resume_step', 'auto') != 'auto'
    if settings.get('run_intent') != 'new' and context:
        # The button's snapshot is not an authorization token. Recheck the
        # selected local checkpoint before changing any account or workflow.
        if (not isinstance(context, dict) or context.get('profile') != settings['profile']
                or any(context.get(key) != tracker.value.get(key) for key in (
                    ('round_id',) if direct_selected else ('current', 'status', 'round_id')))):
            return {'status': 'failed', 'profile': settings['profile'], 'actions': [],
                    'message': '此窗口的步骤记录已变化，请重新选择该窗口和续办步骤。'}
    previous_current, previous_status = tracker.value.get('current'), tracker.value.get('status')
    if direct_selected and not tracker.value.get('round_id'):
        tracker.value.update(round_id=uuid.uuid4().hex, round_started_at=time.strftime('%Y-%m-%d %H:%M:%S'))
    settings['repo_enabled']=bool(settings.get('repo_enabled',tracker.value.get('repo_enabled',True)))
    tracker.value['repo_enabled']=settings['repo_enabled']
    if settings.get('run_intent') == 'new':
        tracker.value['steps'] = {key: {'status': 'pending'} for key, _ in STEPS}
        tracker.value.update(round_id=uuid.uuid4().hex, round_started_at=time.strftime('%Y-%m-%d %H:%M:%S'))
        tracker.value['source_mode'] = settings.get('source_mode', 'pickup')
    elif tracker.value.get('source_mode') in ('pickup', 'mailbox'):
        settings['source_mode'] = tracker.value['source_mode']
    else:
        for name in ('github-session.json','github-preparation.json'):
            if not (DATA/name).exists():continue
            session = json.loads((DATA/name).read_text(encoding='utf-8-sig'))
            if (session.get('profile') == settings['profile'] and session.get('source_kind') in ('mailbox', 'pickup')
                    and session.get('workflow_round_id') == tracker.value.get('round_id')):
                settings['source_mode'] = session['source_kind']
                break
    settings = {**settings, 'workflow_round_id': tracker.value.get('round_id'),
                'resume_workflow_current': previous_current, 'resume_workflow_status': previous_status}
    tracker.value['source_mode'] = settings.get('source_mode', 'pickup')
    tracker.value['browser_provider'] = provider
    tracker.value.update(status='running', current=None, message='正在开始所选步骤。')
    tracker.write()
    gate.progress = tracker
    flow = None
    try:
        gate.check()
        if ocr is None:
            log('正在加载离线中文 OCR…')
            ocr = OCR()
        gate.check()
        flow = CombinedWorkflow(ocr, gate, log, settings)
        result = flow.run()
        tracker.finish('completed')
    except AccessRestricted as exc:
        result = {'status': 'stopped', 'message': str(exc), 'pause_reason': 'access_restricted',
                  'actions': flow.actions if flow else []}
        tracker.finish('stopped', str(exc))
        log(str(exc))
    except Cancelled as exc:
        result = {'status': 'stopped', 'message': str(exc), 'actions': flow.actions if flow else []}
        tracker.finish('stopped', str(exc))
        log(str(exc))
    except Exception as exc:
        result = {'status': 'failed', 'message': str(exc), 'actions': flow.actions if flow else []}
        tracker.finish('failed', str(exc))
        log('已停止：' + str(exc))
        if flow:
            flow.evidence()
    if flow and result.get('status') in ('failed', 'stopped'):
        try:
            release = flow.release_before_otp()
            if release:
                result['mailbox_lifecycle'] = release.get('phase')
                result['mailbox_available'] = release.get('status') == 'released'
        except Exception:
            # The original failure remains visible. A failed release does not
            # authorize reuse; the durable lock is left in place for audit.
            result['mailbox_available'] = False
            log('临时邮箱占用未能安全释放，已保留记录；不会擅自换用其他邮箱。')
    # Report only this run's bound result. A failed continuation must not leave
    # unrelated mailbox/repository fields from a previous GUI run on screen.
    bound = getattr(flow, 'current_result', {}) if flow else {}
    current = dict(bound) if isinstance(bound, dict) else {}
    if flow and getattr(flow, 'signup_flow', None) and isinstance(flow.signup_flow.account.username, str):
        signup = flow.signup_flow
        current.update(username=signup.account.username)
        entry = signup.account.entry or {}
        current.update({key: entry[key] for key in ('repo_url', 'account_output_file') if key in entry})
    for key in ('email', 'pickup_url', 'username', 'repo_url', 'account_output_file', 'code_hash'):
        if key not in result and key in current:
            result[key] = current[key]
    result['profile'] = settings['profile']
    result['source_mode'] = settings.get('source_mode', 'pickup')
    result['current_step'] = tracker.value.get('current')
    if tracker.value.get('round_id'):
        result['workflow_round_id'] = tracker.value['round_id']
        result['round_id'] = tracker.value['round_id']
    write_json(DATA / 'last-result.json', result)
    if result.get('status') == 'completed' and result.get('workbuddy_authorized') is True:
        from completed_window import close_completed_window
        close_completed_window(settings, result, flow, gate, log, tracker)
        write_json(DATA / 'last-result.json', result)
    return result
