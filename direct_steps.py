"""Explicit user-selected entrypoints, without replaying earlier workflow stages."""
import json
from pathlib import Path
from urllib.parse import urlsplit

from roxy_helper import DATA, WorkflowError, write_json


def _record(directory, name, settings):
    path = Path(directory) / name
    if not path.is_file():
        return {}
    row = json.loads(path.read_text(encoding='utf-8-sig'))
    if row.get('profile') != settings['profile']:
        return {}
    if settings.get('workflow_round_id') and row.get('workflow_round_id') != settings['workflow_round_id']:
        return {}
    return row


def run_selected(flow):
    from browser_pickup import BrowserPickup, PickupStore, digest
    from github_signup import GithubSignup, GithubSignupPreparation, latest_pickup
    from mailbox_source import MailboxStore, latest_mailbox, source_directory
    from flow_progress import PICKUP_STEPS
    from roxy_helper import Workflow, mark_pickup_used

    settings = flow.settings = {**flow.settings, '_direct_step': True}
    selected = settings['resume_step']
    flow.log('按所选步骤直接开始：' + selected + '；不检查此前步骤的完成标记。')
    session = _record(DATA, 'github-session.json', settings)
    preparation = _record(DATA, 'github-preparation.json', settings)
    key = session.get('pickup_code_hash') or preparation.get('pickup_code_hash')
    result = None
    if key:
        if settings.get('source_mode') == 'mailbox':
            try:
                result = latest_mailbox(settings['profile'], directory=source_directory(), code_hash=key,
                                        round_id=settings.get('workflow_round_id'))
            except WorkflowError:
                if selected not in ('browser_open', 'github_human', 'mailbox_load'):
                    raise
        else:
            try:
                result = latest_pickup(settings['profile'], directory=DATA, code_hash=key)
            except WorkflowError:
                if selected not in ['browser_open', 'github_human'] + PICKUP_STEPS:
                    raise WorkflowError('所选步骤缺少本轮邮箱和接码URL；请先在本窗口读取它们。') from None

    if selected == 'browser_open':
        flow.cache_flow = Workflow(flow.ocr, flow.gate, flow.log, settings['profile'], settings.get('retries', 5))
        flow.cache_flow.run('browser_open')
        flow.apply_browser_layout()
        if settings.get('mode') == 'cache':
            return {'status': 'completed', 'profile': settings['profile'], 'actions': flow.actions}
        selected = 'github_human'

    carrier = None
    if selected == 'github_human':
        flow.github_preparation = GithubSignupPreparation(flow.ocr, flow.gate, flow.log,
            {**settings, 'preparation_code_hash': key})
        flow.gate.step('github_human')
        carrier = flow.github_preparation.run()
        selected = 'github_fill' if result else ('mailbox_load' if settings.get('source_mode') == 'mailbox'
                                                 else 'pickup_prepare')

    if selected == 'mailbox_load':
        flow.gate.step('mailbox_load')
        if result is None:
            result = MailboxStore(source_directory()).reserve_next(settings.get('emails_path', ''),
                settings['profile'], round_id=settings.get('workflow_round_id'))
        selected = 'github_fill'
    elif selected in PICKUP_STEPS:
        store = PickupStore()
        if key and key in store.value['entries']:
            ticket = store.select(settings.get('codes_path', ''), resume_current=True,
                                  profile=settings['profile'], code_hash=key)
        else:
            from pickup_source import reserve_next
            ticket = reserve_next(store, settings.get('codes_path', ''), settings['profile'],
                                  settings.get('workflow_round_id'), key)
        flow.pickup_flow = BrowserPickup(flow.gate, flow.log, settings['profile'], store, ticket,
            annotation_callback=lambda code_hash, account: mark_pickup_used(settings, code_hash, account,
                                                                           flow.log, flow.gate))
        flow.pickup_flow.direct_entry = True
        result = flow.bind_pickup_mailbox(flow.pickup_flow.run(selected))
        selected = 'github_fill'

    if not result:
        raise WorkflowError('所选步骤缺少本轮邮箱和接码URL；请先在本窗口读取它们。')
    flow.current_result = dict(result)
    if carrier:
        carrier.update(pickup_code_hash=result['code_hash'], stage='ready')
        write_json(DATA / 'github-preparation.json', carrier)
    # Bind the actual input for this step; no previous GitHub/repository stage
    # is required merely to execute an OAuth action.
    write_json(DATA / 'github-session.json', {
        'profile': settings['profile'], 'email_hash': digest(result['email'].lower()),
        'pickup_code_hash': result['code_hash'], 'source_kind': settings.get('source_mode', 'pickup'),
        'workflow_round_id': settings.get('workflow_round_id'),
        'target_id': (carrier or session).get('target_id'), 'stage': 'running'})
    signup_settings = {**settings, 'resume_step': selected}
    flow.signup_flow = GithubSignup(flow.ocr, flow.gate, flow.log, signup_settings, result,
                                    preparation=carrier)
    return flow.signup_flow.run()


def connect_selected_github(flow):
    from browser_pickup import browser_info, local_json, CDP
    from github_signup import BrowserScreen, page_creation_parameters, show_page_if_allowed
    import time

    selected = flow.settings['resume_step']
    flow.info = browser_info(flow.settings['profile'], flow.gate)
    flow.screen = flow.screen or BrowserScreen(flow.info['hwnd'], flow.gate, flow.log)
    paths = {'github_fill': '/signup', 'github_submit': '/signup', 'github_save': '/account_verifications',
             'github_verify': '/account_verifications', 'github_login': '/login', 'github_repo': '/new'}
    path = paths.get(selected, '/signup')
    pages = [p for p in local_json(flow.info['port'], '/json/list') if p.get('type') == 'page'
             and urlsplit(p.get('url', '')).hostname == 'github.com']
    matches = [p for p in pages if urlsplit(p.get('url', '')).path.rstrip('/') == path]
    recorded = (flow.preparation or {}).get('target_id') or (flow.account.entry or {}).get('target_id')
    target = next((p for p in matches if p['id'] == recorded), None)
    if target is None and len(matches) == 1:
        target = matches[0]
    if target is None and selected == 'github_repo':
        entry = flow.account.entry or {}
        repo_path = '/' + flow.account.username + '/' + str(entry.get('repo_name') or flow.repo_name)
        own = [p for p in pages if urlsplit(p.get('url', '')).path.rstrip('/').lower() == repo_path.lower()]
        if len(own) == 1:
            target = own[0]
        elif entry.get('repo_name'):
            path = repo_path
    if target is None:
        if len(matches) > 1:
            raise WorkflowError('所选步骤有多个匹配页面，请保留一个目标标签页。')
        browser = CDP(flow.info['version']['webSocketDebuggerUrl'], flow.gate, flow.info['port'])
        try:
            ident = browser.call('Target.createTarget', page_creation_parameters('https://github.com' + path,
                                                                               flow.settings))['targetId']
        finally:
            browser.close()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            flow.gate.check()
            target = next((p for p in local_json(flow.info['port'], '/json/list') if p.get('id') == ident), None)
            if target:
                break
            flow.gate.wait(.2)
        if target is None:
            raise WorkflowError('所选步骤的GitHub页面未出现。')
    flow.target_id = target['id']
    flow.cdp = CDP(target['webSocketDebuggerUrl'], flow.gate, flow.info['port'])
    flow.cdp.call('Page.enable')
    show_page_if_allowed(flow.cdp, flow.settings, select_new_tab=True)
    from github_signup import _wait_initial_signup_navigation
    _wait_initial_signup_navigation(flow.cdp, flow.gate)
    if selected in ('github_fill', 'github_submit'):
        state = flow.state()
        if not state.get('path', '').startswith('/signup'):
            raise WorkflowError('所选步骤要求GitHub注册页，但页面已跳转；请恢复/signup后继续本步骤。')
    flow.store.reserve(flow.pickup['email'], flow.account, flow.settings['profile'], flow.target_id)
    flow.store.update(flow.account, target_id=flow.target_id)


def run_selected_github(flow):
    from flow_progress import OAUTH_STEPS
    selected = flow.settings['resume_step']
    if selected in OAUTH_STEPS:
        return flow.run_workbuddy({**flow.pickup, 'status': 'completed', 'phase': 'github',
            'username': flow.account.username, 'repo_url': (flow.account.entry or {}).get('repo_url', '')})
    order = ['github_fill', 'github_submit', 'github_save', 'github_verify', 'github_login', 'github_repo']
    if selected not in order:
        raise WorkflowError('请选择一个明确的GitHub执行步骤。')
    try:
        connect_selected_github(flow)
        start = order.index(selected)
        if start <= 0:
            flow.step('github_fill')
            flow.prepare_form()
        if start <= 1:
            flow.step('github_submit')
            flow.submit_registration()
        if start <= 2:
            flow.step('github_save')
            flow.save_password()
        if start <= 3:
            flow.step('github_verify')
            verified = flow.verify_email()
        else:
            verified = False
        if start <= 4 and not verified:
            flow.step('github_login')
            flow.login()
        flow.step('github_repo')
        repo_url = flow.create_repository() if flow.repo_enabled else flow.skip_repository()
        return flow.finish_result(repo_url)
    finally:
        if flow.cdp:
            flow.cdp.close()
