"""Host/guest controller UI. No work starts until the user presses Start."""
from __future__ import annotations
import json
import hashlib
import hmac
import os
from pathlib import Path
import queue
import threading
import time
import uuid
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

from roxy_helper import BASE, DATA, DEFAULTS, Gate, Hotkeys, Logger, WorkflowError, default_input_files, write_json
from flow_progress import (STEPS, LABELS, STATUS_LABELS, CACHE_STEPS, PICKUP_STEPS,
                           MAILBOX_STEPS, GITHUB_STEPS, OAUTH_STEPS, execute, steps_for_source)

MODES = {'all': '完整流程：GitHub 人工验证 → 提货 / 读取邮箱 → 注册 → 可选仓库 → OAuth',
         'github': '继续当前窗口：GitHub 注册 / 登录 / 建仓库',
         'oauth': '只继续当前窗口：WorkBuddy OAuth'}
VISIBLE_LABELS = {**dict(steps_for_source('mailbox')), **dict(STEPS)}
SOURCES = {'pickup': '提货码模式', 'mailbox': '直接 URL 模式（邮箱----接码URL TXT）'}


def step_from_label(label):
    return next((key for source in SOURCES for key,text in steps_for_source(source) if text==label),None)
MAX_GUI_WINDOWS = 10

LOCATIONS = {'local': '本机直接操控浏览器（无需虚拟机）',
             'host': '宿主机控制虚拟机内浏览器', 'guest': '在虚拟机内直接运行（单窗口）'}
TYPING = {'chars': '逐字符输入', 'paste_fields': '逐字段粘贴'}


def stable_profile_slots(settings,profiles,*,reorder=False):
    """Carry the full stable slot map even when dispatching only one profile."""
    existing=settings.get('profile_slots')
    slots=({name:slot for name,slot in existing.items()
            if isinstance(name,str) and name.strip() and type(slot) is int and 0<=slot<MAX_GUI_WINDOWS}
           if isinstance(existing,dict) else {})
    if (not reorder and all(name in slots for name in profiles)
            and len(set(slots.values()))==len(slots)):
        return dict(slots)
    return {name:index for index,name in enumerate(profiles[:MAX_GUI_WINDOWS])}


def normalize_window_settings(settings):
    """Keep old five-window preferences readable without dispatching window five."""
    result=dict(settings)
    values=result.get('profiles')
    if not isinstance(values,list) or not values:
        values=[result.get('profile','')]
    dropped=max(0,len(values)-MAX_GUI_WINDOWS)
    result['profiles']=list(values[:MAX_GUI_WINDOWS])
    if result.get('parallel_enabled') and result.get('profile') not in result['profiles']:
        result['profile']=result['profiles'][0] if result['profiles'] else ''
    if result.get('selected_profile') not in result['profiles']:
        result['selected_profile']=result['profiles'][0] if result['profiles'] else ''
    result['profile_slots']=stable_profile_slots(result,result['profiles'])
    return result,dropped


def window_status_detail(profile, value):
    """Describe only the selected window's current state and actual message."""
    if not profile:
        return '请选择目标窗口。'
    status = value.get('status', 'pending')
    current = value.get('current') or value.get('current_step')
    if status == 'running' and value.get('_live') is False:
        label = '待核对（上次执行中）'
    elif status == 'running' and current == 'github_human':
        label = '正在检查人工验证与注册表单'
    else:
        label = STATUS_LABELS.get(status, status)
    parts = [profile, label]
    if current:
        parts.append(LABELS.get(current, current))
    if type(value.get('worker_pid')) is int:
        parts.append('执行端 PID ' + str(value['worker_pid']))
    detail = ' · '.join(parts)
    message = value.get('message')
    if message:
        detail += '\n' + str(message)
    elif status == 'running':
        detail += '\n' + ('本窗口正在观察页面；完成验证后需确认注册表单稳定。' if current == 'github_human'
                            else '本窗口执行中，可使用停止按钮或快捷键取消。')
    elif status == 'pending':
        detail += '\n本窗口尚未开始；不沿用其他窗口的结果或错误。'
    return detail


def resolve_run_request(settings, *, resume=False, selected_step=None):
    """Make entry intent explicit without starting a GUI, worker or browser.

    Saved step/range choices belong to the continuation controls. The ordinary
    start button, its configured hotkey and auto-start always begin a fresh full
    round, so a previously selected repository step cannot silently take over.
    """
    result, _ = normalize_window_settings(settings)
    if result.get('source_mode') not in SOURCES:
        result['source_mode'] = 'pickup'
    if not resume:
        result.update(mode='all', resume_step='auto', run_intent='new')
        return result
    selected = selected_step or result.get('resume_step', 'auto')
    mode = result.get('mode', 'all')
    if selected != 'auto' and selected not in LABELS:
        raise ValueError('所选续办步骤无效，请重新选择。')
    if selected == 'auto' and mode not in ('github', 'oauth', 'web'):
        raise ValueError('请在“步骤回溯”或“续办起点”选择一步；也可选择 GitHub 或 OAuth 的续办范围。')
    if selected in OAUTH_STEPS:
        mode = 'oauth'
    elif selected in GITHUB_STEPS:
        mode = 'github'
    elif selected in MAILBOX_STEPS + PICKUP_STEPS and mode in ('cache', 'github', 'oauth'):
        mode = 'all'
    elif selected in CACHE_STEPS and mode in ('web', 'github', 'oauth'):
        mode = 'all'
    if selected == 'auto' and mode == 'oauth':
        selected = 'oauth_open'
    result.update(mode=mode, resume_step=selected, run_intent='resume')
    return result


def window_checkpoint_token(checkpoint):
    """Tie a remembered selection to this workflow, never an older session."""
    value={key:checkpoint.get(key) for key in ('profile','round_id','status','current','history','steps')}
    return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True).encode('utf-8')).hexdigest()


def default_window_resume_step(profile,checkpoint,saved_choice=None):
    if checkpoint.get('profile')!=profile or checkpoint.get('status') not in ('failed','stopped','completed'):
        return None
    if (isinstance(saved_choice,dict) and saved_choice.get('checkpoint')==window_checkpoint_token(checkpoint)
            and saved_choice.get('step') in VISIBLE_LABELS):
        return saved_choice['step']
    current=checkpoint.get('current')
    if current in VISIBLE_LABELS:
        return current
    return next((key for key,_ in STEPS if checkpoint.get('steps',{}).get(key,{}).get('status')
                 in ('failed','stopped')),None)


def resolve_window_run_request(settings,profile,step,checkpoint):
    """The dedicated control always resumes one exact window's saved workflow."""
    if not profile or profile not in settings.get('profiles',[])[:MAX_GUI_WINDOWS]:
        raise ValueError('请先在窗口状态表中选择需要继续的窗口。')
    if settings.get('execution') not in ('local','host'):
        raise ValueError('逐窗续办请选择本机直接操控，或宿主机控制虚拟机。')
    if checkpoint.get('profile')!=profile:
        raise ValueError('未找到所选窗口的本轮步骤记录，未开始新任务或读取下一邮箱。')
    if checkpoint.get('status') not in ('failed','stopped','completed'):
        raise ValueError('所选窗口尚未停止或失败，请等待当前任务结束后再续办。')
    if step not in VISIBLE_LABELS:
        raise ValueError('请为当前窗口选择明确的续办步骤。')
    result=resolve_run_request({**settings,'mode':'all'},resume=True,selected_step=step)
    if checkpoint.get('source_mode') in SOURCES:
        result['source_mode']=checkpoint['source_mode']
    context={key:checkpoint[key] for key in ('profile','current','status','round_id') if key in checkpoint}
    if checkpoint.get('_resume_context_status'):
        context['status']=checkpoint['_resume_context_status']
    result.update(profile=profile,profiles=[profile],parallel_enabled=True,run_intent='resume',
                  resume_context=context)
    return result


def terminal_profile_result(profile,result,previous=None,checkpoint=None):
    """Keep checkpoint metadata when a controller returns only a scalar error."""
    previous=previous if isinstance(previous,dict) else {}
    checkpoint=checkpoint if isinstance(checkpoint,dict) and checkpoint.get('profile')==profile else {}
    prior_round=previous.get('round_id') or previous.get('workflow_round_id')
    if prior_round and checkpoint.get('round_id') not in (None,prior_round):
        checkpoint={}
    public_keys=('round_id','workflow_round_id','worker_pid','worker_started_at','worker_finished_at')
    merged={key:previous[key] for key in public_keys if key in previous}
    merged.update({key:checkpoint[key] for key in public_keys if key in checkpoint})
    merged.update(result)
    current=(result.get('current') or result.get('current_step') or checkpoint.get('current')
             or previous.get('current') or previous.get('current_step'))
    merged.update(profile=profile,current=current,current_step=current)
    return merged


def idle_signed_agent(directory):
    """Read existing heartbeat/key only; never create a bridge or send a request."""
    try:
        root=Path(directory)/'bridge'
        path=root/'heartbeat.json'
        age=time.time()-path.stat().st_mtime
        if age < -5 or age>15:
            return False
        key=(root/'channel.key').read_bytes()
        envelope=json.loads(path.read_text(encoding='utf-8-sig'))
        body=envelope['body']
        raw=json.dumps(body,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
        if len(key)!=32 or not hmac.compare_digest(envelope.get('signature',''),hmac.new(key,raw,hashlib.sha256).hexdigest()):
            return False
        if body.get('protocol')!=3 or not body.get('agent_id') or type(body.get('sequence')) is not int:
            return False
        if 'active_ids' in body:
            return body['active_ids']==[] and body.get('active_id') is None
        return 'active_id' in body and body['active_id'] is None
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        return False


class App:
    def __init__(self, auto_start=False):
        self.root = tk.Tk()
        self.root.title('浏览器流程助手 v3.10.2 · NEX 按名称 / Roxy / Simprint · 知客AI辅助接码')
        height = min(840, self.root.winfo_screenheight() - 90)
        self.root.geometry(f'920x{max(700,height)}+65+20')
        self.root.minsize(840, 700)
        self.root.protocol('WM_DELETE_WINDOW', self.close)
        self.events = queue.Queue()
        self.zhike_events = queue.Queue()
        self.zhike_busy = False
        self.log = Logger(lambda line: self.events.put(('log', line)))
        self.worker = self.connector = self.gate = self.remote = None
        self.extra_jobs={}
        self.profile_event_owners={}
        self.main_running_profiles=[]
        self.main_run_token=None
        self.connecting=False
        self.stopping_all=False
        self.retired_generations=set()
        self.main_outcome={}
        self.closed = False
        self.auto_start = auto_start
        self.settings = dict(DEFAULTS)
        self.settings.update(default_input_files())
        for filename in ('settings.json', 'ui-preferences.json'):
            try:
                self.settings.update(json.loads((BASE / filename).read_text(encoding='utf-8-sig')))
            except FileNotFoundError:
                pass
            except (ValueError, OSError) as exc:
                self.log(f'设置未载入：{filename}，{exc}')
        self.settings,dropped_windows=normalize_window_settings(self.settings)
        if self.settings.get('mode') not in MODES:
            self.settings['mode']='all'
        self.profile_limit_notice=(f'旧设置超过10个窗口：仅保留前10个，另{dropped_windows}个未启动。'
                                   if dropped_windows else '')
        if dropped_windows:
            self.log(self.profile_limit_notice)
        if self.settings.get('source_mode') not in SOURCES:
            self.settings['source_mode'] = 'pickup'
        self.settings['credentials_random'] = True
        defaults = default_input_files()
        for key in ('emails_path', 'codes_path'):
            if not self.settings.get(key):
                self.settings[key] = defaults[key]
        self.active_location = self.settings.get('execution', 'host')
        if self.active_location not in LOCATIONS:
            self.active_location = 'host'
        self.root.configure(background='#f4f7fb')
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('.', font=('Microsoft YaHei UI', 10))
        style.configure('TFrame', background='#f4f7fb')
        style.configure('TLabel', background='#f4f7fb', foreground='#26364b')
        style.configure('Title.TLabel', font=('Microsoft YaHei UI', 18, 'bold'))
        style.configure('Sub.TLabel', foreground='#61758c', font=('Microsoft YaHei UI', 9))
        style.configure('TButton', padding=(10, 5))
        style.configure('Start.TButton', background='#1278d6', foreground='white')
        style.configure('Stop.TButton', background='#c6464c', foreground='white')
        self.editable = []
        outer = ttk.Frame(self.root, padding=14)
        outer.pack(fill='both', expand=True)
        ttk.Label(outer, text='浏览器流程助手', style='Title.TLabel').pack(anchor='w')
        ttk.Label(outer, text='GitHub 人工验证 → 读取邮箱与接码 URL → 填写注册 → 仓库 → WorkBuddy OAuth', style='Sub.TLabel').pack(anchor='w', pady=(3,8))
        self.cost_summary = tk.StringVar(value='邮箱成本：正在读取使用记录…')
        ttk.Label(outer, textvariable=self.cost_summary, style='Sub.TLabel').pack(anchor='w', pady=(0,6))
        location_row = ttk.Frame(outer)
        location_row.pack(fill='x', pady=(0,8))
        ttk.Label(location_row, text='运行位置').pack(side='left')
        self.location = tk.StringVar(value=LOCATIONS[self.active_location])
        location_combo = ttk.Combobox(location_row, textvariable=self.location, values=list(LOCATIONS.values()), width=32, state='readonly')
        location_combo.pack(side='left', padx=10)
        location_combo.bind('<<ComboboxSelected>>', self.change_location)
        self.editable.append(location_combo)
        self.location_hint = tk.StringVar()
        ttk.Label(location_row, textvariable=self.location_hint, style='Sub.TLabel').pack(side='left')
        # Keep per-window continuation and stop outside the scrollable content.
        self.footer=ttk.Frame(outer)
        self.footer.pack(side='bottom',fill='x')
        self.window_resume_frame=ttk.Frame(self.footer,padding=(0,4))
        self.window_resume_frame.pack(fill='x')
        self.tabs = ttk.Notebook(outer)
        self.tabs.pack(fill='both',expand=True)
        pages = {}
        self.page_scrolls={}
        self.page_holders={}
        for key, label in [('main','目标与快捷键'),('browser','浏览器与代理'),('windows','多窗口并发'),('nexcreate','NEX 创建窗口'),('files','提货码 / 直接 URL'),('input','输入与仓库'),('oauth','WorkBuddy OAuth'),('vm','虚拟机连接'),('steps','步骤回溯'),('results','结果与日志')]:
            holder=ttk.Frame(self.tabs)
            self.tabs.add(holder,text=label)
            canvas=tk.Canvas(holder,highlightthickness=0,background='#f4f7fb',height=300)
            scrollbar=ttk.Scrollbar(holder,orient='vertical',command=canvas.yview)
            scrollbar.pack(side='right',fill='y')
            canvas.pack(side='left',fill='both',expand=True)
            canvas.configure(yscrollcommand=scrollbar.set)
            frame=ttk.Frame(canvas,padding=10)
            item=canvas.create_window((0,0),window=frame,anchor='nw')
            frame.bind('<Configure>',lambda event,c=canvas:c.configure(scrollregion=c.bbox('all')))
            canvas.bind('<Configure>',lambda event,c=canvas,i=item:c.itemconfigure(i,width=event.width))
            pages[key] = frame
            self.page_scrolls[key]=canvas
            self.page_holders[key]=holder
        zhike_holder=ttk.Frame(self.tabs)
        self.tabs.add(zhike_holder,text='知客AI 接码助手')
        zhike_canvas=tk.Canvas(zhike_holder,highlightthickness=0,background='#f4f7fb',height=300)
        zhike_scroll=ttk.Scrollbar(zhike_holder,orient='vertical',command=zhike_canvas.yview)
        zhike_scroll.pack(side='right',fill='y')
        zhike_canvas.pack(side='left',fill='both',expand=True)
        zhike_canvas.configure(yscrollcommand=zhike_scroll.set)
        zhike_page=ttk.Frame(zhike_canvas,padding=10)
        zhike_item=zhike_canvas.create_window((0,0),window=zhike_page,anchor='nw')
        zhike_page.bind('<Configure>',lambda event,c=zhike_canvas:c.configure(scrollregion=c.bbox('all')))
        zhike_canvas.bind('<Configure>',lambda event,c=zhike_canvas,i=zhike_item:c.itemconfigure(i,width=event.width))
        pages['zhike']=zhike_page
        self.page_scrolls['zhike']=zhike_canvas
        self.page_holders['zhike']=zhike_holder
        self.pages=pages
        from zhike_ui import ZhikePanel
        self.zhike_panel = ZhikePanel(self, pages['zhike'])
        self.root.bind('<MouseWheel>',self.scroll_page_wheel,add='+')
        self.profile = tk.StringVar(value=self.settings['profile'])
        self.retries = tk.IntVar(value=self.settings.get('retries',5))
        main = pages['main']
        ttk.Label(main, text='目标窗口名称').grid(row=0,column=0,sticky='w',pady=5)
        self.entry(main,self.profile,0,1,span=3)
        self.hotkey_vars={}
        for row,(kind,label) in enumerate([('start','新建快捷键'),('stop','停止快捷键')],1):
            ttk.Label(main,text=label).grid(row=row,column=0,sticky='w',pady=5)
            spec=self.settings[kind+'_hotkey']
            variables={k:tk.BooleanVar(value=spec.get(k,False)) for k in ('ctrl','alt','shift')}
            for col,(key,caption) in enumerate([('ctrl','Ctrl'),('alt','Alt'),('shift','Shift')],1):
                check=ttk.Checkbutton(main,text=caption,variable=variables[key])
                check.grid(row=row,column=col,sticky='w',padx=8)
                self.editable.append(check)
            variables['key']=tk.StringVar(value=spec['key'])
            combo=ttk.Combobox(main,textvariable=variables['key'],values=[f'F{i}' for i in range(1,13)]+list('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'),width=8,state='readonly')
            combo.grid(row=row,column=4,columnspan=2,sticky='we')
            self.editable.append(combo)
            self.hotkey_vars[kind]=variables
        self.mode=tk.StringVar(value=MODES.get(self.settings.get('mode'),MODES['all']))
        ttk.Label(main,text='续办范围').grid(row=3,column=0,sticky='w',pady=5)
        combo=ttk.Combobox(main,textvariable=self.mode,values=list(MODES.values()),state='readonly')
        combo.grid(row=3,column=1,columnspan=5,sticky='we',padx=8)
        self.editable.append(combo)
        self.resume=tk.StringVar(value=VISIBLE_LABELS.get(self.settings.get('resume_step'),'按执行范围自动选择起点'))
        ttk.Label(main,text='续办起点').grid(row=4,column=0,sticky='w',pady=5)
        combo=ttk.Combobox(main,textvariable=self.resume,values=['按执行范围自动选择起点']+list(VISIBLE_LABELS.values()),state='readonly')
        self.resume_combo=combo
        combo.grid(row=4,column=1,columnspan=5,sticky='we',padx=8)
        self.editable.append(combo)
        self.keep_form=tk.BooleanVar(value=self.settings.get('keep_form',True))
        check=ttk.Checkbutton(main,text='续办时保留网页已有内容，包括手动修改的用户名和密码',variable=self.keep_form)
        check.grid(row=5,column=0,columnspan=6,sticky='w',pady=8)
        self.editable.append(check)
        self.restriction_recovery_once=tk.BooleanVar(value=False)
        ttk.Label(main,text='访问受限时暂停并保留本轮资料，恢复访问后可选该窗口继续。',style='Sub.TLabel').grid(row=6,column=0,columnspan=6,sticky='w',pady=5)
        button=ttk.Button(main,text='保存设置 / 应用快捷键',command=self.save_settings)
        button.grid(row=7,column=0,columnspan=6,sticky='we',pady=4)
        self.editable.append(button)
        ttk.Label(main,text='“新建一轮”和新建快捷键始终从完整流程开始。\n上面的范围、起点和历史选步只在点击“继续当前任务 / 选中步骤”时生效。',
                  style='Sub.TLabel').grid(row=8,column=0,columnspan=6,sticky='w',pady=5)
        main.columnconfigure(1,weight=1)

        browser_page = pages['browser']
        self.browser_provider = tk.StringVar(value={'roxy':'Roxy','simprint':'Simprint','nex':'NEX Browser'}.get(self.settings.get('browser_provider'),'Roxy'))
        ttk.Label(browser_page,text='浏览器').grid(row=0,column=0,sticky='w',pady=6)
        provider_combo = ttk.Combobox(browser_page,textvariable=self.browser_provider,values=['NEX Browser','Roxy','Simprint'],state='readonly')
        provider_combo.grid(row=0,column=1,sticky='we',padx=8)
        self.editable.append(provider_combo)
        self.nex_frame = ttk.Frame(browser_page)
        self.nex_frame.grid(row=1,column=0,columnspan=2,sticky='nsew')
        self.nex_frame.columnconfigure(1,weight=1)
        self.nex_user_data_dir = tk.StringVar(value=self.settings.get('nex_user_data_dir','auto'))
        self.nex_api_port = tk.StringVar(value=str(self.settings.get('nex_api_port','auto')))
        self.nex_team_id = tk.StringVar(value=str(self.settings.get('nex_team_id','auto')))
        for row,label,variable in [(0,'NEX 用户目录（auto 自动）',self.nex_user_data_dir),
                (1,'API 端口（可自定义）',self.nex_api_port),(2,'工作空间 ID（auto 当前）',self.nex_team_id)]:
            ttk.Label(self.nex_frame,text=label).grid(row=row,column=0,sticky='w',pady=6)
            self.entry(self.nex_frame,variable,row,1)
        ttk.Label(self.nex_frame,text='先在虚拟机 NEX 的“API MCP”页开启 OpenAPI。\nAPI 端口填写 NEX 显示的数字（例如 45536），保存后固定使用；填写 auto 则识别当前运行端口。\n自定义端口不会被旧记录或自动识别覆盖，宿主机控制时也会传给虚拟机执行端。\n窗口页填写准确且唯一的窗口名称，例如 1、2、3；每次按名称重新查找。\n密钥在运行 NEX 的电脑本地读取或加密保存。代理与浏览器环境使用 NEX 中的设置。',
            style='Sub.TLabel',wraplength=640).grid(row=3,column=0,columnspan=2,sticky='w',pady=10)
        self.simprint_frame = ttk.Frame(browser_page)
        self.simprint_frame.grid(row=2,column=0,columnspan=2,sticky='nsew')
        self.simprint_frame.columnconfigure(1,weight=1)
        simprint_page = self.simprint_frame
        self.simprint_root = tk.StringVar(value=self.settings.get('simprint_root','auto'))
        self.simprint_proxy_name = tk.StringVar(value=self.settings.get('simprint_proxy_name',''))
        self.simprint_require_proxy = tk.BooleanVar(value=self.settings.get('simprint_require_proxy',True))
        for row,label,variable in [(1,'Simprint 目录（auto 自动）',self.simprint_root),(2,'Simprint 中的代理名称',self.simprint_proxy_name)]:
            ttk.Label(simprint_page,text=label).grid(row=row,column=0,sticky='w',pady=6)
            self.entry(simprint_page,variable,row,1)
        check = ttk.Checkbutton(simprint_page,text='必须配置代理；无法核对出口或 IP 重复时停止',variable=self.simprint_require_proxy)
        check.grid(row=3,column=0,columnspan=2,sticky='w',pady=8)
        self.editable.append(check)
        ttk.Label(simprint_page,text='711proxy 等代理请在 Simprint 的“代理管理”添加。\n代理用户名、密码或主机中的 {session} 会在每次开窗时更换。\n新建一轮创建独立环境；续办沿用原环境，原 Roxy 任务需切回 Roxy。\n隐私设置由 Simprint 内核负责，附加保护限制 WebRTC 直连和网络预取。',
                  style='Sub.TLabel',wraplength=680).grid(row=4,column=0,columnspan=2,sticky='w',pady=8)
        browser_page.columnconfigure(1,weight=1)
        provider_combo.bind('<<ComboboxSelected>>',lambda event:self.update_browser_fields())
        self.update_browser_fields()

        windows_page=pages['windows']
        self.parallel_enabled=tk.BooleanVar(value=self.settings.get('parallel_enabled',False))
        parallel_check=ttk.Checkbutton(windows_page,text='同时运行多个独立窗口（本机或宿主机控制虚拟机，最多10个）',variable=self.parallel_enabled)
        parallel_check.grid(row=0,column=0,columnspan=3,sticky='w',pady=5)
        self.editable.append(parallel_check)
        saved_profiles=self.settings.get('profiles') or [self.settings['profile']]
        self.window_count=tk.IntVar(value=min(MAX_GUI_WINDOWS,max(1,len(saved_profiles))))
        ttk.Label(windows_page,text='并发窗口数量').grid(row=1,column=0,sticky='w',pady=4)
        count_spin=ttk.Spinbox(windows_page,from_=1,to=MAX_GUI_WINDOWS,textvariable=self.window_count,width=5,state='readonly')
        count_spin.grid(row=1,column=1,sticky='w')
        self.editable.append(count_spin)
        self.window_profiles=[]
        for index in range(MAX_GUI_WINDOWS):
            value=saved_profiles[index] if index<len(saved_profiles) else ''
            variable=tk.StringVar(value=value)
            self.window_profiles.append(variable)
            row, column = index % 5 + 2, (index // 5) * 3
            ttk.Label(windows_page,text=f'窗口 {index+1} 的准确名称').grid(row=row,column=column,sticky='w',pady=3)
            self.entry(windows_page,variable,row,column+1,span=2).grid_configure(pady=2)
        ttk.Label(windows_page,text='每窗独立使用邮箱和OAuth；成功入库并保存记录后各自关窗，失败保留现场。\n点击下表选窗，再用常驻的独立控件续办；“新建一轮”运行列表内全部窗口。'+
                  ('\n'+self.profile_limit_notice if self.profile_limit_notice else ''),
                  style='Sub.TLabel',wraplength=780).grid(row=7,column=0,columnspan=6,sticky='w',pady=6)
        self.window_tree=ttk.Treeview(windows_page,columns=('profile','status','step'),show='headings',height=7,selectmode='browse')
        for key,label,width in [('profile','目标窗口',220),('status','状态',110),('step','当前步骤',380)]:
            self.window_tree.heading(key,text=label)
            self.window_tree.column(key,width=width)
        self.window_tree.grid(row=8,column=0,columnspan=6,sticky='we')
        self.window_tree.bind('<<TreeviewSelect>>',self.select_window)
        self.window_rows={}
        self.batch_results={}
        self.window_states={}
        choices=self.settings.get('window_resume_choices',{})
        self.window_resume_choices=dict(choices) if isinstance(choices,dict) else {}
        self.window_resume_profile=None
        self.window_resume_location=None
        self.window_resume_checkpoint={}
        self.window_resume_label=tk.StringVar(value='当前窗口：尚未选择')
        ttk.Label(self.window_resume_frame,textvariable=self.window_resume_label,wraplength=780).grid(row=0,column=0,columnspan=3,sticky='w',pady=(2,2))
        ttk.Label(self.window_resume_frame,text='此窗口续办步骤').grid(row=1,column=0,sticky='w')
        self.window_resume_step=tk.StringVar(value='')
        self.window_resume_combo=ttk.Combobox(self.window_resume_frame,textvariable=self.window_resume_step,
                                            values=list(VISIBLE_LABELS.values()),state='disabled')
        self.window_resume_combo.grid(row=1,column=1,sticky='we',padx=8)
        self.window_resume_combo.bind('<<ComboboxSelected>>',self.remember_window_resume_choice)
        self.window_resume_button=ttk.Button(self.window_resume_frame,text='从此步骤继续此窗口',
                                            command=self.resume_selected_window,state='disabled')
        self.window_resume_button.grid(row=1,column=2,sticky='e')
        self.window_reset_button=ttk.Button(self.window_resume_frame,text='停用此邮箱，清理并重开此窗口',
                                          command=self.reset_selected_window,state='disabled')
        self.window_reset_button.grid(row=2,column=1,columnspan=2,sticky='e',pady=(5,0))
        self.window_stop_button=ttk.Button(self.window_resume_frame,text='仅停止此窗口',
                                         command=self.stop_selected_window,state='disabled')
        self.window_stop_button.grid(row=2,column=0,sticky='w',pady=(5,0))
        self.window_resume_frame.columnconfigure(1,weight=1)
        self.running_profiles=[]
        self.render_window_rows(saved_profiles)
        windows_page.columnconfigure(1,weight=1)

        create_page=pages['nexcreate']
        create_page.columnconfigure(1,weight=1)
        saved_create_names=self.settings.get('nex_create_names') or saved_profiles or ['1','2','3']
        self.nex_create_count=tk.IntVar(value=self.settings.get('nex_create_count',len(saved_create_names)))
        ttk.Label(create_page,text='创建数量（1–50）').grid(row=0,column=0,sticky='w',pady=6)
        create_count=ttk.Spinbox(create_page,from_=1,to=50,textvariable=self.nex_create_count,width=8)
        create_count.grid(row=0,column=1,sticky='w',padx=8)
        self.editable.append(create_count)
        ttk.Label(create_page,text='窗口名称（每行一个）').grid(row=1,column=0,sticky='nw',pady=6)
        self.nex_create_names=tk.Text(create_page,height=7,width=48,font=('Microsoft YaHei UI',10))
        self.nex_create_names.insert('1.0','\n'.join(saved_create_names))
        self.nex_create_names.grid(row=1,column=1,sticky='we',padx=8,pady=6)
        self.editable.append(self.nex_create_names)
        self.nex_create_missing=tk.BooleanVar(value=self.settings.get('nex_create_missing',True))
        auto_create=ttk.Checkbutton(create_page,text='新建流程时，自动补齐已被删除的目标窗口',variable=self.nex_create_missing)
        auto_create.grid(row=2,column=0,columnspan=2,sticky='w',pady=8)
        self.editable.append(auto_create)
        self.nex_create_button=ttk.Button(create_page,text='通过 MCP 创建 / 补齐这些窗口',command=self.create_nex_windows)
        self.nex_create_button.grid(row=3,column=1,sticky='e',pady=8)
        self.editable.append(self.nex_create_button)
        ttk.Label(create_page,text='按填写的准确名称创建，每个新窗口随机绑定NEX当前工作空间中已有的可选代理。\n'
                  '新建窗口启动页留空，关闭音频、视频和图片加载。\n'
                  '代理数量足够时尽量分散使用；不足时可重复选择。已存在的同名窗口会保留，不改代理。\n'
                  '创建操作不启动注册；完成后窗口页载入前10个名称，按现有并发上限执行。\n'
                  '自动补齐只用于新建流程，续办要求原窗口仍存在。你可在流程完成后自行删除NEX窗口。',
                  style='Sub.TLabel',wraplength=700).grid(row=4,column=0,columnspan=2,sticky='w',pady=10)

        self.paths={}
        ttk.Label(pages['files'],text='账号来源').grid(row=0,column=0,sticky='w',pady=5)
        self.source_mode=tk.StringVar(value=SOURCES[self.settings['source_mode']])
        source_combo=ttk.Combobox(pages['files'],textvariable=self.source_mode,values=list(SOURCES.values()),state='readonly')
        source_combo.grid(row=0,column=1,columnspan=2,sticky='we',padx=8)
        self.editable.append(source_combo)
        for row,(key,label) in enumerate([('codes_path','提货码 TXT（每行一个码）'),
                                        ('emails_path','直接 URL TXT（邮箱----接码URL）')],1):
            self.paths[key]=tk.StringVar(value=self.settings.get(key,''))
            self.file_row(pages['files'],row,label,self.paths[key])
        self.credentials_random=tk.BooleanVar(value=True)
        ttk.Label(pages['files'],text='提货码模式：每行一个提货码，按顺序选择未用码；先完成 GitHub 人工验证，再领取本轮邮箱及接码 URL。\n提货码领取后标记“----已使用----待关联”，填写账号后更新为对应 GitHub 用户名；续办不重复领取。\n直接 URL 模式：每行“邮箱----https://接码地址”，按顺序读未用邮箱，保留注册成功、WorkBuddy失败和已被注册失效标记。\n两个模式均自动生成用户名和密码，创建成功后保存到宿主机 github账号.txt；每个实际使用邮箱只计一次0.50元。',style='Sub.TLabel',wraplength=780).grid(row=3,column=0,columnspan=3,sticky='w',pady=10)
        button=ttk.Button(pages['files'],text='检查文件（不运行流程）',command=self.check_files)
        button.grid(row=4,column=0,columnspan=3,sticky='we')
        self.editable.append(button)
        input_page=pages['input']
        self.typing=tk.StringVar(value=TYPING.get(self.settings.get('typing_mode'),TYPING['chars']))
        self.delay=tk.IntVar(value=self.settings.get('typing_delay_ms',150))
        self.pause=tk.DoubleVar(value=self.settings.get('field_pause_seconds',1.5))
        ttk.Label(input_page,text='资料填写方式').grid(row=0,column=0,sticky='w',pady=7)
        combo=ttk.Combobox(input_page,textvariable=self.typing,values=list(TYPING.values()),state='readonly',width=20)
        combo.grid(row=0,column=1,sticky='w',padx=10)
        self.editable.append(combo)
        for row,label,var,low,high,step in [(1,'字符间隔（毫秒）',self.delay,50,1000,25),(2,'字段间停顿（秒）',self.pause,.5,10,.5)]:
            ttk.Label(input_page,text=label).grid(row=row,column=0,sticky='w',pady=7)
            spin=ttk.Spinbox(input_page,textvariable=var,from_=low,to=high,increment=step,width=10)
            spin.grid(row=row,column=1,sticky='w',padx=10)
            self.editable.append(spin)
        self.repo_name=tk.StringVar(value=self.settings.get('repo_name','my-first-repo'))
        self.repo_enabled=tk.BooleanVar(value=self.settings.get('repo_enabled',True))
        self.repo_random=tk.BooleanVar(value=self.settings.get('repo_random',True))
        self.repo_private=tk.BooleanVar(value=self.settings.get('repo_private',True))
        ttk.Label(input_page,text='仓库名称').grid(row=3,column=0,sticky='w',pady=7)
        self.entry(input_page,self.repo_name,3,1)
        check=ttk.Checkbutton(input_page,text='创建 GitHub 仓库（可选，取消后直接继续授权）',variable=self.repo_enabled)
        check.grid(row=4,column=0,columnspan=2,sticky='w',pady=7)
        self.editable.append(check)
        check=ttk.Checkbutton(input_page,text='新任务自动随机生成仓库名称',variable=self.repo_random)
        check.grid(row=5,column=0,columnspan=2,sticky='w',pady=7)
        self.editable.append(check)
        check=ttk.Checkbutton(input_page,text='私有仓库（Private）',variable=self.repo_private)
        check.grid(row=6,column=0,columnspan=2,sticky='w',pady=7)
        self.editable.append(check)
        ttk.Label(input_page,text='不创建仓库时，仓库名称和可见性设置不生效。\n每个字段单独填写并等待校验。人机验证由你手动完成，最多等待 120 秒。',style='Sub.TLabel').grid(row=7,column=0,columnspan=2,sticky='w',pady=8)
        input_page.columnconfigure(1,weight=1)

        oauth_page=pages['oauth']
        self.oauth_enabled=tk.BooleanVar(value=self.settings.get('oauth_enabled',True))
        check=ttk.Checkbutton(oauth_page,text='GitHub 注册 / 登录完成后继续 WorkBuddy 国际版 OAuth',variable=self.oauth_enabled)
        check.grid(row=0,column=0,columnspan=3,sticky='w',pady=8)
        self.editable.append(check)
        ttk.Label(oauth_page,text='外部账号接口 Key').grid(row=1,column=0,sticky='w',pady=8)
        self.oauth_key=tk.StringVar()
        key_entry=ttk.Entry(oauth_page,textvariable=self.oauth_key,show='*',width=46)
        key_entry.grid(row=1,column=1,columnspan=2,sticky='we',padx=8)
        self.editable.append(key_entry)
        self.oauth_key_status=tk.StringVar(value='已保存本机加密配置' if (DATA/'workbuddy-api-key.bin').is_file() else '请填写专用外部 Key')
        ttk.Label(oauth_page,textvariable=self.oauth_key_status,style='Sub.TLabel').grid(row=2,column=0,columnspan=3,sticky='w',pady=5)
        ttk.Label(oauth_page,text='国际版 intl。获取动态链接后复用当前浏览器完成 GitHub 授权。\n网页显示成功后确认网关入库，再追加“已成功授权”。\n填写新 Key 后点击“保存设置 / 应用快捷键”保存。',style='Sub.TLabel').grid(row=3,column=0,columnspan=3,sticky='w',pady=8)
        button=ttk.Button(oauth_page,text='保存 OAuth 设置',command=self.save_settings)
        button.grid(row=4,column=0,columnspan=3,sticky='we',pady=8)
        self.editable.append(button)
        self.oauth_base_url=tk.StringVar(value=self.settings.get('oauth_base_url',''))
        ttk.Label(oauth_page,text='网关根地址（HTTPS）').grid(row=5,column=0,sticky='w',pady=8)
        self.entry(oauth_page,self.oauth_base_url,5,1,span=2)
        ttk.Label(oauth_page,text='填写你自己的账号网关根地址，包含自定义端口时一并填写；末尾不加 /v1。',
                  style='Sub.TLabel',wraplength=700).grid(row=6,column=0,columnspan=3,sticky='w',pady=5)
        oauth_page.columnconfigure(1,weight=1)

        self.vmrun=tk.StringVar(value=self.settings.get('vmrun_path',''))
        self.vmx=tk.StringVar(value=self.settings.get('vmx_path',''))
        self.share=tk.StringVar(value=self.settings.get('share_name','NexWorkflow392'))
        self.file_row(pages['vm'],0,'vmrun.exe',self.vmrun,'exe')
        self.file_row(pages['vm'],1,'虚拟机 .vmx',self.vmx,'vmx')
        ttk.Label(pages['vm'],text='共享名称').grid(row=2,column=0,sticky='w',pady=7)
        self.entry(pages['vm'],self.share,2,1)
        button=ttk.Button(pages['vm'],text='连接虚拟机 / 准备后台执行端',command=self.connect_vm)
        button.grid(row=3,column=0,columnspan=3,sticky='we',pady=8)
        self.editable.append(button)
        ttk.Label(pages['vm'],text='首次连接会短暂切到已选中的 VMware 虚拟机，启动无界面的执行端。\n也可在虚拟机的共享文件夹中手动运行 Start-GuestAgent.cmd。\n连接完成后，操作和 OCR 在虚拟机后台执行，助手主界面留在宿主机。',style='Sub.TLabel').grid(row=4,column=0,columnspan=3,sticky='w',pady=7)

        steps=pages['steps']
        tree_frame=ttk.Frame(steps)
        tree_frame.pack(fill='both',expand=True)
        self.tree=ttk.Treeview(tree_frame,columns=('status','time'),show='tree headings',height=9,selectmode='browse')
        self.tree.heading('#0',text='步骤（选择后可从此步骤继续）')
        self.tree.heading('status',text='状态')
        self.tree.heading('time',text='最近记录')
        self.tree.column('#0',width=410)
        self.tree.column('status',width=100,stretch=False)
        self.tree.column('time',width=170,stretch=False)
        scroll=ttk.Scrollbar(tree_frame,orient='vertical',command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side='left',fill='both',expand=True)
        scroll.pack(side='right',fill='y')
        for key,label in STEPS:
            self.tree.insert('', 'end', iid=key,text=label,values=('待执行',''))
        self.tree.insert('', 'end', iid='mailbox_load',text=LABELS['mailbox_load'],values=('待执行',''))
        self.tree.bind('<<TreeviewSelect>>',self.select_step)
        self.step_detail=tk.StringVar(value='执行和失败记录会保留。选步只用于“继续当前任务 / 选中步骤”，不会改变“新建一轮”。')
        ttk.Label(steps,textvariable=self.step_detail,style='Sub.TLabel',wraplength=820).pack(anchor='w',pady=6)
        ttk.Button(steps,text='查看步骤历史记录',command=self.show_history).pack(anchor='w')
        controls=ttk.Frame(self.footer)
        controls.pack(fill='x',pady=(10,6))
        self.start_button=ttk.Button(controls,text='新建一轮',style='Start.TButton',command=lambda:self.start(False))
        self.start_button.pack(side='left',fill='x',expand=True)
        self.resume_button=ttk.Button(controls,text='继续当前任务 / 选中步骤',command=lambda:self.start(True))
        self.resume_button.pack(side='left',fill='x',expand=True,padx=8)
        self.stop_button=ttk.Button(controls,text='停止',style='Stop.TButton',command=self.stop)
        self.stop_button.pack(side='left',fill='x',expand=True)
        ttk.Button(controls,text='退出',command=self.close).pack(side='left',padx=(8,0))
        self.status=tk.StringVar(value='就绪 · 新建一轮，或明确选择已有任务续办')
        self.status_label=tk.Label(self.footer,textvariable=self.status,font=('Microsoft YaHei UI',10,'bold'),
                                   wraplength=860,height=2,anchor='w',justify='left',background='#f4f7fb',foreground='#26364b')
        self.status_label.pack(fill='x',pady=4)
        self.footer.bind('<Configure>',lambda event:self.status_label.configure(wraplength=max(100,event.width-10)))
        result_page=pages['results']
        results=ttk.Frame(result_page)
        results.pack(fill='x',pady=(8,0))
        self.result_vars={}
        self.result_entries={}
        for row,(key,label) in enumerate([('email','邮箱'),('pickup_url','接码 URL'),('username','GitHub 用户名'),('repo_url','仓库 URL'),('account_output_file','账号记录文件')]):
            ttk.Label(results,text=label).grid(row=row,column=0,sticky='w',pady=2)
            var=tk.StringVar()
            self.result_vars[key]=var
            entry=ttk.Entry(results,textvariable=var,state='readonly')
            entry.grid(row=row,column=1,sticky='we',padx=8,pady=2)
            self.result_entries[key]=entry
        results.columnconfigure(1,weight=1)
        ttk.Label(result_page,text='运行日志',style='Sub.TLabel').pack(anchor='w',pady=(10,4))
        self.output=ScrolledText(result_page,height=8,wrap='word',font=('Microsoft YaHei UI',9),background='white',relief='flat')
        self.output.pack(fill='both',expand=True)
        self.output.configure(state='disabled')
        try:
            previous=json.loads(self.progress_path().with_name('last-result.json').read_text(encoding='utf-8-sig'))
            if previous.get('profile') != self.settings['profile']:
                previous={}
            for key,var in self.result_vars.items():
                var.set(previous.get(key,''))
        except (OSError,ValueError):
            pass
        self.hotkeys=Hotkeys(lambda action:self.events.put((action,None)))
        self.hotkeys.start()
        try:
            self.hotkeys.apply(self.settings['start_hotkey'],self.settings['stop_hotkey'])
        except Exception as exc:
            self.log(str(exc))
        self.set_location_hint()
        self.source_mode.trace_add('write',lambda *_:self.update_source_steps())
        self.update_source_steps()
        self.last_progress=None
        self.update_window_resume_controls()
        self.root.after(100,self.pump)
        self.root.after(300,self.refresh_progress)
        self.root.after(350,lambda:self.refresh_costs(backfill=True))
        if self.auto_start:
            self.root.after(600,lambda:self.start(False))

    def refresh_costs(self, backfill=False):
        if self.closed:
            return
        try:
            from mailbox_costs import summarize_costs
            summary = summarize_costs(DATA, backfill=backfill)
            count, cents = summary['mailbox_count'], summary['total_cents']
            self.cost_summary.set(f'已用邮箱 {count} 个 · 单价 ¥0.50 · 累计成本 ¥{cents // 100}.{cents % 100:02d}（成功或失败均计，同邮箱只计一次）')
        except Exception:
            self.cost_summary.set('邮箱成本统计待核对 · 单价 ¥0.50，成功或失败均计')
        finally:
            if not self.closed:
                self.root.after(2000,self.refresh_costs)

    def entry(self,parent,variable,row,col,span=1):
        widget=ttk.Entry(parent,textvariable=variable)
        widget.grid(row=row,column=col,columnspan=span,sticky='we',padx=8,pady=5)
        self.editable.append(widget)
        return widget

    def scroll_page_wheel(self,event):
        # This binding is local to this Tk root; it neither hooks nor forwards
        # input from another application. Text/tree controls keep native scroll.
        if event.widget.winfo_class() in ('Text','Treeview','TCombobox','TSpinbox'):
            return
        selected=self.tabs.select()
        canvas=next((self.page_scrolls[key] for key,holder in self.page_holders.items()
                     if str(holder)==str(selected)),None)
        if canvas is not None and event.delta:
            canvas.yview_scroll(-1 if event.delta>0 else 1,'units')
            return 'break'

    def update_source_steps(self,source_mode=None):
        selected=source_mode or next((k for k,v in SOURCES.items() if v==self.source_mode.get()),'pickup')
        active=steps_for_source(selected)
        selected_step=step_from_label(self.resume.get())
        for key in VISIBLE_LABELS:
            if self.tree.exists(key):self.tree.detach(key)
        for index,(key,label) in enumerate(active):
            self.tree.move(key,'',index)
            self.tree.item(key,text=label)
        labels=dict(active)
        self.resume_combo.configure(values=['按执行范围自动选择起点']+list(labels.values()))
        self.resume.set(labels.get(selected_step,'按执行范围自动选择起点'))

    def file_row(self,parent,row,label,variable,extension='txt'):
        ttk.Label(parent,text=label).grid(row=row,column=0,sticky='w',pady=8)
        self.entry(parent,variable,row,1)
        button=ttk.Button(parent,text='选择…',command=lambda:self.browse(variable,extension))
        button.grid(row=row,column=2,padx=4)
        self.editable.append(button)
        parent.columnconfigure(1,weight=1)

    def browse(self,variable,extension):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[(extension.upper()+' 文件','*.'+extension),('所有文件','*.*')])
        if path:
            variable.set(path)

    def busy(self):
        return bool((self.worker and self.worker.is_alive()) or (self.connector and self.connector.is_alive())
                    or getattr(self,'extra_jobs',{}))

    def safe_log(self,message):
        try:
            self.log(message)
        except Exception:
            # Diagnostic rendering cannot suppress task completion events.
            pass

    def active_profile_names(self):
        active=set(getattr(self,'extra_jobs',{}))
        main=getattr(self,'main_running_profiles',getattr(self,'running_profiles',[]))
        states=getattr(self,'window_states',{})
        owners=getattr(self,'profile_event_owners',{})
        main_token=getattr(self,'main_run_token',None)
        for profile in main:
            if main_token and owners.get(profile)!=main_token:
                continue
            state=states.get(profile,{})
            if state.get('_live') and state.get('status') in ('completed','failed','stopped'):
                continue
            active.add(profile)
        return active

    def profile_resume_available(self,profile):
        if not profile or getattr(self,'connecting',False):
            return False
        state=getattr(self,'window_states',{}).get(profile,{})
        connector=getattr(self,'connector',None)
        if connector and connector.is_alive():
            return False
        active=self.active_profile_names()
        if profile in active or len(active)>=MAX_GUI_WINDOWS:
            return False
        return not (getattr(self,'stopping_all',False) and self.busy())

    def set_location_hint(self):
        hints={'local':'直接操控本电脑的 Roxy；不连接或启动虚拟机',
               'host':'界面留在宿主机，虚拟机使用后台执行端',
               'guest':'请在虚拟机内运行本软件；开始后主界面自动最小化'}
        self.location_hint.set(hints[self.active_location])

    def change_location(self,event=None):
        if self.busy():
            return
        previous=self.active_location
        self.active_location=next(k for k,v in LOCATIONS.items() if v==self.location.get())
        previous_settings=self.collect()
        previous_settings['execution']=previous
        write_json(BASE/('settings-'+previous+'.json'),previous_settings)
        try:
            saved=json.loads((BASE/('settings-'+self.active_location+'.json')).read_text(encoding='utf-8-sig'))
            defaults=default_input_files()
            for key,var in self.paths.items():
                var.set(saved.get(key) or defaults[key])
        except (OSError,ValueError):
            defaults=default_input_files()
            for key,var in self.paths.items():
                var.set(defaults[key])
        self.source_mode.set(SOURCES.get(saved.get('source_mode') if 'saved' in locals() else self.settings.get('source_mode'),SOURCES['pickup']))
        browser_saved=saved if 'saved' in locals() else self.settings
        for attribute,value in (
            ('browser_provider',{'roxy':'Roxy','simprint':'Simprint','nex':'NEX Browser'}.get(browser_saved.get('browser_provider'),'Roxy')),
            ('nex_user_data_dir',browser_saved.get('nex_user_data_dir','auto')),
            ('nex_api_port',str(browser_saved.get('nex_api_port','auto'))),
            ('nex_team_id',str(browser_saved.get('nex_team_id','auto'))),
            ('simprint_root',browser_saved.get('simprint_root','auto')),
            ('simprint_proxy_name',browser_saved.get('simprint_proxy_name','')),
            ('simprint_require_proxy',browser_saved.get('simprint_require_proxy',True))):
            if hasattr(self,attribute):
                getattr(self,attribute).set(value)
        if hasattr(self,'nex_frame'):
            self.update_browser_fields()
        self.set_location_hint()
        self.render_window_rows(list(self.window_rows.values()),force=True)
        self.select_window()

    def update_browser_fields(self):
        for frame,provider in ((self.nex_frame,'NEX Browser'),(self.simprint_frame,'Simprint')):
            if self.browser_provider.get() == provider:
                frame.grid()
            else:
                frame.grid_remove()

    def collect(self):
        selected_window=self.window_tree.selection()
        profiles=[variable.get().strip() for variable in self.window_profiles[
            :min(MAX_GUI_WINDOWS,max(1,int(self.window_count.get())))]]
        profile_slots=stable_profile_slots(self.settings,profiles,
                                          reorder=profiles!=self.settings.get('profiles'))
        return {**self.settings,'profile':self.profile.get().strip(),'retries':int(self.retries.get()),
                'browser_provider':{'Roxy':'roxy','Simprint':'simprint','NEX Browser':'nex'}[self.browser_provider.get()],
                'nex_user_data_dir':self.nex_user_data_dir.get().strip(),
                'nex_api_port':self.nex_api_port.get().strip(),
                'nex_team_id':self.nex_team_id.get().strip(),
                'nex_create_count':int(self.nex_create_count.get()),
                'nex_create_names':[line.strip() for line in self.nex_create_names.get('1.0','end').splitlines() if line.strip()],
                'nex_create_missing':self.nex_create_missing.get(),
                'simprint_root':self.simprint_root.get().strip(),
                'simprint_proxy_name':self.simprint_proxy_name.get().strip(),
                'simprint_require_proxy':self.simprint_require_proxy.get(),
                'execution':next(k for k,v in LOCATIONS.items() if v==self.location.get()),
                'mode':next(k for k,v in MODES.items() if v==self.mode.get()),
                'resume_step':step_from_label(self.resume.get()) or 'auto',
                'keep_form':self.keep_form.get(),'repo_name':self.repo_name.get().strip(),
                'repo_enabled':self.repo_enabled.get(),'repo_random':self.repo_random.get(),'repo_private':self.repo_private.get(),
                'credentials_random':True,'source_mode':next(k for k,v in SOURCES.items() if v==self.source_mode.get()),
                'parallel_enabled':self.parallel_enabled.get(),
                'profiles':profiles,'profile_slots':profile_slots,
                'selected_profile':self.window_rows.get(selected_window[0],'') if selected_window else '',
                'window_resume_choices':dict(getattr(self,'window_resume_choices',{})),
                'oauth_enabled':self.oauth_enabled.get(),'oauth_base_url':self.oauth_base_url.get().strip(),
                 'zhike_base_url':self.zhike_base_url.get().strip(),
                'restriction_recovery_once':False,
                'typing_mode':next(k for k,v in TYPING.items() if v==self.typing.get()),
                'typing_delay_ms':int(self.delay.get()),'field_pause_seconds':float(self.pause.get()),
                'vmrun_path':self.vmrun.get().strip(),'vmx_path':self.vmx.get().strip(),'share_name':self.share.get().strip(),
                'start_hotkey':{k:v.get() for k,v in self.hotkey_vars['start'].items()},
                'stop_hotkey':{k:v.get() for k,v in self.hotkey_vars['stop'].items()},
                **{k:v.get().strip() for k,v in self.paths.items()}}

    def save_settings(self):
        if self.busy():
            return False
        try:
            settings=self.collect()
            if settings.get('oauth_base_url'):
                from get_oauth_url import gateway_url
                settings['oauth_base_url']=gateway_url(settings['oauth_base_url'])
            if settings['browser_provider'] == 'nex':
                from nex_backend import parse_api_port
                chosen_port=parse_api_port(settings['nex_api_port'])
                settings['nex_api_port']='auto' if chosen_port is None else str(chosen_port)
                from nex_mcp import window_names
                settings['nex_create_names']=window_names(settings['nex_create_names'],settings['nex_create_count'])
            if not settings['profile'] and not settings['parallel_enabled']:
                raise ValueError('请填写目标窗口名称。')
            if settings['parallel_enabled']:
                from multi_window import validated_profiles
                settings['profiles']=validated_profiles(settings)
                if settings['execution'] not in ('local','host'):
                    raise ValueError('多窗口并发请选择本机直接操控，或宿主机控制虚拟机；虚拟机内直接运行使用单窗口模式。')
            if not 50<=settings['typing_delay_ms']<=1000 or not .5<=settings['field_pause_seconds']<=10:
                raise ValueError('字符间隔应为 50–1000 毫秒，字段停顿应为 0.5–10 秒。')
            if self.oauth_key.get().strip():
                from oauth_config import save_oauth_key
                save_oauth_key(DATA,self.oauth_key.get())
                self.oauth_key.set('')
                self.oauth_key_status.set('已保存本机加密配置')
            if hasattr(self,'zhike_api_key') and self.zhike_api_key.get().strip():
                from zhike_api import save_protected
                save_protected('api-key', {'api_key': self.zhike_api_key.get().strip()})
                self.zhike_api_key.set('')
                self.zhike_key_status.set('已保存当前 Windows 用户加密配置')
            self.hotkeys.apply(settings['start_hotkey'],settings['stop_hotkey'])
            self.settings=settings
            self.render_window_rows(settings['profiles'])
            write_json(BASE/'ui-preferences.json',settings)
            write_json(BASE/('settings-'+settings['execution']+'.json'),settings)
            return True
        except Exception as exc:
            messagebox.showerror('设置未保存',str(exc),parent=self.root)
            return False

    def check_files(self):
        if not self.save_settings():
            return
        try:
            if self.settings['source_mode'] == 'pickup':
                from browser_pickup import read_lines, CODE_RE
                from pickup_annotations import parse_pickup_line
                rows=read_lines(self.settings.get('codes_path',''))
                if not rows: raise ValueError('提货码 TXT 是空文件。')
                parsed=[parse_pickup_line(text) for _,text in rows]
                if any(not CODE_RE.fullmatch(code) for code,_ in parsed):
                    raise ValueError('提货码 TXT 有不符合格式的行，请核对原文件。')
                self.log(f'提货码 TXT 格式检查通过：{len(rows)} 行；本次检查未领取或占用提货码。')
            else:
                from mailbox_source import read_mailboxes
                rows=read_mailboxes(self.settings.get('emails_path',''))
                self.log(f'邮箱 TXT 格式检查通过：{len(rows)} 条邮箱与接码 URL；本次检查未占用邮箱。')
            self.log('新账号将自动生成用户名和密码，创建成功后保存到桌面 github账号.txt。')
        except Exception as exc:
            messagebox.showerror('文件检查',str(exc),parent=self.root)

    def lock(self,locked):
        self.start_button.configure(state='disabled' if locked else 'normal')
        self.resume_button.configure(state='disabled' if locked else 'normal')
        for widget in self.editable:
            widget.configure(state='disabled' if locked else ('readonly' if isinstance(widget,ttk.Combobox) else 'normal'))
        if hasattr(self,'window_resume_step'):
            self.update_window_resume_controls(locked=locked)

    def connect_vm(self):
        if not self.save_settings():
            return
        if self.settings['execution']!='host':
            messagebox.showinfo('运行位置','虚拟机连接仅用于“宿主机控制虚拟机内 Roxy”。本机直接操控模式无需连接虚拟机。',parent=self.root)
            return
        from vm_bridge import HostController
        self.remote=HostController(self.log)
        self.connecting=True
        self.lock(True)
        self.status.set('正在连接虚拟机执行端…')
        def connect():
            try:
                self.remote.connect(self.settings)
                self.events.put(('connected',None))
            except Exception as exc:
                self.events.put(('connect_error',str(exc)))
        self.connector=threading.Thread(target=connect,daemon=True)
        self.connector.start()

    def start(self,from_selected=False,window_request=None):
        if self.busy() or not self.save_settings():
            return
        chosen=self.tree.selection() if from_selected and window_request is None else ()
        try:
            if window_request is not None:
                checkpoint=self.load_window_workflow(window_request['profile'])
                if window_checkpoint_token(checkpoint)!=window_request['checkpoint']:
                    raise ValueError('所选窗口的步骤记录已更新，请重新核对当前窗口和续办步骤。')
                settings=resolve_window_run_request(self.settings,window_request['profile'],
                                                     window_request['step'],checkpoint)
            else:
                settings=resolve_run_request(self.settings,resume=from_selected,
                                             selected_step=chosen[0] if chosen else None)
        except ValueError as exc:
            messagebox.showinfo('选择续办步骤',str(exc),parent=self.root)
            return
        if settings['mode']=='oauth' or (settings.get('oauth_enabled') and settings['mode'] in ('all','github')):
            try:
                from oauth_config import load_oauth_key
                load_oauth_key(DATA)
            except RuntimeError as exc:
                messagebox.showerror('OAuth 设置',str(exc),parent=self.root)
                return
        if settings.get('parallel_enabled'):
            if from_selected and window_request is None:
                selected=self.window_tree.selection()
                if not selected:
                    messagebox.showinfo('选择续办窗口','请先在“多窗口并发”的状态表中选中需要续办的窗口。',parent=self.root)
                    return
                profile=self.window_rows[selected[0]]
                settings={**settings,'profiles':[profile],'profile':profile}
            for profile in settings['profiles']:
                self.batch_results.pop(profile,None)
                if not hasattr(self,'window_states'):
                    self.window_states={}
                self.window_states[profile]={'profile':profile,'status':'pending',
                                             'message':'本次任务等待执行端启动。','_live':True}
            self.running_profiles=list(settings['profiles'])
        else:
            self.running_profiles=[]
        self.main_running_profiles=list(self.running_profiles)
        self.main_run_token=uuid.uuid4().hex
        self.main_outcome={}
        token=self.main_run_token
        event_profiles=list(self.main_running_profiles)
        if not hasattr(self,'profile_event_owners'):
            self.profile_event_owners={}
        for profile in event_profiles:
            self.profile_event_owners[profile]=token
        self.stopping_all=False
        self.gate=Gate()
        for var in self.result_vars.values():
            var.set('')
        self.lock(True)
        if settings['run_intent']=='new':
            self.safe_log('新建一轮：打开目标浏览器，人工验证通过后按 TXT 顺序读取并临时锁定邮箱；确认注册成功后才标注“:注册成功”。已保存的续办范围和选中步骤不用于本次新建。')
            self.status.set('新建完整流程；可按停止快捷键')
        else:
            step=LABELS.get(settings['resume_step'],'按续办范围自动核对当前任务')
            self.safe_log('续办当前任务：'+MODES[settings['mode']]+'；起点：'+step+'。沿用本轮已绑定邮箱与资料。')
            self.status.set('正在续办：'+step)
        if settings['execution'] in ('local','host'):
            from vm_bridge import HostController, LocalController
            callback=lambda windows:self.events.put(('window_progress',{'token':token,'windows':windows}))
            controller=LocalController if settings['execution']=='local' else HostController
            try:
                self.remote=controller(self.log,on_profile_progress=callback)
            except Exception:
                self.finish_main_job({'status':'failed','message':'未能连接执行端，未开始本轮业务；请核对连接后继续。',
                                      '_gui_run_token':token,'_gui_profiles':event_profiles,'actions':[]})
                return
        remote=self.remote
        outcome=self.main_outcome
        def work():
            result={'status':'failed','message':'执行线程提前退出，本轮邮箱与账号资料已保留。','actions':[]}
            try:
                result=remote.run(settings) if settings['execution'] in ('local','host') else execute(settings,self.gate,self.log)
            except Exception as exc:
                result={'status':'failed','message':str(exc),'actions':[]}
                self.safe_log(str(exc))
            finally:
                if not isinstance(result,dict):
                    result={'status':'failed','message':'执行端未返回有效结果，检查点已保留。','actions':[]}
                outcome['result']=result
                self.events.put(('done',{**result,'_gui_run_token':token,'_gui_profiles':event_profiles}))
        self.worker=threading.Thread(target=work,daemon=True)
        try:
            self.worker.start()
        except Exception:
            self.finish_main_job({'status':'failed','message':'执行线程未能启动，未开始业务；已保存配置。',
                                  '_gui_run_token':token,'_gui_profiles':event_profiles,'actions':[]})
        if settings['execution']=='guest':
            self.root.after(80,self.root.iconify)

    def stop(self):
        self.stopping_all=True
        if self.gate:
            self.gate.stop()
        if self.remote:
            self.remote.stop()
        for job in list(getattr(self,'extra_jobs',{}).values()):
            job['controller'].stop()
        self.status.set('已请求停止，保留当前页面与步骤记录')
        self.log('收到停止请求。')

    def select_step(self,event=None):
        chosen=self.tree.selection()
        if chosen:
            self.resume.set(self.tree.item(chosen[0],'text'))
            try:
                progress=json.loads(self.progress_path().read_text(encoding='utf-8-sig'))
                item=progress.get('steps',{}).get(chosen[0],{})
                self.step_detail.set(item.get('message') or '已选择 '+LABELS[chosen[0]]+'；点击“继续当前任务 / 选中步骤”才会使用此起点。“新建一轮”仍从完整流程开始。')
            except (OSError,ValueError):
                self.step_detail.set('已选择 '+LABELS[chosen[0]])

    def refresh_progress(self):
        if self.closed:
            return
        try:
            text=self.progress_path().read_text(encoding='utf-8-sig')
            selected=self.window_tree.selection() if hasattr(self,'window_tree') else ()
            profile=self.window_rows.get(selected[0]) if selected else None
            if profile:
                view=self.resumable_window_workflow(profile)
                if view:
                    text=json.dumps(view,ensure_ascii=False,sort_keys=True)
            if text!=self.last_progress:
                progress=json.loads(text)
                self.last_progress=text
                if progress.get('source_mode') in SOURCES:
                    self.update_source_steps(progress['source_mode'])
                for key in VISIBLE_LABELS:
                    item=progress.get('steps',{}).get(key,{})
                    self.tree.item(key,values=(STATUS_LABELS.get(item.get('status'),'待执行'),item.get('finished_at') or item.get('started_at','')))
                current=progress.get('current')
                if current in LABELS and progress.get('status')=='running' and self.busy():
                    self.status.set('正在执行：'+LABELS[current])
        except (OSError,ValueError):
            pass
        try:
            if hasattr(self,'window_resume_step'):
                self.update_window_resume_controls()
        finally:
            if not self.closed:
                self.root.after(500,self.refresh_progress)

    def show_history(self):
        try:
            data=json.loads(self.progress_path().read_text(encoding='utf-8-sig'))
        except (OSError,ValueError):
            data={}
        window=tk.Toplevel(self.root)
        window.title('步骤历史记录')
        window.geometry('760x450')
        output=ScrolledText(window,wrap='word')
        output.pack(fill='both',expand=True)
        for event in data.get('history',[]):
            output.insert('end',event.get('time','')+'  '+LABELS.get(event.get('step'),'?')+'  '+STATUS_LABELS.get(event.get('event'),event.get('event',''))+'\n'+event.get('message','')+'\n')
        output.configure(state='disabled')

    def pump(self):
        if self.closed:
            return
        try:
            while True:
                kind,payload=self.events.get_nowait()
                if kind=='log':
                    self.output.configure(state='normal')
                    self.output.insert('end',payload+'\n')
                    self.output.see('end')
                    self.output.configure(state='disabled')
                elif kind=='start':
                    self.start(False)
                elif kind=='stop':
                    self.stop()
                elif kind=='window_progress':
                    if isinstance(payload,dict):
                        token=payload.get('token')
                        rows=self.owned_profile_rows(payload.get('windows',[]),token)
                    else:
                        rows=payload
                    self.update_window_progress(rows)
                elif kind=='profile_done':
                    self.finish_profile_job(payload)
                elif kind=='nex_created':
                    self.connector=None
                    self.connecting=False
                    self.lock(False)
                    if payload.get('status')!='completed':
                        self.log(payload.get('message','NEX窗口创建未完成。'))
                        self.status.set('NEX窗口创建未完成，已保留记录。')
                    else:
                        names=payload['names'][:MAX_GUI_WINDOWS]
                        self.window_count.set(len(names))
                        for index,variable in enumerate(self.window_profiles):
                            variable.set(names[index] if index<len(names) else '')
                        self.profile.set(names[0])
                        self.settings.update(profiles=names,profile=names[0],parallel_enabled=True)
                        self.parallel_enabled.set(True)
                        self.render_window_rows(names)
                        self.save_settings()
                        self.log('NEX窗口已创建或确认存在：'+str(len(payload['names']))+'个；新建'+str(payload['created'])+'个。')
                        self.status.set('NEX窗口已就绪，可新建流程。')
                elif kind in ('connected','connect_error'):
                    self.connecting=False
                    self.lock(False)
                    self.status.set('已连接虚拟机执行端，可开始' if kind=='connected' else '连接未完成：'+payload)
                    if kind=='connect_error':
                        self.log(payload)
                elif kind=='done':
                    self.finish_main_job(payload)
        except queue.Empty:
            pass
        except Exception:
            # A failed widget update must not stop the event loop permanently.
            pass
        finally:
            try:
                if hasattr(self,'reap_finished_jobs'):
                    self.reap_finished_jobs()
            finally:
                if not self.closed:
                    self.root.after(100,self.pump)

    def finish_main_job(self,payload):
        token=payload.get('_gui_run_token')
        retired=getattr(self,'retired_generations',set())
        if token and (token!=getattr(self,'main_run_token',None) or token in retired):
            return
        main_profiles=payload.get('_gui_profiles',getattr(self,'main_running_profiles',self.running_profiles))
        if payload.get('status') not in ('completed','failed','stopped'):
            payload={**payload,'status':'failed','message':'执行端未返回有效终态，检查点已保留。'}
        if main_profiles and not payload.get('windows'):
            if payload.get('status')=='completed':
                payload={**payload,'status':'failed','message':'并发执行端未返回各窗口结果，请保留现场并核对对应步骤。'}
            fallback={'status':payload['status'],'message':payload.get('message','批次未完成，已有检查点保留。')}
            payload={**payload,'windows':[self.profile_terminal_row(profile,fallback) for profile in main_profiles]}
        rows=self.owned_profile_rows(payload.get('windows',[]),token)
        rows=[self.profile_terminal_row(row['profile'],row) for row in rows]
        self.main_running_profiles=[]
        self.worker=None
        self.running_profiles=list(getattr(self,'extra_jobs',{}))
        if not hasattr(self,'retired_generations'):
            self.retired_generations=set()
        if token:
            self.retired_generations.add(token)
        # Release lifecycle ownership before touching widgets so failed widget
        # rendering can always be reconciled on the next scheduled poll.
        self.batch_results.update({value['profile']:value for value in rows})
        if not hasattr(self,'window_states'):
            self.window_states={}
        for row in rows:
            self.window_states[row['profile']]={**row,'_live':True}
        self.lock(self.busy() if hasattr(self,'busy') else bool(getattr(self,'extra_jobs',{})))
        self.status.set({'completed':'本轮完成','stopped':'已停止，可从当前步骤继续',
                         'failed':'本轮未完成，可从对应窗口断点继续'}.get(payload['status'],'本轮结束'))
        if not main_profiles:
            for key,var in self.result_vars.items():
                var.set(payload.get(key,''))
        if rows:
            self.update_window_progress(rows)
            self.select_window()

    def reap_finished_jobs(self):
        """Reconcile a terminated local supervisor even if its event was lost."""
        for profile,job in list(getattr(self,'extra_jobs',{}).items()):
            worker=job.get('worker')
            if worker is not None and worker.is_alive() is False:
                result=job.get('outcome',{}).get('result') or {
                    'status':'failed','message':'此窗口执行线程已退出，已有步骤和本轮邮箱保留；可核对后从断点继续。','actions':[]}
                self.finish_profile_job({'profile':profile,'token':job['token'],'result':result})
        worker=getattr(self,'worker',None)
        if worker is not None and worker.is_alive() is False:
            result=getattr(self,'main_outcome',{}).get('result') or {
                'status':'failed','message':'执行线程已退出，已有步骤和本轮邮箱保留；可选择停止窗口的断点。','actions':[]}
            self.finish_main_job({**result,'_gui_run_token':getattr(self,'main_run_token',None),
                '_gui_profiles':list(getattr(self,'main_running_profiles',[]))})
        connector=getattr(self,'connector',None)
        if getattr(self,'connecting',False) and connector is not None and connector.is_alive() is False:
            self.connecting=False
            self.lock(self.busy())

    def owned_profile_rows(self,rows,token):
        if token and token in getattr(self,'retired_generations',set()):
            return []
        owners=getattr(self,'profile_event_owners',{})
        extras=getattr(self,'extra_jobs',{})
        return [value for value in rows if isinstance(value,dict) and value.get('profile')
                and (owners.get(value['profile'])==token if token else value['profile'] not in extras)]

    def profile_terminal_row(self,profile,result):
        loader=getattr(self,'load_window_workflow',None)
        checkpoint=loader(profile) if callable(loader) else {}
        previous=getattr(self,'window_states',{}).get(profile,{})
        value=terminal_profile_result(profile,result,previous,checkpoint)
        if (not (result.get('current') or result.get('current_step'))
                and checkpoint.get('status')=='completed'
                and checkpoint.get('round_id')
                and checkpoint['round_id']==(value.get('round_id') or value.get('workflow_round_id'))):
            value.update(status='completed',message=checkpoint.get('message') or '本轮已有完成检查点；执行端连接已结束。')
        if value.get('status') not in ('completed','failed','stopped'):
            value.update(status='failed',message='执行端结果没有有效终态，本轮邮箱与账号资料已保留。')
        value['_controller_finished']=True
        return value

    def finish_profile_job(self,payload):
        profile,token=payload.get('profile'),payload.get('token')
        job=getattr(self,'extra_jobs',{}).get(profile)
        if not job or job.get('token')!=token or getattr(self,'profile_event_owners',{}).get(profile)!=token:
            return
        result=payload.get('result') or {}
        if result.get('windows'):
            result=next((value for value in result['windows'] if value.get('profile')==profile),
                        {'status':'failed','message':'执行端没有返回此窗口的对应结果，检查点已保留。'})
        if result.get('profile') not in (None,profile):
            result={'status':'failed','message':'执行端结果与此窗口不符，已保留本轮检查点。'}
        row=self.profile_terminal_row(profile,result)
        self.extra_jobs.pop(profile,None)
        if not hasattr(self,'retired_generations'):
            self.retired_generations=set()
        self.retired_generations.add(token)
        self.batch_results[profile]=row
        self.window_states[profile]={**row,'_live':True}
        self.update_window_progress([row])
        self.running_profiles=[name for name in getattr(self,'running_profiles',[])
                               if name!=profile or name in self.active_profile_names()]
        self.lock(self.busy())
        selected=self.window_tree.selection()
        if selected and self.window_rows.get(selected[0])==profile:
            self.select_window()

    def render_window_rows(self,profiles,force=False):
        if not force and list(self.window_rows.values())==profiles:
            return
        self.batch_results={}
        self.window_states={}
        self.window_tree.delete(*self.window_tree.get_children())
        self.window_rows={}
        for index,profile in enumerate(profiles):
            iid=str(index)
            self.window_rows[iid]=profile
            status,current='待执行',''
            if profile:
                from multi_window import profile_data_directory
                directory=profile_data_directory(self.profile_root(),profile)
                try:
                    progress=json.loads((directory/'workflow-progress.json').read_text(encoding='utf-8-sig'))
                    if progress.get('profile')==profile:
                        self.window_states[profile]={**progress,'_live':False}
                        saved_status=progress.get('status')
                        status=('待核对（上次执行中）' if saved_status=='running' else
                                STATUS_LABELS.get(saved_status,'待执行'))
                        current=LABELS.get(progress.get('current'),'')
                    result=json.loads((directory/'last-result.json').read_text(encoding='utf-8-sig'))
                    same_workflow=(result.get('profile')==profile
                                   and result.get('status')==progress.get('status')
                                   and (not result.get('current_step') or result.get('current_step')==progress.get('current'))
                                   and (not progress.get('round_id') or result.get('round_id')==progress.get('round_id')))
                    if same_workflow:
                        self.batch_results[profile]=result
                        if self.window_states.get(profile,{}).get('status')!='running':
                            self.window_states[profile]={**result,'_live':False}
                except (OSError,ValueError):
                    pass
            self.window_tree.insert('', 'end',iid=iid,values=(profile,status,current))
        if profiles:
            selected=next((iid for iid,profile in self.window_rows.items()
                           if profile==self.settings.get('selected_profile')),'0')
            self.window_tree.selection_set(selected)

    def update_window_progress(self,windows):
        if not hasattr(self,'window_states'):
            self.window_states={}
        for value in windows:
            iid=next((key for key,profile in self.window_rows.items() if profile==value.get('profile')),None)
            if iid is not None:
                previous=self.window_states.get(value['profile'],{})
                old_round=previous.get('round_id') or previous.get('workflow_round_id')
                new_round=value.get('round_id') or value.get('workflow_round_id')
                if old_round and new_round and old_round!=new_round:
                    continue
                retained={key:previous[key] for key in ('round_id','workflow_round_id','worker_pid',
                    'worker_started_at') if key in previous}
                self.window_states[value['profile']]={**retained,**value,'_live':True}
                current=value.get('current') or value.get('current_step')
                self.window_tree.item(iid,values=(value['profile'],
                    STATUS_LABELS.get(value.get('status'),value.get('status','')),
                    LABELS.get(current,current or '')))
        selected=self.window_tree.selection()
        profile=self.window_rows.get(selected[0]) if selected else None
        if hasattr(self,'step_detail'):
            detail=window_status_detail(profile,self.window_states.get(profile,{}))
            self.step_detail.set(detail)
            if hasattr(self,'status'):
                self.status.set(detail)
        if hasattr(self,'window_resume_step'):
            self.update_window_resume_controls()

    def profile_root(self):
        return DATA/'local' if self.active_location=='local' else DATA

    def progress_path(self):
        if self.parallel_enabled.get():
            selected=self.window_tree.selection()
            profile=self.window_rows.get(selected[0]) if selected else None
            if profile:
                from multi_window import profile_data_directory
                return profile_data_directory(self.profile_root(),profile)/'workflow-progress.json'
        if self.active_location=='local':
            from multi_window import profile_data_directory
            return profile_data_directory(self.profile_root(),self.settings['profile'])/'workflow-progress.json'
        return DATA/'workflow-progress.json'

    def load_window_workflow(self,profile):
        from multi_window import profile_data_directory
        try:
            path=profile_data_directory(self.profile_root(),profile)/'workflow-progress.json'
            value=json.loads(path.read_text(encoding='utf-8-sig'))
            if isinstance(value,dict) and value.get('source_mode') not in SOURCES:
                for name in ('github-session.json','github-preparation.json'):
                    try:
                        binding=json.loads(path.with_name(name).read_text(encoding='utf-8-sig'))
                        if (binding.get('profile')==profile and binding.get('source_kind') in SOURCES
                                and binding.get('workflow_round_id')==value.get('round_id')):
                            value['source_mode']=binding['source_kind']
                            break
                    except (OSError,ValueError):
                        pass
            return value if isinstance(value,dict) and value.get('profile')==profile else {}
        except (OSError,ValueError):
            return {}

    def resumable_window_workflow(self,profile):
        checkpoint=self.load_window_workflow(profile)
        if checkpoint.get('status')!='running':
            return checkpoint
        state=getattr(self,'window_states',{}).get(profile,{})
        matching=(not checkpoint.get('round_id') or
                  (state.get('round_id') or state.get('workflow_round_id'))==checkpoint['round_id'])
        ended=bool(matching and state.get('_controller_finished') and
                   state.get('status') in ('completed','failed','stopped') and
                   profile not in self.active_profile_names())
        idle=(not self.busy() and self.active_location=='host' and idle_signed_agent(self.profile_root()))
        if not ended and not idle:
            return checkpoint
        status=state['status'] if ended else 'failed'
        message=(state.get('message') if ended else
                 '执行端已确认空闲，上次运行检查点未收尾；本轮邮箱与账号资料已保留，请先核对，再显式续办。')
        # This is a display-only reconciliation. Resume context still names the
        # exact on-disk running status so the backend can reject any later change.
        value={**checkpoint,'status':status,'message':message,'_resume_context_status':'running'}
        self.window_states[profile]={**terminal_profile_result(profile,{'status':status,'message':message},state,checkpoint),
                                      '_controller_finished':True,'_live':True}
        return value

    def remember_window_resume_choice(self,event=None):
        profile=getattr(self,'window_resume_profile',None)
        checkpoint=getattr(self,'window_resume_checkpoint',{})
        if not profile or checkpoint.get('profile')!=profile:
            return
        step=step_from_label(self.window_resume_step.get())
        if step is None:
            return
        key=self.window_resume_location+'|'+profile
        self.window_resume_choices[key]={'step':step,'checkpoint':window_checkpoint_token(checkpoint)}
        if event is not None:
            self.update_window_resume_controls()

    def update_window_resume_controls(self,locked=None):
        self.remember_window_resume_choice()
        selected=self.window_tree.selection()
        profile=self.window_rows.get(selected[0]) if selected else None
        checkpoint=self.resumable_window_workflow(profile) if profile else {}
        location=self.active_location
        choice=self.window_resume_choices.get(location+'|'+profile) if profile else None
        step=default_window_resume_step(profile,checkpoint,choice) if profile else None
        self.window_resume_profile=profile
        self.window_resume_location=location
        self.window_resume_checkpoint=checkpoint
        source=checkpoint.get('source_mode') or self.settings.get('source_mode','pickup')
        labels=dict(steps_for_source(source))
        self.window_resume_combo.configure(values=list(labels.values()))
        self.window_resume_step.set(labels.get(step,''))
        status=checkpoint.get('status')
        if not profile:
            label='当前窗口：尚未选择，请点击上方窗口行'
        elif status=='completed':
            label='当前窗口：'+profile+' · 本轮已完成，可手动选择要执行的步骤'
        elif not checkpoint:
            label='当前窗口：'+profile+' · 未找到本轮断点，不会自动新建或取下一邮箱'
        else:
            label='当前窗口：'+profile+' · '+STATUS_LABELS.get(status,status or '待核对')
        self.window_resume_label.set(label)
        if profile and checkpoint.get('_resume_context_status'):
            iid=next((key for key,name in self.window_rows.items() if name==profile),None)
            if iid is not None:
                self.window_tree.item(iid,values=(profile,STATUS_LABELS.get(status,status),
                    LABELS.get(checkpoint.get('current'),'')))
            detail=window_status_detail(profile,self.window_states[profile])
            if hasattr(self,'status'):
                self.status.set(detail)
            if hasattr(self,'step_detail'):
                self.step_detail.set(detail)
        enabled=bool(profile and status in ('failed','stopped','completed') and self.profile_resume_available(profile)
                     and location in ('local','host'))
        self.window_resume_combo.configure(state='readonly' if enabled else 'disabled')
        self.window_resume_button.configure(state='normal' if enabled and step else 'disabled')
        reset_enabled=bool(profile and status in ('failed','stopped')
                           and self.profile_resume_available(profile) and location in ('local','host'))
        self.window_reset_button.configure(state='normal' if reset_enabled else 'disabled')
        self.window_stop_button.configure(state='normal' if profile and profile in self.active_profile_names()
                                          and location in ('local','host') else 'disabled')

    def stop_selected_window(self):
        selected=self.window_tree.selection()
        profile=self.window_rows.get(selected[0]) if selected else None
        if not profile or profile not in self.active_profile_names():
            return
        from vm_bridge import HostController,LocalController
        controller=(LocalController if self.active_location=='local' else HostController)(self.log)
        try:
            controller.stop_profile(profile,self.load_window_workflow(profile))
            self.window_stop_button.configure(state='disabled')
        except (RuntimeError,ValueError,WorkflowError) as exc:
            messagebox.showinfo('此窗口尚未停止',str(exc),parent=self.root)

    def reset_selected_window(self):
        selected=self.window_tree.selection()
        profile=self.window_rows.get(selected[0]) if selected else None
        checkpoint=self.resumable_window_workflow(profile) if profile else {}
        if (not profile or not self.profile_resume_available(profile)
                or checkpoint.get('status') not in ('failed','stopped')):
            messagebox.showinfo('单窗口清理','请先选中一个已停止或失败的窗口。',parent=self.root)
            return
        if not messagebox.askyesno('清理并重开窗口 '+profile,
                '永久停用此窗口当前邮箱，备份并清理旧任务，然后按顺序使用下一未用条目重新开始。\n'
                '其他窗口、历史账号和成本记录会保留。',parent=self.root):
            return
        if self.settings.get('oauth_enabled'):
            try:
                from oauth_config import load_oauth_key
                load_oauth_key(DATA)
            except RuntimeError as exc:
                messagebox.showerror('OAuth设置',str(exc),parent=self.root)
                return
        settings={**self.settings,'profile':profile,'profiles':[profile],
                  'parallel_enabled':True,'independent_resume':True,'run_intent':'new',
                  'mode':'all','resume_step':'auto',
                  'source_mode':checkpoint.get('source_mode',self.settings.get('source_mode','mailbox')),
                  'window_reset_id':uuid.uuid4().hex,
                  'window_reset_context':{key:checkpoint.get(key) for key in ('profile','round_id','current','status')}}
        settings['window_reset_context']['status']=checkpoint.get('_resume_context_status',checkpoint.get('status'))
        for key in ('resume_context','workflow_round_id','active_pickup_code_hash'):
            settings.pop(key,None)
        self.start_profile_resume(settings)

    def create_nex_windows(self):
        if self.busy() or not self.save_settings():
            return
        if self.settings.get('browser_provider')!='nex' or self.active_location not in ('local','host'):
            messagebox.showinfo('NEX创建窗口','请选择NEX Browser，并使用本机模式或宿主机控制虚拟机。',parent=self.root)
            return
        from vm_bridge import HostController,LocalController
        settings=dict(self.settings)
        controller=(LocalController if self.active_location=='local' else HostController)(self.log)
        self.remote=controller
        self.connecting=True
        self.lock(True)
        self.status.set('正在通过NEX MCP创建窗口并随机绑定已有代理…')
        def work():
            try:
                result=controller.create_nex_windows(settings,settings['nex_create_names'])
            except Exception as exc:
                result={'status':'failed','message':str(exc)}
            self.events.put(('nex_created',result))
        self.connector=threading.Thread(target=work,daemon=True)
        try:
            self.connector.start()
        except Exception:
            self.connector=None
            self.connecting=False
            self.lock(False)
            self.status.set('创建窗口线程未能启动，未调用NEX。')

    def resume_selected_window(self):
        selected=self.window_tree.selection()
        profile=self.window_rows.get(selected[0]) if selected else None
        if not profile:
            messagebox.showinfo('选择续办窗口','请先点击窗口状态表中的一个停止或失败窗口。',parent=self.root)
            return
        if not self.profile_resume_available(profile):
            messagebox.showinfo('此窗口暂不能续办','此窗口已在执行、正在停止，或并发窗口已达到4个；其他停止窗口可在有空位时独立继续。',parent=self.root)
            return
        self.remember_window_resume_choice()
        step=step_from_label(self.window_resume_step.get())
        checkpoint=self.resumable_window_workflow(profile)
        try:
            settings=resolve_window_run_request(self.settings,profile,step,checkpoint)
            if (profile!=self.window_resume_profile
                    or window_checkpoint_token(checkpoint)!=window_checkpoint_token(self.window_resume_checkpoint)):
                raise ValueError('所选窗口的步骤记录已更新，请重新核对当前窗口和续办步骤。')
        except ValueError as exc:
            self.update_window_resume_controls()
            messagebox.showinfo('此窗口暂不能续办',str(exc),parent=self.root)
            return
        if settings['mode']=='oauth' or (settings.get('oauth_enabled') and settings['mode'] in ('all','github')):
            try:
                from oauth_config import load_oauth_key
                load_oauth_key(DATA)
            except RuntimeError as exc:
                messagebox.showerror('OAuth 设置',str(exc),parent=self.root)
                return
        self.start_profile_resume({**settings,'independent_resume':True})

    def start_profile_resume(self,settings):
        profile=settings['profile']
        if not self.profile_resume_available(profile):
            return False
        from vm_bridge import HostController, LocalController
        token=uuid.uuid4().hex
        callback=lambda windows:self.events.put(('window_progress',{'token':token,'windows':windows}))
        controller_type=LocalController if settings['execution']=='local' else HostController
        controller=controller_type(self.log,on_profile_progress=callback)
        if not hasattr(self,'extra_jobs'):
            self.extra_jobs={}
        if not hasattr(self,'profile_event_owners'):
            self.profile_event_owners={}
        self.profile_event_owners[profile]=token
        checkpoint=self.load_window_workflow(profile)
        previous=getattr(self,'window_states',{}).get(profile,{})
        row=terminal_profile_result(profile,{'status':'pending','message':'此窗口正在独立续办，其他窗口继续执行。'},
                                    previous,checkpoint)
        if not hasattr(self,'window_states'):
            self.window_states={}
        self.window_states[profile]={**row,'_live':True}
        self.stopping_all=False
        if profile not in self.running_profiles:
            self.running_profiles.append(profile)
        outcome={}
        def work():
            result={'status':'failed','message':'此窗口执行线程提前退出，本轮邮箱与账号资料已保留。','actions':[]}
            try:
                if settings.get('window_reset_id'):
                    controller.reset_window(settings,settings['window_reset_context'])
                    if controller.cancelled.is_set():
                        raise RuntimeError('已清理此窗口，已按停止要求取消自动重开。')
                result=controller.run(settings)
            except Exception as exc:
                result={'status':'failed','message':str(exc),'actions':[]}
                self.safe_log('['+profile+'] '+str(exc))
            finally:
                if not isinstance(result,dict):
                    result={'status':'failed','message':'此窗口执行端未返回有效结果，检查点已保留。','actions':[]}
                outcome['result']=result
                self.events.put(('profile_done',{'profile':profile,'token':token,'result':result}))
        worker=threading.Thread(target=work,daemon=True)
        self.extra_jobs[profile]={'controller':controller,'worker':worker,'token':token,'outcome':outcome}
        self.lock(True)
        self.update_window_progress([row])
        self.safe_log('['+profile+'] 清理旧任务后自动新建此窗口流程；其他窗口保持执行。'
                     if settings.get('window_reset_id') else
                     '['+profile+'] 独立续办：'+LABELS[settings['resume_step']]+'；其他窗口保持执行。')
        try:
            worker.start()
        except Exception:
            self.finish_profile_job({'profile':profile,'token':token,'result':{
                'status':'failed','message':'此窗口执行线程未能启动，未开始业务，检查点已保留。','actions':[]}})
            return False
        return True

    def select_window(self,event=None):
        self.last_progress=None
        selected=self.window_tree.selection()
        profile=self.window_rows.get(selected[0]) if selected else None
        result=self.batch_results.get(profile) or {}
        for key,var in self.result_vars.items():
            var.set(result.get(key,''))
        for key in VISIBLE_LABELS:
            self.tree.item(key,values=('待执行',''))
        value=getattr(self,'window_states',{}).get(profile) or result
        self.update_source_steps(value.get('source_mode') or self.load_window_workflow(profile).get('source_mode')
                                 if profile else None)
        detail=window_status_detail(profile,value)
        self.step_detail.set(detail)
        if hasattr(self,'status'):
            self.status.set(detail)
        if hasattr(self,'window_resume_step'):
            self.update_window_resume_controls()

    def close(self):
        zhike_panel = getattr(self, 'zhike_panel', None)
        if zhike_panel and zhike_panel.busy:
            messagebox.showinfo('知客 API 请求处理中',
                                '当前兑换或订单请求尚未结束。请等待结果保存后再关闭软件。',
                                parent=self.root)
            return
        if zhike_panel and zhike_panel.pending_state_save:
            messagebox.showwarning('知客订单尚未保存',
                                   '最新订单已保留在界面和加密恢复文件中。请先点击“重试保存订单”再关闭软件。',
                                   parent=self.root)
            return
        self.stop()
        if self.remote:
            try:
                self.remote.bridge.send('shutdown')
            except Exception:
                pass
        self.closed=True
        self.hotkeys.commands.put(('quit',))
        self.hotkeys.join(timeout=1)
        self.root.destroy()

    def run(self):
        self.root.mainloop()
