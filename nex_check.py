"""Fixed NEX setup check: list/bind/open existing 1,2,3; no business pages."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import uuid

from roxy_helper import BASE, DATA, Gate, WorkflowError, write_json


def installation_version():
    script = ("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
        "Get-CimInstance Win32_Process -Filter \"Name='NexBrowser.exe'\" | "
        "Where-Object {$_.ExecutablePath} | Select-Object -ExpandProperty ExecutablePath -Unique | "
        "ForEach-Object { @{path=$_;version=(Get-Item -LiteralPath $_).VersionInfo.ProductVersion} } | ConvertTo-Json -Compress")
    result = subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',script],
        capture_output=True,timeout=12,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        return []
    try:
        value = json.loads(result.stdout.decode('utf-8-sig'))
        return value if isinstance(value,list) else [value]
    except (ValueError, UnicodeError):
        return []


def run_check(args):
    from browser_backend import configure
    import nex_backend as nex
    from multi_window import profile_data_directory
    from window_layout import apply_layout
    report = {'status':'started','phase':'configuration','version':'3.9.0','window_selection':'name',
        'checkedAt':datetime.now(timezone(timedelta(hours=8))).isoformat(),
        'business_requests':0,'profile_create_requests':0,'config_changes':0,'profiles':[]}
    try:
        settings = {}
        path = BASE / 'settings-host.json'
        if path.is_file():
            settings = json.loads(path.read_text(encoding='utf-8-sig'))
        settings.update(browser_provider='nex')
        for key in ('nex_user_data_dir','nex_api_port','nex_team_id'):
            if getattr(args,key,'auto') != 'auto':
                settings[key] = getattr(args,key)
        client = nex.NexClient(settings)
        report['api_port'] = client.port
        report['installation'] = installation_version()
        report['phase'] = 'window-list'
        rows = client.list_windows()
        report['total_windows'] = len(rows)
        report['windows'] = [{'name':nex.window_name(row),'runtimeState':row.get('runtimeState')}
            for row in rows]
        profiles = settings.get('profiles') or ['1','2','3']
        if profiles != ['1','2','3']:
            raise WorkflowError('本版接入检查只绑定已建的 1、2、3 号窗口，请核对新版窗口设置。')
        # Validate the whole set first, before opening a single window.
        for profile in profiles:
            nex.resolve_window(client,profile,nex.read_binding({'profile':profile},
                profile_data_directory(DATA,profile)))
        report['phase'] = 'window-binding'
        for index,profile in enumerate(profiles):
            gate = Gate()
            directory = profile_data_directory(DATA,profile)
            specific = {**settings,'profile':profile,'workflow_round_id':uuid.uuid4().hex,
                'run_intent':'new','execution':'host','layout_enabled':True,
                'window_count':3,'layout_slot':[3,1,2][index]}
            configure(specific,directory)
            if args.nex_open_check:
                info = nex.NexWorkflow(gate,lambda message:None,specific).run()
            else:
                binding = nex.read_binding(specific,directory)
                row,team = nex.resolve_window(client,profile,binding)
                binding = nex.update_name_binding(client,profile,binding,team)
                binding.setdefault('round_id',specific['workflow_round_id'])
                nex.claim_window(binding,directory)
                info = nex.bind_running(client,binding,directory)
            if info is None:
                report['profiles'].append({'profile':profile,'status':'closed'})
                continue
            layout = apply_layout(info['hwnd'],specific,gate) if args.nex_open_check else None
            binding = nex.read_binding(specific,directory)
            report['profiles'].append({'profile':profile,'status':'connected',
                'window_name':binding['window_name'],'team_id':binding['team_id'],
                'pid':info['pid'],'cdp_verified':True,'process_verified':True,'layout':layout})
        report['status'] = 'passed'
        report['phase'] = 'completed'
        return_code = 0
    except Exception as exc:
        report['status'] = 'failed'
        # Unknown/library exceptions can include response/configuration bytes.
        report['error'] = str(exc) if isinstance(exc,WorkflowError) else 'NEX 接入检查未完成，请保留当前报告。'
        report['error_type'] = type(exc).__name__
        report['needs_credential'] = report['phase']=='configuration' and '无法读取当前虚拟机用户' in report['error']
        return_code = 1
    write_json(Path(args.nex_check_report),report)
    return return_code
