"""Three neutral local fixture windows. Never contacts registration/mail/OAuth."""
from __future__ import annotations
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
import uuid

from roxy_helper import DATA, Gate, write_json
import browser_backend as backend
from browser_pickup import CDP, local_json
from window_layout import apply_layout, window_rect, primary_work_area, quadrant_rect


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        raw = b'<!doctype html><meta charset=utf-8><title>Simprint local isolation check</title><p>Local browser verification</p>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, *args):
        pass


def sample(info, origin, marker):
    gate = Gate()
    browser = CDP(info['version']['webSocketDebuggerUrl'], gate, info['port'])
    page = None
    target = browser.call('Target.createTarget', {'url': origin, 'background': True})['targetId']
    try:
        for _ in range(100):
            targets = local_json(info['port'], '/json/list')
            found = [row for row in targets if row.get('id') == target and row.get('url', '').startswith(origin)]
            if found:
                page = CDP(found[0]['webSocketDebuggerUrl'], gate, info['port'])
                break
            time.sleep(.1)
        if not page:
            raise RuntimeError('Local verification target unavailable')
        expression = r'''(() => {
          const previous = localStorage.getItem('simprint_isolation_fixture');
          localStorage.setItem('simprint_isolation_fixture', MARKER);
          const c=document.createElement('canvas');c.width=300;c.height=80;
          const x=c.getContext('2d');x.fillStyle='#1267ac';x.fillRect(0,0,300,80);
          x.font='18px Arial';x.fillStyle='#ff7';x.fillText('Simprint local fixture 123',7,33);
          return {previous,canvas:c.toDataURL(),ua:navigator.userAgent,
            language:navigator.language,timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,
            rtc:typeof RTCPeerConnection,hardware:navigator.hardwareConcurrency,memory:navigator.deviceMemory};
        })()'''.replace('MARKER', json.dumps(marker))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            result = page.call('Runtime.evaluate', {'expression': expression, 'returnByValue': True})
            if not result.get('exceptionDetails'):
                value = result['result']['value']
                value['canvas_sha256'] = hashlib.sha256(value.pop('canvas').encode()).hexdigest()
                return value
            time.sleep(.1)
        raise RuntimeError('Local verification sample failed')
    finally:
        if page:
            page.close()
        browser.call('Target.closeTarget', {'targetId': target})
        browser.close()


def privacy_status(info):
    for _ in range(40):
        targets = local_json(info['port'], '/json/list')
        workers = [row for row in targets if row.get('type') == 'service_worker'
            and row.get('url', '').startswith('chrome-extension:') and row.get('url', '').endswith('/service-worker.js')]
        for worker in workers:
            cdp = CDP(worker['webSocketDebuggerUrl'], Gate(), info['port'])
            try:
                result = cdp.call('Runtime.evaluate', {'expression':
                    'chrome.runtime.getManifest().name==="Simprint Privacy Guard" ? chrome.storage.local.get("privacy_guard_status").then(x=>x.privacy_guard_status) : null',
                    'awaitPromise': True, 'returnByValue': True})
                value = result.get('result', {}).get('value')
                if isinstance(value, dict) and value.get('applied'):
                    return value
            finally:
                cdp.close()
        time.sleep(.25)
    raise RuntimeError('Privacy Guard did not report applied settings')


def run_smoke(root, report_path):
    server = ThreadingHTTPServer(('127.0.0.1', 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = 'http://127.0.0.1:' + str(server.server_port) + '/'
    rows, settings_list = [], []
    report = {'status': 'running', 'business_requests': 0, 'proxy_tested': False, 'windows': rows}
    try:
        for index, slot in enumerate((3, 1, 2)):
            settings = {'browser_provider': 'simprint', 'simprint_root': str(root),
                'profile': 'Simprint-Check-' + str(index + 1), 'workflow_round_id': uuid.uuid4().hex,
                'run_intent': 'new', 'simprint_require_proxy': False, 'simprint_proxy_name': '',
                'execution': 'guest', 'controller_execution': 'host', 'layout_enabled': True,
                'layout_slot': slot, 'window_count': 3}
            directory = DATA / 'simprint-check' / settings['profile']
            directory.mkdir(parents=True, exist_ok=True)
            settings_list.append((settings, directory))
            backend.configure(settings, directory)
            workflow = backend.SimprintWorkflow(Gate(), lambda message: None, settings)
            # Preserve this CLI's isolated directory instead of product journals.
            backend.configure(settings, directory)
            info = workflow.run()
            binding = backend._read_binding()
            apply_layout(info['hwnd'], settings, Gate())
            value = sample(info, origin, settings['profile'])
            assert value['previous'] is None, 'Local storage crossed environment boundary'
            expected = binding['device_configuration']
            assert value['hardware'] == expected['hardwareConcurrency'], 'Native CPU configuration was not applied'
            assert value['memory'] == expected['deviceMemory'], 'Native memory configuration was not applied'
            guard = privacy_status(info)
            rows.append({'profile': settings['profile'], 'env_uuid': binding['env_uuid'],
                'pid': info['pid'], 'port': info['port'], 'sample': value, 'privacy_guard': guard,
                'rect': list(window_rect(info['hwnd'])), 'slot': slot})
        assert len({row['env_uuid'] for row in rows}) == 3
        assert len({row['pid'] for row in rows}) == 3
        assert len({row['port'] for row in rows}) == 3
        settings, directory = settings_list[0]
        backend.configure(settings, directory)
        original_uuid = backend._read_binding()['env_uuid']
        backend.close_browser(settings['profile'], Gate())
        reopened_settings = {**settings, 'run_intent': 'resume'}
        workflow = backend.SimprintWorkflow(Gate(), lambda message: None, reopened_settings)
        backend.configure(reopened_settings, directory)
        reopened = workflow.run()
        repeated = sample(reopened, origin, 'reopened')
        assert backend._read_binding()['env_uuid'] == original_uuid, 'Resume replaced original environment'
        assert repeated['previous'] == settings['profile'], 'Reopen lost original local storage'
        report['reopen'] = {'same_environment': True, 'storage_preserved': True,
            'sample': repeated, 'canvas_changed': repeated['canvas_sha256'] != rows[0]['sample']['canvas_sha256']}
        assert (repeated['hardware'], repeated['memory']) != (
            rows[0]['sample']['hardware'], rows[0]['sample']['memory']), 'Reopen did not change supported JS device fields'
        report['reopen']['native_device_fields_changed'] = True
        report['distinct_canvas_count'] = len({row['sample']['canvas_sha256'] for row in rows})
        report['native_device_identity_count'] = len({(row['sample']['hardware'], row['sample']['memory']) for row in rows})
        assert report['native_device_identity_count'] == 3, 'Three native device configurations collided'
        report['limitations'] = ['TDC has no public control interface in this source.',
            'Native canvas random option did not change the local Canvas fixture.']
        report['status'] = 'passed'
    except Exception as error:
        report.update(status='failed', error=str(error))
        raise
    finally:
        for settings, directory in settings_list:
            backend.configure(settings, directory)
            try:
                backend.close_browser(settings['profile'], Gate())
            except Exception:
                pass
        server.shutdown()
        server.server_close()
        write_json(report_path, report)
    return report
