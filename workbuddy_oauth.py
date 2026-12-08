"""WorkBuddy international OAuth in the existing Roxy browser session."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from urllib.parse import parse_qs, urlsplit

from account_records import append_account_record, desktop_account_file
from browser_pickup import CDP, browser_info, digest, local_json
from github_signup import BrowserScreen, background_browser, page_creation_parameters, show_page_if_allowed
from mailbox_invalid import MailboxDisabled
from roxy_helper import DATA, AccessRestricted, Cancelled, WorkflowError, write_json


WORKBUDDY_HOSTS = {'workbuddy.ai', 'www.workbuddy.ai'}
PAGE_READY_TIMEOUT = 90.0
PAGE_CONTROLS_TIMEOUT = 120.0
PAGE_SETTLE_SECONDS = 1.2


class WorkBuddyAccountRestricted(WorkflowError):
    """An account policy denial must never enter the GitHub reopen branch."""
    def __init__(self):
        super().__init__('WorkBuddy 提示账号访问受限（Account Access Restricted），本轮授权失败；'
                         '已保留邮箱及账号资料并停止自动操作，此账号不再自动重试或重新获取授权链接。')


def validate_auth_url(value):
    if not isinstance(value, str):
        raise WorkflowError('授权接口没有返回有效的 auth_url。')
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise WorkflowError('授权接口返回的链接格式无效。') from None
    query = parse_qs(parsed.query)
    if (parsed.scheme != 'https' or parsed.hostname not in WORKBUDDY_HOSTS
            or port not in (None, 443) or parsed.username or parsed.password
            or parsed.path.rstrip('/') != '/login' or query.get('platform') != ['CLI']
            or len(query.get('state', [])) != 1 or not query['state'][0]):
        raise WorkflowError('接口返回的地址不符合 WorkBuddy 官方 CLI 授权链接格式。')
    return query['state'][0]


OAUTH_UI_CONTEXT = r'''(() => {
 const outer=globalThis.document,location=globalThis.location,query=new URLSearchParams(location.search);
 const visible=e=>{if(!e.getClientRects().length)return false;
   for(let n=e;n&&n.nodeType===1;n=n.parentElement){const s=outer.defaultView.getComputedStyle(n);
     if(n.hidden||s.display==='none'||s.visibility==='hidden'||s.visibility==='collapse'||Number(s.opacity)===0)return false;}return true;};
 const ownedShell=location.protocol==='https:'&&['workbuddy.ai','www.workbuddy.ai'].includes(location.hostname)&&
   location.pathname.replace(/\/$/,'')==='/login'&&query.get('platform')==='CLI'&&Boolean(query.get('state'));
 if(!ownedShell)return {document:outer,frame:null,count:0,ambiguous:false};
 const frames=Array.from(outer.querySelectorAll('iframe,frame')).filter(visible),allowed=[];
 const paths=['/auth/realms/copilot/protocol/openid-connect/auth','/auth/realms/copilot/login-actions/authenticate',
              '/auth/realms/copilot/login-actions/first-broker-login'];
 for(const frame of frames){try{const doc=frame.contentDocument,href=doc?.location;
   if(doc&&href.origin===location.origin&&paths.includes(href.pathname.replace(/\/$/,'')))allowed.push({document:doc,frame});
 }catch{}}
 if(frames.length===0)return {document:outer,frame:null,count:0,ambiguous:false};
 if(frames.length!==1||allowed.length!==1)return {document:outer,frame:null,count:frames.length,ambiguous:true};
 return {...allowed[0],count:1,ambiguous:false};
})()'''


OAUTH_STATE = r'''(() => {
 const ui=UI_CONTEXT,document=ui.document,location=globalThis.location;
 const getComputedStyle=e=>e.ownerDocument.defaultView.getComputedStyle(e);
 const vis=e=>{if(!e||!e.getClientRects().length)return false;
   for(let n=e;n&&n.nodeType===1;n=n.parentElement){const s=getComputedStyle(n);
     if(n.hidden||s.visibility==='hidden'||s.visibility==='collapse'||s.display==='none'||Number(s.opacity)===0)return false;}return true;};
 const clean=s=>(s||'').replace(/[\u200B-\u200D\uFEFF]/g,'').trim().replace(/\s+/g,' ');
 const compact=s=>clean(s).toLowerCase().replace(/\s+/g,'');
 const body=document.body?.innerText||'';
 const text=e=>clean(e?.innerText||e?.value||e?.getAttribute('aria-label')||e?.textContent);
 const native='button,a,[role=button],input[type=submit]';
 const blocked=e=>Boolean(e.disabled||e.closest('[disabled],[aria-disabled="true"],[inert]'));
 document.querySelectorAll('[data-roxy-oauth]').forEach(e=>e.removeAttribute('data-roxy-oauth'));
 const definitions={provider:/^(?:(?:sign up|sign in|log in|continue) with github|使用\s*github\s*注册)$/i,authorize:/^authorize(?:\s.+)?$/i};
 const descendants=root=>Array.from(root?.querySelectorAll('*')||[]);
 const leafMatch=(e,pattern)=>vis(e)&&pattern.test(text(e))&&
   !Array.from(e.children).some(c=>vis(c)&&pattern.test(text(c)));
 const isTitle=e=>vis(e)&&text(e).length<120&&compact(text(e)).includes('serviceagreementandprivacyterms');
 const titles=descendants(document.body).filter(e=>isTitle(e)&&!Array.from(e.children).some(isTitle));
 const policyDialog=e=>vis(e)&&compact(text(e)).includes('serviceagreement')&&compact(text(e)).includes('privacypolicy');
 const modalFor=title=>{
   const semantic=title.closest('dialog,[role=dialog],[aria-modal=true]');
   if(semantic&&vis(semantic))return semantic;
   let positioned=null;
   for(let node=title.parentElement;node&&node!==document.body;node=node.parentElement){
     if(!vis(node))continue;
     if(!positioned&&['fixed','absolute'].includes(getComputedStyle(node).position))positioned=node;
   }
   return positioned;
 };
 const semanticDialogs=descendants(document.body).filter(e=>e.matches('dialog,[role=dialog],[aria-modal=true]')&&policyDialog(e));
 const modalCandidates=Array.from(new Set([...titles.map(modalFor).filter(Boolean),...semanticDialogs]));
 const modals=modalCandidates.filter(e=>!modalCandidates.some(other=>other!==e&&e.contains(other)));
 const terms=titles.length>0||modals.length>0;
 const modalAmbiguous=modals.length>1||(titles.length>1&&modals.length===0);
 const modal=modals.length===1?modals[0]:null;
 const buttons={},ambiguous={};
 for(const [kind,pattern] of Object.entries(definitions)){
   const root=document.body;
   const controls=Array.from(root?.querySelectorAll(native)||[]).filter(vis);
   if(kind!=='authorize'){
     for(const leaf of descendants(root)){
       if(!leafMatch(leaf,pattern))continue;
       let target=leaf.closest(native);
       if(target&&!root.contains(target))target=null;
       if(!target){target=leaf;for(let n=leaf.parentElement;n&&n!==document.body;n=n.parentElement){
         if(!root.contains(n)||!pattern.test(text(n)))break;
         if(n.matches('[role=button],[onclick],[tabindex]')||getComputedStyle(n).cursor==='pointer')target=n;
         if(n===root)break;}}
       if(vis(target))controls.push(target);
     }
   }
   const candidates=Array.from(new Set(controls.filter(e=>{
     if(!pattern.test(text(e)))return false;
     if(kind==='provider'&&ui.frame&&e.matches('a[href]')){
       try{const href=new URL(e.href);return href.origin===location.origin&&href.pathname==='/auth/realms/copilot/broker/github/login';}catch{return false;}}
     return true;
   })));
   // A role container and its nested button belong to the same clickable control.
   const matches=kind==='authorize'?candidates:candidates.filter(e=>
     !candidates.some(other=>other!==e&&e.contains(other)));
   ambiguous[kind]=matches.length>1;
   if(matches.length===1&&!ambiguous[kind]){const e=matches[0];e.setAttribute('data-roxy-oauth',kind);
     buttons[kind]=!blocked(e)&&getComputedStyle(e).pointerEvents!=='none';}
 }
 if(modal&&!modalAmbiguous){
   const exits=descendants(modal).filter(e=>vis(e)&&
     (/^(?:cancel|close|[x\u00d7\u2715])$/i.test(text(e))||
      /^(?:close|cancel)$/i.test(e.getAttribute('aria-label')||e.getAttribute('title')||'')));
   const logical=Array.from(new Set(exits.map(e=>e.closest(native)||e)));
   const choices=logical.filter(e=>!logical.some(other=>other!==e&&e.contains(other)));
   const cancel=choices.filter(e=>/^cancel$/i.test(text(e)));
   const matches=cancel.length===1?cancel:choices;
   ambiguous.dismiss_terms=matches.length>1;
   if(matches.length===1){const e=matches[0];e.setAttribute('data-roxy-oauth','dismiss_terms');
     buttons.dismiss_terms=!blocked(e)&&getComputedStyle(e).pointerEvents!=='none';}
 }
 const consent=[],consentTargets=new Set();
 const policyOf=e=>{const s=compact(text(e));
   if(text(e).length>350||!/^(?:i(?:haveread|agree|acknowledge)|本人已阅读并(?:同意|知悉))/.test(s))return null;
   if(/marketing|newsletter|productupdates|promotional|promotions|subscribe|营销|订阅|推广|促销/.test(s))return null;
   const service=s.includes('serviceagreement')||s.includes('服务协议'),privacy=s.includes('privacypolicy')||s.includes('隐私政策');
   if(service&&!privacy)return 'service';if(privacy&&!service)return 'privacy';return null;};
 const boxCandidate=e=>{if(e.matches('input[type=checkbox],[role=checkbox],[aria-checked],[data-checked],[data-state]')||
   /checkbox|check-box|custom-box|agreement-check/i.test(String(e.className||'')))return true;
   if(!['DIV','SPAN','BUTTON'].includes(e.tagName)||!vis(e)||text(e).length>1)return false;
   const r=e.getBoundingClientRect();return r.width>=12&&r.width<=32&&r.height>=12&&r.height<=32&&
     r.width/r.height>=.75&&r.width/r.height<=1.3;};
 const readChecked=(box,row)=>{
   const input=box.matches('input[type=checkbox]')?box:box.querySelector('input[type=checkbox]');
   if(input)return input.checked;
   const stateNodes=[box];
   for(let parent=box.parentElement;parent&&row.contains(parent);parent=parent.parentElement){
     stateNodes.push(parent);if(parent===row)break;
   }
   for(const node of stateNodes){
     for(const name of ['aria-checked','data-checked','data-state']){
       const value=(node.getAttribute(name)||'').toLowerCase();
       if(['true','checked','on'].includes(value))return true;
       if(['false','unchecked','off'].includes(value))return false;
     }
     const classes=Array.from(node.classList||[]);
     if(classes.some(c=>/^(?:unchecked|unselected|is-unchecked|not-checked)$/i.test(c)))return false;
     if(classes.some(c=>/^(?:checked|selected|is-checked|is-selected)$/i.test(c)))return true;
   }
   for(const node of stateNodes){
     const rect=node.getBoundingClientRect();
     if(rect.width<12||rect.width>32||rect.height<12||rect.height>32)continue;
     const color=getComputedStyle(node).backgroundColor.match(/^rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)$/);
     if(color&&(!color[4]||Number(color[4])>.9)){
       const [r,g,b]=color.slice(1,4).map(Number);
       if(g>r+35&&g>80&&b>r+15)return true;
       if(Math.max(r,g,b)-Math.min(r,g,b)<12&&r>160&&r<250)return false;
     }
   }
   return null;
 };
 const policyNodes=terms?[]:descendants(document.body).filter(e=>vis(e)&&policyOf(e)&&
   !Array.from(e.children).some(c=>vis(c)&&policyOf(c)===policyOf(e)));
 for(const label of policyNodes){
   const policy=policyOf(label);let row=null,box=null;
   for(let node=label;node&&node!==document.body;node=node.parentElement){
     if(policyOf(node)!==policy)break;
     const candidates=[node,...descendants(node)].filter(boxCandidate);
     const inputs=candidates.filter(e=>e.matches('input[type=checkbox]'));
     const roles=candidates.filter(e=>e.matches('[role=checkbox]'));
     const visible=candidates.filter(vis).filter(e=>!candidates.some(c=>c!==e&&e.contains(c)&&vis(c)&&boxCandidate(c)));
     box=roles[0]||inputs[0]||visible[0];
     if(box){row=node;break;}
   }
   if(!row||!box)continue;
   const target=vis(box)?box:row;
   if(consentTargets.has(target))continue;
   consentTargets.add(target);
   const checked=readChecked(box,row);
   consent.push({policy,checked,enabled:!blocked(box),target});
 }
 consent.sort((a,b)=>a.policy===b.policy?0:a.policy==='service'?-1:1);
 const consentAmbiguous=['service','privacy'].some(policy=>consent.filter(c=>c.policy===policy).length>1);
 consent.forEach((item,index)=>{item.kind='consent'+index;item.target.setAttribute('data-roxy-oauth',item.kind);delete item.target;});
 const metaUser=document.querySelector('meta[name="user-login"]')?.content||
   document.querySelector('meta[name="octolytics-actor-login"]')?.content||'';
 const identity=body.match(/Verify your GitHub identity\s*\(([^)]+)\)/i)?.[1]||'';
 const query=new URLSearchParams(location.search);
 const geometry=Array.from(document.querySelectorAll('[data-roxy-oauth]')).map(e=>{
   const r=e.getBoundingClientRect();return [e.getAttribute('data-roxy-oauth'),
     Math.round(r.x),Math.round(r.y),Math.round(r.width),Math.round(r.height),blocked(e)];});
 return {host:location.hostname,path:location.pathname,protocol:location.protocol,ready:document.readyState,visible:globalThis.document.visibilityState==='visible',
   layout:JSON.stringify([document.documentElement.scrollHeight,document.defaultView.innerHeight,geometry]),
   platform:query.get('platform'),state:query.get('state'),scope:query.get('scope')||'',redirectUri:query.get('redirect_uri')||'',buttons,ambiguous,consent,
   terms,modalPresent:modals.length>0,modalAmbiguous,consentAmbiguous,
   uiFrameCount:ui.count,uiAmbiguous:ui.ambiguous,uiHost:document.location.hostname,uiPath:document.location.pathname,
   githubLogin:metaUser||identity,
   loginForm:Boolean(document.querySelector('#login_field')&&document.querySelector('input[type=password]')),
   officialApp:/Tencent\s+Buddy\s+Agent/i.test(body)&&/CodeBuddy-Official-\s*Account/i.test(body),
   success:/\bLogin\s+Successful\b/i.test(body),
   restricted:/Access\s+is\s+temporarily\s+restricted/i.test(body),
   workbuddyRestricted:/\bAccount\s+Access\s+Restricted\b/i.test(body),
   rejected:/access_denied|invalid_state|expired/i.test(query.get('error')||'')};
})()'''.replace('UI_CONTEXT', OAUTH_UI_CONTEXT)


class WorkBuddyOAuth:
    def __init__(self, ocr, gate, log, settings, pickup, account, store,
                 info=None, screen=None, directory=DATA, login_callback=None, link_provider=None, status_provider=None):
        self.ocr, self.gate, self.log, self.settings = ocr, gate, log, settings
        self.pickup, self.account, self.store = pickup, account, store
        self.info, self.screen = info, screen
        self.directory = Path(directory)
        self.path = self.directory / 'workbuddy-progress' / (digest(pickup['email'].lower()) + '.json')
        self.session = {}
        if self.path.exists():
            self.session = json.loads(self.path.read_text(encoding='utf-8-sig'))
            if (self.session.get('email_hash') != digest(pickup['email'].lower())
                    or self.session.get('username_hash') != digest(account.username.lower())
                    or self.session.get('profile') != settings['profile']):
                raise WorkflowError('WorkBuddy 授权记录与本轮账号不一致，请保留进度文件后核对。')
        self.login_callback = login_callback
        self.link_provider = link_provider or self.obtain_link
        self.status_provider = status_provider or self.obtain_status
        self.browser = self.cdp = None
        self.active_id = None
        self.actions = []
        self.clicked = set()
        self.click_times = {}
        self.click_counts = {}
        self.terms_dismiss_started = None
        self.page_settling = None

    def save(self, **values):
        self.session.update(version=1, profile=self.settings['profile'],
                            email_hash=digest(self.pickup['email'].lower()),
                            username_hash=digest(self.account.username.lower()), **values)
        write_json(self.path, self.session)

    def obtain_link(self):
        if self.settings.get('oauth_via_host'):
            from vm_bridge import Bridge
            return Bridge().request_oauth_link(self.gate, self.settings['oauth_request_tag'])
        from get_oauth_url import get_oauth_url
        from oauth_config import load_oauth_key
        issued_at = time.time()
        try:
            response = get_oauth_url(load_oauth_key(self.directory), realm='intl')
        except ValueError as exc:
            raise WorkflowError(str(exc)) from None
        except Exception:
            raise WorkflowError('获取 WorkBuddy 授权链接失败，请检查外部 Key、权限和网络。') from None
        return {'auth_url': response['auth_url'], 'request_id': response.get('request_id'), 'issued_at': issued_at}

    def get_link(self):
        self.check_account_restriction()
        force = self.settings.get('resume_step') == 'oauth_link'
        if self.session.get('auth_url') and not force:
            validate_auth_url(self.session['auth_url'])
            return
        self.gate.step('oauth_link')
        self.log('正在获取本轮 WorkBuddy 国际版授权链接。')
        response = self.link_provider()
        self.gate.check()
        state = validate_auth_url(response.get('auth_url'))
        from get_oauth_url import validate_request_id
        try:
            request_id = validate_request_id(response.get('request_id'))
        except ValueError:
            raise WorkflowError('网关没有返回有效的授权请求标识，请重新获取授权链接。') from None
        issued_at = float(response.get('issued_at', time.time()))
        self.session = {}
        self.save(stage='link_ready', auth_url=response['auth_url'], oauth_state=state,
                  request_id=request_id, issued_at=issued_at, expires_at=issued_at + 600)
        self.log('已取得本次授权链接，准备在当前浏览器新标签页打开。')

    def attach(self, page):
        if self.active_id == page['id'] and self.cdp:
            return
        if self.cdp:
            self.cdp.close()
        self.cdp = CDP(page['webSocketDebuggerUrl'], self.gate, self.info['port'])
        self.active_id = page['id']
        self.cdp.call('Page.enable')
        show_page_if_allowed(self.cdp, self.settings, select_new_tab=True)
        self.save(target_id=self.active_id)

    def connect(self):
        self.check_account_restriction()
        direct = self.settings.get('_direct_step') and self.settings.get('resume_step') not in ('oauth_link','oauth_open')
        if not direct:
            self.gate.step('oauth_open')
        self.info = self.info or browser_info(self.settings['profile'], self.gate)
        self.screen = self.screen or BrowserScreen(self.info['hwnd'], self.gate, self.log)
        self.browser = CDP(self.info['version']['webSocketDebuggerUrl'], self.gate, self.info['port'])
        pages = local_json(self.info['port'], '/json/list')
        recorded = [p for p in pages if p.get('id') == self.session.get('target_id')]
        if recorded:
            self.attach(recorded[0])
            return
        if direct:
            raise WorkflowError('所选授权步骤缺少本轮原页面；请恢复该授权标签页后直接继续。')
        ident = self.browser.call('Target.createTarget', page_creation_parameters(self.session['auth_url'], self.settings))['targetId']
        self.save(entry_target_id=ident, target_id=ident, stage='opened')
        self.actions.append('新标签页打开 WorkBuddy 授权')
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            self.gate.check()
            pages = local_json(self.info['port'], '/json/list')
            recorded = [p for p in pages if p.get('id') == ident]
            if recorded:
                self.attach(recorded[0])
                return
            self.gate.wait(.2)
        raise WorkflowError('授权标签页尚未出现，请从打开授权页面步骤继续。')

    def snapshot(self):
        from mailbox_invalid import assert_mailbox_enabled
        from mailbox_source import source_directory
        assert_mailbox_enabled(source_directory(), digest(self.pickup['email'].lower()))
        pages = local_json(self.info['port'], '/json/list')
        targets = self.browser.call('Target.getTargets').get('targetInfos', [])
        parents = {value for value in (self.session.get('entry_target_id'), self.active_id) if value}
        popups = [p for p in targets if p.get('openerId') in parents and p.get('targetId') != self.active_id
            and urlsplit(p.get('url', '')).hostname == 'github.com'
            and urlsplit(p.get('url', '')).path.startswith('/login/oauth/authorize')]
        if len(popups) == 1:
            page = next((p for p in pages if p.get('id') == popups[0]['targetId']), None)
            if page:
                self.attach(page)
        elif not any(p.get('id') == self.active_id for p in pages):
            page = next((p for p in pages if p.get('id') == self.session.get('entry_target_id')), None)
            if not page:
                raise WorkflowError('授权标签页已关闭，请从打开授权页面步骤继续。')
            self.attach(page)
        return self.cdp.evaluate(OAUTH_STATE)

    def ocr_rows(self):
        try:
            rows = self.ocr.read(self.screen.capture())
            self.gate.check()
            return rows
        except Cancelled:
            raise
        except Exception:
            return []

    def owns_login(self, state):
        return bool(state and state.get('host') in WORKBUDDY_HOSTS
                    and state.get('path','').rstrip('/') == '/login' and state.get('platform') == 'CLI'
                    and state.get('state') == self.session.get('oauth_state')
                    and (state.get('visible') is not False or background_browser(self.settings)))

    def check_account_restriction(self, state=None):
        broker_page = bool(state and state.get('host') in WORKBUDDY_HOSTS
            and state.get('protocol') == 'https:'
            and state.get('path', '').rstrip('/') == '/auth/realms/copilot/login-actions/first-broker-login'
            and self.active_id and self.active_id in (self.session.get('target_id'), self.session.get('entry_target_id')))
        restricted = bool(state and state.get('workbuddyRestricted') and (self.owns_login(state) or broker_page))
        if restricted:
            self.record_ui_diagnostic(state)
            stamp = datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
            # Persist the denial before raising. Do not change registration
            # history, credentials, mailbox ownership or prior success receipts.
            self.save(stage='access_restricted', authorization_failed=True,
                      authorization_failure_reason='account_access_restricted',
                      authorization_failed_at=stamp)
            self.store.update(self.account, workbuddy_access_restricted=True,
                              workbuddy_authorization_failed=True,
                              workbuddy_failure_reason='account_access_restricted',
                              workbuddy_authorization_failed_at=stamp)
        if (restricted or self.session.get('stage') == 'access_restricted'
                or (self.account.entry or {}).get('workbuddy_access_restricted')):
            self.mark_failed_mailbox()
            raise WorkBuddyAccountRestricted()

    def mark_failed_mailbox(self):
        """Queue the exact failure suffix after the terminal account fact is durable."""
        if self.pickup.get('source_kind') != 'mailbox':
            return
        from mailbox_annotations import mark_mailbox_workbuddy_failed
        from mailbox_source import source_directory
        key = digest(self.pickup['email'].lower())
        try:
            if self.pickup.get('code_hash') != key:
                raise WorkflowError('Mailbox identity mismatch')
            result = mark_mailbox_workbuddy_failed(self.settings, key, self.log,
                                                   directory=source_directory())
            self.save(mailbox_workbuddy_failure_annotation=result['status'])
        except (OSError, ValueError, TypeError, RuntimeError, WorkflowError):
            # The original policy denial remains the terminal result. A source
            # write/receipt problem must neither turn into a retry nor erase it.
            try:
                self.save(mailbox_workbuddy_failure_annotation='pending')
            except OSError:
                pass
            self.log('WorkBuddy 失败已保留；原邮箱 TXT 失败后缀尚待回写，请恢复连接或文件访问后续办。')

    def terms_visible(self, state, rows=None):
        return bool(state.get('terms') or state.get('modalPresent'))

    def policies_action(self, state):
        if state.get('uiAmbiguous'):
            raise WorkflowError('授权登录子页面不符合唯一官方同源页面要求，已保留页面，未勾选或提交。')
        policies = state.get('consent',[])
        if not policies:
            raise WorkflowError('没有确认找到服务和隐私两项条款，未提交 GitHub 入口；请核对该授权标签页后继续。')
        if (state.get('consentAmbiguous') or len(policies) != 2
                or {item.get('policy') for item in policies} != {'service','privacy'}):
            raise WorkflowError('两项服务与隐私条款未能唯一定位，已保留页面，请核对后继续。')
        if any(item.get('checked') is not True and item.get('checked') is not False for item in policies):
            raise WorkflowError('无法确认条款勾选状态，未提交GitHub入口；请手动勾选后继续。')
        unchecked = [item for item in policies if item['checked'] is False]
        if unchecked:
            item = unchecked[0]
            if not item.get('enabled'):
                raise WorkflowError('条款勾选框尚不可用，请核对页面后继续。')
            return item['kind'] if self.can_click(item['kind']) else False
        return None

    def prepare_page_controls(self, state):
        """Settle first, then scroll even a disabled button into view."""
        github = (state.get('host') == 'github.com' and
                  state.get('path', '').startswith('/login/oauth/authorize'))
        if not github and not self.owns_login(state):
            return True
        if state.get('uiAmbiguous'):
            raise WorkflowError('授权页存在多个或不符合要求的登录子页面，已保留页面。')
        key = (self.active_id, state.get('host'), state.get('path'), state.get('uiPath'),
               bool(self.terms_visible(state)))
        signature = (state.get('ready'), state.get('layout'),
                     json.dumps([state.get('buttons'), state.get('consent')], sort_keys=True))
        now = time.monotonic()
        pending = self.page_settling
        if pending is None or pending['key'] != key:
            pending = self.page_settling = {'key': key, 'signature': signature,
                'since': now, 'opened': now, 'scrolled': False}
            self.log('等待授权页面元素稳定，再向下滚动到条款或授权按钮。')
            return False
        if now - pending['opened'] >= PAGE_CONTROLS_TIMEOUT:
            self.record_ui_diagnostic(state)
            raise WorkflowError('等待本轮授权页面控件超过120秒，已保留页面和诊断，可从当前授权步骤继续。')
        if signature != pending['signature']:
            pending.update(signature=signature, since=now)
        if state.get('ready') != 'complete' or now - pending['since'] < PAGE_SETTLE_SECONDS:
            return False
        if not pending['scrolled']:
            # The GitHub button may stay disabled until it enters the viewport.
            # Never gate scrolling on enabled state and never remove disabled.
            scrolled = self.cdp.evaluate(r'''(() => {
              const ui=UI_CONTEXT,doc=ui.document,win=doc.defaultView;
              if(ui.ambiguous)return false;
              if(ui.frame)ui.frame.scrollIntoView({behavior:'instant',block:'nearest'});
              const target=doc.querySelector('[data-roxy-oauth="dismiss_terms"]')||
                doc.querySelector('[data-roxy-oauth="authorize"]')||
                doc.querySelector('[data-roxy-oauth="consent0"]')||
                doc.querySelector('[data-roxy-oauth="provider"]')||
                doc.querySelector('[data-roxy-oauth="dismiss_terms"]');
              if(!target)return false;
              target.scrollIntoView({behavior:'instant',block:'center',inline:'nearest'});
              let parent=target.parentElement;
              while(parent&&parent!==doc.body&&parent!==doc.documentElement){
                const style=win.getComputedStyle(parent);
                if(/auto|scroll/.test(style.overflowY)&&parent.scrollHeight>parent.clientHeight+2){
                  parent.scrollBy({top:120,left:0,behavior:'instant'});break;
                }
                parent=parent.parentElement;
              }
              win.scrollBy({top:120,left:0,behavior:'instant'});
              const r=target.getBoundingClientRect();
              if(r.top<24||r.bottom>win.innerHeight-24)
                target.scrollIntoView({behavior:'instant',block:'center',inline:'nearest'});
              return true;
            })()'''.replace('UI_CONTEXT', OAUTH_UI_CONTEXT))
            if scrolled:
                pending.update(scrolled=True, since=now)
                self.log('已向下滚动，等待页面与按钮状态稳定。')
            elif now - pending['opened'] >= 15:
                last_notice = pending.get('last_notice', pending['opened'])
                if now - last_notice >= 15:
                    pending['last_notice'] = now
                    self.log('本轮授权子页面仍在加载控件，继续等待；不重复获取链接或点击。')
            return False
        return True

    def click(self, kind):
        if kind not in ('provider', 'authorize', 'dismiss_terms') and not (
                isinstance(kind, str) and kind.startswith('consent') and kind[7:].isdigit()):
            raise WorkflowError('不支持此授权操作；仅核对两项条款、GitHub 入口及官方授权按钮。')
        if kind != 'authorize':
            state = self.snapshot()
            self.check_account_restriction(state)
            if not self.owns_login(state):
                raise WorkflowError('本轮授权页面已变化，未发送点击。')
            if kind.startswith('consent'):
                item = next((item for item in state.get('consent',[]) if item['kind']==kind),None)
                if not item or item.get('checked') is None:
                    raise WorkflowError('条款勾选状态无法确认，未盲目切换。')
                if item['checked'] is True:
                    return
        point_script = r'''(() => {
          const ui=UI_CONTEXT,document=ui.document,win=document.defaultView;
          if(ui.ambiguous)return null;
          const e=document.querySelector('[data-roxy-oauth="KIND"]');
          if(!e||!e.getClientRects().length||win.getComputedStyle(e).visibility==='hidden'||
             e.disabled||e.closest('[disabled],[aria-disabled="true"],[inert]'))return null;
          if(SCROLL)e.scrollIntoView({behavior:'instant',block:'center',inline:'center'});
          const r=e.getBoundingClientRect(),w=document.documentElement.clientWidth||win.innerWidth,
                h=document.documentElement.clientHeight||win.innerHeight;
          const left=Math.max(0,r.left),right=Math.min(w,r.right),top=Math.max(0,r.top),bottom=Math.min(h,r.bottom);
          if(right-left<1||bottom-top<1)return null;
          const x=(left+right)/2,y=(top+bottom)/2,hit=document.elementFromPoint(x,y);
          if(!hit||!(hit===e||e.contains(hit)))return null;
          if(ui.frame){const frame=ui.frame,rect=frame.getBoundingClientRect(),
            sx=frame.offsetWidth?rect.width/frame.offsetWidth:1,sy=frame.offsetHeight?rect.height/frame.offsetHeight:1,
            outerHit=frame.ownerDocument.elementFromPoint(rect.left+(frame.clientLeft+x)*sx,rect.top+(frame.clientTop+y)*sy);
            if(outerHit!==frame)return null;}
          return {x,y};
        })()'''.replace('UI_CONTEXT', OAUTH_UI_CONTEXT).replace('KIND', kind)
        point = None
        for attempt in range(4):
            self.gate.check()
            before = self.snapshot()
            self.validate_click_state(kind, before)
            target_id = self.active_id
            point = self.cdp.evaluate(point_script.replace('SCROLL', 'true'))
            if point:
                current = self.snapshot()
                self.validate_click_state(kind, current)
                if self.active_id == target_id:
                    settled = self.cdp.evaluate(point_script.replace('SCROLL', 'false'))
                    if settled and abs(settled['x']-point['x']) <= 1 and abs(settled['y']-point['y']) <= 1:
                        point = settled
                        break
                point = None
            if attempt < 3:
                self.gate.wait(.4)
        if point:
            self.gate.check()
            current = self.snapshot()
            self.validate_click_state(kind, current)
            if self.active_id != target_id:
                raise WorkflowError('本轮授权标签页已变化，未发送 DOM 点击。')
            expected = json.dumps({'kind': kind, 'state': self.session.get('oauth_state'),
                                   'username': self.account.username.lower(), 'point': point,
                                   'background': background_browser(self.settings)}, ensure_ascii=True)
            clicked = self.cdp.evaluate(r'''(() => {
              const expected=EXPECTED,state=SNAPSHOT,kind=expected.kind,ui=UI_CONTEXT,
                    document=ui.document,win=document.defaultView;
              const hosts=['workbuddy.ai','www.workbuddy.ai'];
              if(!state||ui.ambiguous||state.uiAmbiguous||(state.visible===false&&!expected.background)||state.workbuddyRestricted||
                 state.ambiguous?.[kind]||state.buttons?.[kind]===false)return false;
              const policies=state.consent||[];
              const validPolicies=policies.length===2&&!state.consentAmbiguous&&
                policies.filter(p=>p.policy==='service').length===1&&policies.filter(p=>p.policy==='privacy').length===1&&
                policies.every(p=>p.checked===true||p.checked===false);
              if(kind==='authorize'){
                let callbackOK=true;
                try{if(state.redirectUri)callbackOK=hosts.includes(new URL(state.redirectUri).hostname);}catch{return false;}
                if(state.host!=='github.com'||!state.path.startsWith('/login/oauth/authorize')||
                   !state.officialApp||!state.buttons?.authorize||
                   (state.githubLogin||'').trim().toLowerCase()!==expected.username||
                   (state.scope||'').split(/\s+/).filter(Boolean).some(s=>s!=='user:email')||!callbackOK)return false;
              }else{
                if(!hosts.includes(state.host)||state.path.replace(/\/$/,'')!=='/login'||
                   state.platform!=='CLI'||state.state!==expected.state)return false;
                if(kind==='provider'&&(state.terms||state.modalPresent||!validPolicies||
                   policies.some(p=>p.checked!==true)||!state.buttons?.provider))return false;
                if(kind==='dismiss_terms'&&(!(state.terms||state.modalPresent)||state.modalAmbiguous||
                   !state.buttons?.dismiss_terms))return false;
                if(kind.startsWith('consent')){
                  const item=policies.find(p=>p.kind===kind),firstUnchecked=policies.find(p=>p.checked===false);
                  if(state.terms||state.modalPresent||!validPolicies||!item||!item.enabled||
                     item.checked!==false||firstUnchecked?.kind!==kind)return false;
                }
              }
              const matches=document.querySelectorAll('[data-roxy-oauth="'+kind+'"]');
              if(matches.length!==1)return false;
              const e=matches[0];
              if(typeof e.click!=='function'||!e.getClientRects().length||e.disabled||
                 e.closest('[disabled],[aria-disabled="true"],[inert]')||win.getComputedStyle(e).pointerEvents==='none')return false;
              const r=e.getBoundingClientRect(),w=document.documentElement.clientWidth||win.innerWidth,
                    h=document.documentElement.clientHeight||win.innerHeight;
              const left=Math.max(0,r.left),right=Math.min(w,r.right),top=Math.max(0,r.top),bottom=Math.min(h,r.bottom);
              if(right-left<1||bottom-top<1)return false;
              const x=(left+right)/2,y=(top+bottom)/2,hit=document.elementFromPoint(x,y);
              if(Math.abs(x-expected.point.x)>1||Math.abs(y-expected.point.y)>1||!hit||!(hit===e||e.contains(hit)))return false;
              if(ui.frame){const frame=ui.frame,rect=frame.getBoundingClientRect(),
                sx=frame.offsetWidth?rect.width/frame.offsetWidth:1,sy=frame.offsetHeight?rect.height/frame.offsetHeight:1,
                outerHit=frame.ownerDocument.elementFromPoint(rect.left+(frame.clientLeft+x)*sx,rect.top+(frame.clientTop+y)*sy);
                if(outerHit!==frame)return false;}
              e.click();return true;
            })()'''.replace('SNAPSHOT', OAUTH_STATE).replace('UI_CONTEXT', OAUTH_UI_CONTEXT).replace('EXPECTED', expected))
            if clicked is not True:
                raise WorkflowError('授权元素、条款状态或遮挡已变化，未发送 DOM 点击，请保留页面后继续。')
        else:
            raise WorkflowError('授权按钮仍被遮挡或无法唯一定位到视口内；未发送原生或 OCR 坐标点击，请保留页面后继续。')
        self.clicked.add(kind)
        self.click_times[kind] = time.monotonic()
        self.click_counts[kind] = self.click_counts.get(kind, 0) + 1
        self.actions.append({'provider': 'Sign up with GitHub', 'authorize': 'Authorize',
                             'dismiss_terms':'关闭条款弹窗'}.get(kind,'勾选服务与隐私协议'))
        self.save(stage={'provider': 'provider_clicked', 'authorize': 'authorizing',
                         'dismiss_terms':'terms_dismissed'}.get(kind,'consents_checked'))
        if kind == 'dismiss_terms':
            self.click_times.pop('provider', None)

    def validate_click_state(self, kind, state):
        """Recheck the same round and authorization boundary after scrolling."""
        self.check_account_restriction(state)
        if (state.get('uiAmbiguous') or (state.get('visible') is False and not background_browser(self.settings)) or state.get('ambiguous', {}).get(kind)
                or state.get('buttons', {}).get(kind) is False):
            raise WorkflowError('授权页面按钮已变化或不可用，未继续点击。')
        if kind != 'authorize':
            if not self.owns_login(state):
                raise WorkflowError('本轮授权页面已变化，未继续点击。')
            if kind == 'provider' and self.terms_visible(state):
                raise WorkflowError('条款弹窗尚未关闭，未点击背景 GitHub 入口。')
            if kind == 'provider' and self.policies_action(state) is not None:
                raise WorkflowError('服务和隐私两项条款尚未全部勾选，未提交 GitHub 入口。')
            if kind == 'dismiss_terms' and not self.terms_visible(state):
                raise WorkflowError('条款弹窗状态已变化，未发送关闭点击。')
            if kind.startswith('consent'):
                if self.terms_visible(state):
                    raise WorkflowError('条款弹窗仍在遮挡，未点击背景勾选框。')
                item = next((item for item in state.get('consent', []) if item.get('kind') == kind), None)
                if (not item or item.get('policy') not in ('service', 'privacy')
                        or item.get('checked') is not False or not item.get('enabled')
                        or self.policies_action(state) != kind):
                    raise WorkflowError('条款状态已变化，未盲目切换。')
            return
        if (kind in self.clicked or state.get('host') != 'github.com'
                or not state.get('path', '').startswith('/login/oauth/authorize')
                or not state.get('officialApp') or not state.get('githubLogin')
                or state['githubLogin'].strip().lower() != self.account.username.lower()
                or not state.get('buttons', {}).get('authorize')
                or set(state.get('scope', '').split()) - {'user:email'}
                or state.get('redirectUri') and urlsplit(state['redirectUri']).hostname not in WORKBUDDY_HOSTS):
            raise WorkflowError('官方授权应用、账号、权限或按钮状态已变化，未继续 Authorize。')

    def can_click(self, kind):
        if kind == 'authorize':
            return kind not in self.clicked
        if time.monotonic() - self.click_times.get(kind, -100) < 5:
            return False
        if self.click_counts.get(kind, 0) >= 3:
            raise WorkflowError('授权页面点击后没有确认跳转，请保留页面并从对应步骤继续。')
        return True

    def ocr_action(self, state, preferred=None):
        # Native/OCR clicks cannot establish both policy states and ownership.
        return None

    def confirm_success(self, state):
        return bool(state and state.get('host') in WORKBUDDY_HOSTS
                    and state.get('path', '').rstrip('/') == '/login/started'
                    and state.get('platform') == 'CLI' and state.get('state') == self.session.get('oauth_state')
                    and state.get('success'))

    def record_ui_diagnostic(self, state):
        # Keep the decision inputs needed to diagnose a live failure; omit URLs,
        # OAuth state, request IDs, account identities, tokens and OCR text.
        report={key:state.get(key) for key in ('host','path','ready','visible','terms','modalPresent',
                                               'modalAmbiguous','consentAmbiguous','buttons','ambiguous','consent',
                                               'workbuddyRestricted','restricted','rejected',
                                               'uiFrameCount','uiAmbiguous','uiHost','uiPath')}
        report.update(same_round=self.owns_login(state) if state.get('host') in WORKBUDDY_HOSTS else None,
                      terms_fallback_used=bool(self.session.get('terms_fallback_used')))
        try:
            write_json(self.directory/'oauth-ui-diagnostic.json',report)
            history_path = self.directory / 'oauth-ui-diagnostics.json'
            try:
                history = json.loads(history_path.read_text(encoding='utf-8-sig'))
                if not isinstance(history, list):
                    history = []
            except (OSError, ValueError):
                history = []
            history.append({**report, 'recorded_at': datetime.now(timezone.utc).isoformat()})
            write_json(history_path, history[-30:])
        except OSError:
            pass

    def run_pages(self):
        self.connect()
        stable_action, stable_since = None, None
        unavailable_since = None
        last_action_at = time.monotonic()
        last_wait_log = last_action_at
        terms_announced = False
        next_diagnostic_at = 0.0
        loading_since = None
        policy_unavailable_since = None
        policy_error = None
        while True:
            self.gate.check()
            try:
                state = self.snapshot()
            except MailboxDisabled:
                raise
            except WorkflowError:
                unavailable_since = unavailable_since or time.monotonic()
                if time.monotonic() - unavailable_since >= 10 or time.time() >= self.session['expires_at']:
                    raise
                self.gate.wait(.3)
                continue
            unavailable_since = None
            if not state or state.get('ready') not in ('interactive', 'complete'):
                loading_since = loading_since if loading_since is not None else time.monotonic()
                if time.monotonic() - loading_since >= PAGE_READY_TIMEOUT:
                    if state:
                        self.record_ui_diagnostic(state)
                    raise WorkflowError('授权页面在90秒内未完成加载，已保留本轮资料和页面，请核对后继续。')
                if time.time() >= self.session['expires_at']:
                    raise WorkflowError('本次授权链接已过期，请从第17步重新获取链接。')
                self.gate.wait(.3)
                continue
            loading_since = None
            host, path = state['host'], state['path']
            if time.monotonic()>=next_diagnostic_at:
                self.record_ui_diagnostic(state)
                next_diagnostic_at=time.monotonic()+15
            self.check_account_restriction(state)
            if (self.terms_dismiss_started is not None and not self.owns_login(state)
                    and not self.confirm_success(state)):
                raise WorkflowError('关闭条款弹窗后页面关联发生变化，已停止，未勾选或提交其他页面。')
            if host == 'github.com' and state.get('restricted'):
                self.store.update(self.account, access_restriction_pending=True)
                raise AccessRestricted()
            if not host and state.get('protocol') == 'about:' and path == 'blank':
                if time.time() >= self.session['expires_at']:
                    raise WorkflowError('授权页面尚未加载，链接已过期，请从第17步重新获取。')
                self.gate.wait(.3)
                continue
            if host not in WORKBUDDY_HOSTS | {'github.com'}:
                raise WorkflowError('授权页面跳转到了预期站点之外，请核对页面。')
            if state.get('rejected'):
                raise WorkflowError('页面提示授权失败或链接失效，请重新获取授权链接。')
            if not self.confirm_success(state) and time.time() >= self.session['expires_at']:
                raise WorkflowError('本次授权链接已过期，请从获取授权链接步骤继续。')
            if not self.confirm_success(state) and not self.prepare_page_controls(state):
                stable_action, stable_since = None, None
                self.gate.wait(.4)
                continue
            action = None
            if self.confirm_success(state):
                action = 'success'
            elif time.time() >= self.session['expires_at']:
                if policy_error is not None:
                    self.record_ui_diagnostic(state)
                    raise policy_error
                raise WorkflowError('本次授权链接已过期，请从第17步重新获取链接。')
            elif host == 'github.com':
                if state.get('githubLogin') and state['githubLogin'].strip().lower() != self.account.username.lower():
                    raise WorkflowError('授权页面的 GitHub 账号与本轮账号不一致，请先切回本轮账号。')
                if state.get('loginForm'):
                    if self.settings.get('_direct_step'):
                        raise WorkflowError('当前页面仍是GitHub登录页；所选授权步骤尚未出现，未重跑此前步骤。')
                    if not self.login_callback:
                        raise WorkflowError('GitHub 会话需要重新登录，请从登录步骤继续。')
                    self.login_callback(self.cdp)
                    continue
                if path.startswith('/login/oauth/authorize'):
                    if set(state.get('scope','').split()) - {'user:email'}:
                        raise WorkflowError('授权页请求的权限超出了参考图中的邮箱读取权限，请核对页面。')
                    if state.get('redirectUri') and urlsplit(state['redirectUri']).hostname not in WORKBUDDY_HOSTS:
                        raise WorkflowError('授权页的回调站点与参考图不一致，请核对页面。')
                    if (state.get('officialApp') and state.get('githubLogin')
                            and state['buttons'].get('authorize') and 'authorize' not in self.clicked):
                        action = 'authorize'
            elif self.owns_login(state):
                self.gate.step('oauth_terms')
                modal = self.terms_visible(state)
                if modal:
                    policy_unavailable_since, policy_error = None, None
                    if not terms_announced:
                        self.log('服务与隐私条款弹窗遮挡页面，先关闭一次，再核对页面两项条款。')
                        terms_announced = True
                    if self.terms_dismiss_started is not None:
                        if time.monotonic()-self.terms_dismiss_started>=8:
                            raise WorkflowError('未确认条款弹窗已关闭，已保留页面，未点击背景条款。')
                    else:
                        if self.session.get('terms_fallback_used'):
                            raise WorkflowError('本轮已关闭条款弹窗一次，弹窗再次出现；请人工核对后继续，未重复关闭。')
                        if (state.get('modalAmbiguous') or state.get('ambiguous',{}).get('dismiss_terms')
                                or not state.get('buttons',{}).get('dismiss_terms')):
                            raise WorkflowError('条款弹窗没有唯一可用的关闭按钮；请手动关闭后继续，未点击其他按钮。')
                        action='dismiss_terms'
                else:
                    terms_announced = False
                    if self.terms_dismiss_started is not None:
                        self.log('已确认弹窗关闭，改为勾选页面两项条款。')
                        self.terms_dismiss_started=None
                        self.click_times.pop('provider',None)
                        self.click_counts.pop('provider',None)
                    try:
                        policy_action=self.policies_action(state)
                    except WorkflowError as exc:
                        # readyState=complete can precede React hydration or an
                        # already-authenticated redirect. Re-observe success and
                        # account denials while waiting; never submit without
                        # two uniquely identified, positively checked policies.
                        if policy_unavailable_since is None:
                            policy_unavailable_since = time.monotonic()
                            self.log('授权页条款尚未就绪，等待页面跳转或两项条款加载；不会跳过勾选核对。')
                        policy_error = exc
                        if time.monotonic() - policy_unavailable_since >= PAGE_READY_TIMEOUT:
                            self.record_ui_diagnostic(state)
                            raise
                        policy_action = False
                    else:
                        policy_unavailable_since, policy_error = None, None
                    if policy_action:
                        action=policy_action
                    elif policy_action is not False:
                        if state['buttons'].get('provider') and self.can_click('provider'):
                            action='provider'
            if self.settings.get('_direct_step'):
                ranks = {'oauth_link':0, 'oauth_open':1, 'oauth_terms':2, 'oauth_provider':3,
                         'oauth_authorize':4, 'oauth_success':5}
                action_rank = 5 if action == 'success' else 4 if action == 'authorize' else 3 if action == 'provider' else 2
                if action and action_rank < ranks.get(self.settings.get('resume_step'), 0):
                    action = None
            if action != stable_action:
                stable_action, stable_since = action, time.monotonic()
            if action and time.monotonic() - stable_since >= 1:
                if action == 'success':
                    self.gate.step('oauth_success')
                    self.save(stage='login_successful', authorized_at=datetime.now(
                        timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'))
                    self.log('DOM 已连续核对本次 WorkBuddy 授权页、state 及 Login Successful；继续验证网关入库回执。')
                    return
                self.gate.step({'provider': 'oauth_provider', 'authorize': 'oauth_authorize'}.get(action,'oauth_terms'))
                self.log({'provider': '已核对服务和隐私两项条款均勾选，点击 Sign up with GitHub。',
                          'authorize': '已核对官方应用及本轮 GitHub 身份，点击可用的 Authorize。',
                          'dismiss_terms':'关闭遮挡的条款弹窗一次，然后只勾选服务和隐私两项协议。'}.get(action,'勾选页面所列服务或隐私协议，不勾选营销。'))
                if action=='dismiss_terms':
                    self.save(terms_fallback_used=True,stage='terms_fallback')
                    self.terms_dismiss_started=time.monotonic()
                self.click(action)
                last_action_at = time.monotonic()
                stable_action = None
            if time.monotonic() - last_action_at >= 60:
                raise WorkflowError('授权页在60秒内没有确认下一步，请核对按钮或条款后从当前步骤继续。')
            if not action and time.monotonic() - last_wait_log >= 15:
                self.log('正在等待授权页面按钮或跳转就绪；进度已保留。')
                last_wait_log = time.monotonic()
            self.gate.wait(.4)

    def obtain_status(self, request_id):
        if self.settings.get('oauth_via_host'):
            from vm_bridge import Bridge
            return Bridge().request_oauth_status(self.gate, self.settings['oauth_request_tag'], request_id)
        from get_oauth_url import get_oauth_status
        from oauth_config import load_oauth_key
        return get_oauth_status(load_oauth_key(self.directory), request_id)

    def gateway_confirmed(self):
        return bool(self.session.get('gateway_status') == 'ok' and self.session.get('gateway_uid')
                    and self.session.get('request_id')
                    and self.session.get('gateway_confirmed_request_id') == self.session['request_id'])

    def confirm_gateway(self):
        self.gate.step('oauth_gateway')
        if self.gateway_confirmed():
            return
        from get_oauth_url import validate_request_id, sanitize_oauth_status
        try:
            request_id = validate_request_id(self.session.get('request_id'))
        except ValueError:
            raise WorkflowError('旧授权记录缺少有效请求标识，请从第17步重新获取授权链接。') from None
        self.log('网页授权已完成，正在向指定网关确认本次请求的账号入库结果。')
        deadline = time.monotonic() + 120
        while True:
            self.gate.check()
            try:
                response = self.status_provider(request_id)
                self.gate.check()
            except Cancelled:
                raise
            except Exception as exc:
                if any(f'HTTP {code}' in str(exc) for code in (401,403,404)):
                    raise WorkflowError('网关无法确认本次授权请求，请核对外部Key与请求有效期；未写入成功标记。') from None
                if time.monotonic() >= deadline:
                    raise WorkflowError('查询网关授权结果超时，已保留页面和进度，可从网关确认步骤继续。') from None
                self.gate.wait(5)
                continue
            try:
                response = sanitize_oauth_status(response, request_id)
                if response['realm'] != 'intl':
                    raise ValueError('Unexpected realm')
            except (RuntimeError, ValueError, TypeError):
                raise WorkflowError('网关结果与本次国际版授权请求不匹配，未写入成功标记。') from None
            status = response['status']
            if status == 'ok':
                account = response.get('account') or {}
                if not account.get('uid'):
                    raise WorkflowError('网关成功响应缺少账号信息，未写入成功标记。')
                self.save(stage='gateway_confirmed', gateway_status='ok', gateway_uid=account['uid'],
                          gateway_confirmed_request_id=request_id,
                          gateway_confirmed_at=datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S'))
                self.store.update(self.account, workbuddy_gateway_confirmed=True)
                self.log('指定网关已返回本次请求成功及账号信息，确认账号已入库。')
                return
            self.save(gateway_status=status)
            if status != 'pending':
                raise WorkflowError('网关返回授权过期或失败，请从第17步重新授权；未写入成功标记。')
            if time.monotonic() >= deadline or time.time() >= self.session.get('expires_at',0):
                raise WorkflowError('网关仍在等待本次授权结果，已保留进度；过期时请从第17步重新获取链接。')
            self.gate.wait(5)

    def mark_account(self):
        if not self.gateway_confirmed():
            raise WorkflowError('尚未取得本次网关入库成功回执，未写入成功标记。')
        self.gate.step('oauth_record')
        created_at = self.account.entry.get('account_created_at')
        if not created_at:
            if self.settings.get('_direct_step'):
                created_at = self.session.get('gateway_confirmed_at') or datetime.now(
                    timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
                self.store.update(self.account, account_created_at=created_at,
                                  account_created_time_source='gateway_confirmation')
            else:
                raise WorkflowError('缺少本轮账号创建时间，请先从 GitHub 登录或仓库步骤核对记录。')
        if self.settings.get('account_export_to_host'):
            from vm_bridge import Bridge
            bridge = Bridge()
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                self.gate.check()
                status = bridge.queue_account_export(self.account.username, self.account.password,
                                                      self.pickup['email'], created_at, authorized=True,
                                                      gateway_receipt={'request_id':self.session['request_id'],
                                                                       'uid':self.session['gateway_uid'],
                                                                       'realm':'intl','status':'ok'})
                if status == 'saved':
                    break
                self.gate.wait(.4)
            else:
                raise WorkflowError('OAuth 已成功，等待宿主机更新账号文件超时，可从第23步继续保存。')
        else:
            path = self.settings.get('account_output_file') or desktop_account_file()
            try:
                append_account_record(path, self.account.username, self.account.password,
                                      self.pickup['email'], created_at, authorized=True)
            except (OSError, UnicodeError, ValueError):
                raise WorkflowError('OAuth 已成功，账号文件暂时无法更新，可从第23步继续保存。') from None
        self.store.update(self.account, workbuddy_authorized=True,
                          access_restriction_pending=False,
                          workbuddy_authorized_at=self.session.get('authorized_at'))
        self.save(stage='completed')
        self.log('本轮 WorkBuddy 授权完成，账号文件对应行已追加“已成功授权”。')

    def run(self):
        try:
            from flow_progress import OAUTH_STEPS
            if self.settings.get('_direct_step') and self.settings.get('resume_step') not in OAUTH_STEPS:
                self.settings = {**self.settings, '_direct_step': False, 'resume_step': 'auto'}
            self.check_account_restriction()
            if self.settings.get('_direct_step') and self.settings.get('resume_step') in OAUTH_STEPS:
                selected = self.settings['resume_step']
                if selected == 'oauth_record':
                    self.mark_account()
                elif selected == 'oauth_gateway':
                    self.confirm_gateway()
                    self.mark_account()
                else:
                    if selected == 'oauth_link':
                        self.get_link()
                    elif not self.session.get('auth_url'):
                        raise WorkflowError('所选授权步骤缺少本轮授权链接；请先获取链接或恢复原授权记录。')
                    self.run_pages()
                    self.confirm_gateway()
                    self.mark_account()
                return {'workbuddy_authorized': True, 'workbuddy_status': '已成功授权',
                        'workbuddy_authorized_at': self.session.get('authorized_at')}
            if (self.settings.get('resume_step') == 'oauth_link'
                    or self.session.get('stage') not in ('login_successful','gateway_confirmed','completed')):
                self.get_link()
                self.run_pages()
            self.confirm_gateway()
            self.mark_account()
            return {'workbuddy_authorized': True, 'workbuddy_status': '已成功授权',
                    'workbuddy_authorized_at': self.session.get('authorized_at')}
        finally:
            if self.cdp:
                self.cdp.close()
            if self.browser:
                self.browser.close()
