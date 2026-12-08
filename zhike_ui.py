"""GUI panel for manual ZhikeAI mailbox assistance.

This panel is intentionally separate from the browser workflow. It can issue
only the explicit API actions represented by its buttons and never receives a
browser/CDP object or a signup callback.
"""
from __future__ import annotations

import json
import queue
import threading
import tkinter as tk
from tkinter import messagebox
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText

from roxy_helper import BASE, DATA, write_json


class ZhikePanel:
    def __init__(self, app, page):
        self.app = app
        self.root = app.root
        self.page = page
        self.events = queue.Queue()
        self.busy = False
        self.pending_state_save = False
        self.state = {}
        self.product_label = ''
        self.buttons = {}
        self._build(page)
        self._load_state()
        self.root.after(100, self.pump)

    def _build(self, page):
        ttk.Label(page, text='知客AI 程序化 CDK / 接码 API', style='Title.TLabel').grid(
            row=0, column=0, columnspan=3, sticky='w', pady=(0, 8))
        ttk.Label(page,
                  text='本页用于辅助你的手动注册：软件只兑换并展示邮箱、验证码和订单状态；不会把验证码送入浏览器，也不会填写、点击或提交注册页面。',
                  style='Sub.TLabel', wraplength=760).grid(
            row=1, column=0, columnspan=3, sticky='w', pady=(0, 12))
        self.base_url = tk.StringVar(value=self.app.settings.get('zhike_base_url', 'https://api.zkaiusfree.com'))
        self.app.zhike_base_url = self.base_url
        ttk.Label(page, text='API 服务地址').grid(row=2, column=0, sticky='w', pady=5)
        endpoint = ttk.Entry(page, textvariable=self.base_url, state='readonly')
        endpoint.grid(row=2, column=1, columnspan=2, sticky='we', padx=8, pady=5)
        self.api_key = tk.StringVar()
        self.app.zhike_api_key = self.api_key
        ttk.Label(page, text='API Key（可选）').grid(row=3, column=0, sticky='w', pady=5)
        key_entry = ttk.Entry(page, textvariable=self.api_key, show='*')
        key_entry.grid(row=3, column=1, columnspan=2, sticky='we', padx=8, pady=5)
        self.app.editable.append(key_entry)
        try:
            from zhike_api import load_protected
            saved = load_protected('api-key', {}) or {}
            key_status = '已保存当前 Windows 用户加密配置' if saved.get('api_key') else '纯 CDK 模式可留空'
        except Exception:
            key_status = '本机加密配置不可读，请在原 Windows 用户下继续'
        self.key_status = tk.StringVar(value=key_status)
        self.app.zhike_key_status = self.key_status
        ttk.Label(page, textvariable=self.key_status, style='Sub.TLabel').grid(
            row=4, column=0, columnspan=3, sticky='w')
        self.cdk = tk.StringVar()
        self.app.zhike_cdk = self.cdk
        ttk.Label(page, text='CDK（单次仅处理一张）').grid(row=5, column=0, sticky='w', pady=5)
        cdk_entry = ttk.Entry(page, textvariable=self.cdk, show='*')
        cdk_entry.grid(row=5, column=1, columnspan=2, sticky='we', padx=8, pady=5)
        self.app.editable.append(cdk_entry)
        actions = ttk.Frame(page)
        actions.grid(row=6, column=0, columnspan=3, sticky='we', pady=6)
        action_specs = (
            ('inspect', '预检 CDK', self.inspect), ('redeem', '兑换 / 恢复邮箱', self.redeem),
            ('job', '刷新发货状态', self.poll_job), ('mail', '刷新邮箱 / 验证码', self.poll_mail),
        )
        for col, (key, label, callback) in enumerate(action_specs):
            button = ttk.Button(actions, text=label, command=callback)
            button.grid(row=0, column=col, sticky='we', padx=3)
            actions.columnconfigure(col, weight=1)
            self.buttons[key] = button
            self.app.editable.append(button)
        order_actions = ttk.Frame(page)
        order_actions.grid(row=7, column=0, columnspan=3, sticky='we', pady=4)
        for key, label, callback in (
                ('exchange', '手动换号…', self.exchange), ('cancel', '退回 CDK…', self.cancel),
                ('save_state', '重试保存订单', self.retry_save),
                ('copy_email', '复制邮箱', lambda: self.copy('email')),
                ('copy_code', '复制验证码', lambda: self.copy('latest_code'))):
            button = ttk.Button(order_actions, text=label, command=callback)
            button.pack(side='left', padx=3)
            self.buttons[key] = button
            self.app.editable.append(button)
        clear = ttk.Button(order_actions, text='清除本机订单', command=self.clear)
        clear.pack(side='right', padx=3)
        self.buttons['clear'] = clear
        self.app.editable.append(clear)
        self.status = tk.StringVar(value='未连接；预检和兑换只在你点击按钮后发起。')
        ttk.Label(page, textvariable=self.status, style='Sub.TLabel', wraplength=760).grid(
            row=8, column=0, columnspan=3, sticky='w', pady=6)
        self.values = {}
        for row, (key, label) in enumerate((
                ('product_label', '商品'), ('email', '邮箱'), ('mail_status', '订单状态'),
                ('latest_code', '最新验证码 / 链接'), ('remaining', '剩余时间'),
                ('exchange', '允许换号'), ('cancel', '允许退回'), ('job', '兑换任务状态')), 9):
            ttk.Label(page, text=label).grid(row=row, column=0, sticky='w', pady=2)
            variable = tk.StringVar(value='')
            self.values[key] = variable
            entry = ttk.Entry(page, textvariable=variable, state='readonly')
            entry.grid(row=row, column=1, columnspan=2, sticky='we', padx=8, pady=2)
        self.history = ScrolledText(page, height=6, wrap='word', font=('Microsoft YaHei UI', 9),
                                    background='white', relief='flat')
        self.history.grid(row=18, column=0, columnspan=3, sticky='nsew', pady=(8, 0))
        self.history.configure(state='disabled')
        ttk.Label(page,
                  text='兑换是不可逆付费操作；每次只发一张 CDK，网络超时后使用原幂等标识恢复，不自动生成新兑换。换号和退回需要服务端明确允许并再次确认。验证码不会写入普通日志或现有注册步骤。',
                  style='Sub.TLabel', wraplength=760).grid(row=19, column=0, columnspan=3, sticky='w', pady=8)
        page.columnconfigure(1, weight=1)
        page.rowconfigure(18, weight=1)

    def _load_state(self):
        try:
            from zhike_api import load_protected
            state = load_protected('state', {}) or {}
            if isinstance(state, dict) and state.get('version') == 1:
                self.state = state
                self.cdk.set(state.get('cdk', ''))
                self.status.set('已恢复本机加密订单；刷新邮箱／验证码查看最新状态。')
                self.render()
        except Exception as exc:
            self.status.set(str(exc))

    def _set_busy(self, value):
        self.busy = bool(value)
        for button in self.buttons.values():
            try:
                button.configure(state='disabled' if value else 'normal')
            except tk.TclError:
                pass
        if not value:
            self.render()

    def _log(self, message):
        self.history.configure(state='normal')
        self.history.insert('end', str(message) + '\n')
        self.history.see('end')
        self.history.configure(state='disabled')

    def _persist(self):
        from zhike_api import save_protected
        save_protected('state', self.state)
        self.pending_state_save = False

    def _commit_response(self, action, data):
        """Persist rotated bearer tokens before posting completion to the UI queue."""
        if action == 'inspect':
            return
        from zhike_api import (apply_delivery, record_order_mailbox_cost,
                               save_protected, update_order_state)
        candidate = dict(self.state)
        if action in ('redeem', 'job'):
            apply_delivery(candidate, data)
        elif action in ('mail', 'exchange', 'cancel'):
            update_order_state(candidate, data)
            if action == 'exchange':
                order = data.get('order') if isinstance(data.get('order'), dict) else {}
                if order.get('status') != 'active' or not isinstance(order.get('mailToken'), str) or not order['mailToken']:
                    raise ValueError('换号回执缺少有效的新邮箱订单；原状态仍保留。')
                candidate['all_codes'] = []
                candidate['latest_code'] = ''
            elif action == 'cancel':
                if data.get('cdkReturned') is not True:
                    raise ValueError('服务端未确认 CDK 已退回；请刷新订单状态核对。')
                candidate['mail_token'] = ''
                candidate['job_token'] = ''
                candidate['job_id'] = ''
                candidate['redeem_started'] = False
                candidate['idempotency_key'] = ''
        else:
            raise ValueError('知客页面收到未知操作结果。')
        record_order_mailbox_cost(candidate)
        # Keep a rotated token in memory if the local write fails. The API
        # storage layer also commits an encrypted recovery copy before replacing
        # the primary state file.
        self.state = candidate
        self.pending_state_save = True
        save_protected('state', candidate)
        self.pending_state_save = False

    def _client(self):
        from zhike_api import ZhikeClient, load_protected, validate_base_url
        base = validate_base_url(self.base_url.get())
        saved = load_protected('api-key', {}) or {}
        key = self.api_key.get().strip() or (saved.get('api_key', '') if isinstance(saved, dict) else '')
        return ZhikeClient(base, key)

    def _action(self, label, operation, payload=None, kind='raw'):
        if self.busy:
            return
        if self.pending_state_save:
            self.status.set('订单状态尚未成功保存，请先点击“重试保存订单”。')
            return
        try:
            client = self._client()
            from zhike_api import save_protected
            if self.app.save_settings() is not True:
                raise ValueError('软件设置未通过校验，未发送知客 API 请求。')
            self.app.settings['zhike_base_url'] = self.base_url.get().strip()
            write_json(BASE / 'ui-preferences.json', self.app.settings)
            if self.api_key.get().strip():
                save_protected('api-key', {'api_key': self.api_key.get().strip()})
                self.api_key.set('')
                self.key_status.set('已保存当前 Windows 用户加密配置')
            self._set_busy(True)
            self.status.set(label + '…')
        except Exception as exc:
            self.status.set(str(exc))
            return
        def work():
            try:
                result = operation(client, payload)
                self._commit_response(kind, result)
                self.events.put(('ok', label, kind, result))
            except Exception as exc:
                self.events.put(('error', label, str(exc), None))
        threading.Thread(target=work, name='ZhikeManualAction', daemon=True).start()

    def inspect(self):
        from zhike_api import validate_cdk
        try:
            cdk = validate_cdk(self.cdk.get())
        except Exception as exc:
            self.status.set(str(exc)); return
        self._action('CDK 只读预检', lambda client, value: client.inspect_one(value), cdk, 'inspect')

    def redeem(self):
        from zhike_api import new_order_state, validate_cdk
        try:
            cdk = validate_cdk(self.cdk.get())
            if self.state.get('cdk') == cdk and self.state.get('redeem_started'):
                if not messagebox.askyesno('恢复原兑换', '此 CDK 已有本机订单记录。继续使用原幂等标识恢复，不创建新的兑换？', parent=self.root):
                    return
            else:
                if not messagebox.askyesno('确认兑换 CDK', '将使用一张 CDK 发起一次兑换；网络超时后不会自动生成新幂等标识。继续？', parent=self.root):
                    return
                self.state = new_order_state(cdk)
            self.cdk.set(cdk)
            # Persist intent before making the request. A timeout can then only
            # be retried with the same idempotency key, even if no token arrived.
            self.state['redeem_started'] = True
            from zhike_api import save_protected
            save_protected('state', self.state)
        except Exception as exc:
            self.status.set(str(exc)); return
        self._action('兑换 / 恢复邮箱',
                     lambda client, value: client.redeem_one(value, self.state['idempotency_key']),
                     cdk, 'redeem')

    def poll_job(self):
        if not self.state.get('job_id') or not self.state.get('job_token'):
            self.status.set('当前没有待查询的异步发货任务。'); return
        self._action('查询发货任务', lambda client, value: client.poll_job(*value),
                     (self.state['job_id'], self.state['job_token']), 'job')

    def poll_mail(self):
        if not self.state.get('mail_token'):
            self.status.set('当前没有可查询的邮箱订单。'); return
        since=len(self.state.get('all_codes', [])) if isinstance(self.state.get('all_codes'), list) else 0
        self._action('刷新邮箱 / 验证码', lambda client, value: client.poll_mail(*value),
                     (self.state['mail_token'], since), 'mail')

    def exchange(self):
        if not self.state.get('mail_token') or self.state.get('can_exchange') is not True:
            self.status.set('服务端尚未允许换号；先刷新订单状态。'); return
        if self.state.get('all_codes'):
            self.status.set('已有验证码，不允许换号。'); return
        if not messagebox.askyesno('确认更换邮箱', '成功后旧 mailToken 失效，软件会保存新邮箱和令牌。继续？', parent=self.root):
            return
        self._action('更换邮箱', lambda client, value: client.exchange(value), self.state['mail_token'], 'exchange')

    def cancel(self):
        if not self.state.get('mail_token') or self.state.get('can_cancel') is not True:
            self.status.set('服务端尚未允许退回 CDK；先刷新订单状态。'); return
        if self.state.get('all_codes'):
            self.status.set('已有验证码，不允许退回 CDK。'); return
        if not messagebox.askyesno('确认退回 CDK', '这会取消当前邮箱并让原 CDK 回到可兑换状态。继续？', parent=self.root):
            return
        self._action('退回 CDK', lambda client, value: client.cancel(value), self.state['mail_token'], 'cancel')

    def copy(self, key):
        value=self.state.get(key, '')
        if not isinstance(value, str) or not value:
            self.status.set('当前没有可复制内容。'); return
        self.root.clipboard_clear(); self.root.clipboard_append(value); self.root.update()
        self.status.set('已复制到剪贴板；请手动粘贴到注册页面。')

    def clear(self):
        if self.busy:
            return
        if self.pending_state_save:
            self.status.set('订单状态尚未保存，请先重试保存后再清除。'); return
        if not messagebox.askyesno('清除本机订单', '只清除本机加密订单，不取消远端邮箱或退回 CDK。继续？', parent=self.root):
            return
        try:
            from zhike_api import clear_protected
            clear_protected('state')
            self.state={}; self.cdk.set(''); self.product_label=''; self.render()
            self.status.set('本机订单状态已清除；远端订单不受影响。')
        except Exception as exc:
            self.status.set(str(exc))

    def retry_save(self):
        if self.busy or not self.pending_state_save:
            return
        try:
            self._persist()
            self.status.set('本机加密订单已保存。')
            self._log('订单状态已安全保存。')
            self.render()
        except Exception:
            self.status.set('订单状态仍未写入主文件。新订单已保留在当前界面和加密恢复文件中，请勿关闭软件，释放磁盘空间或解除文件占用后重试。')

    def render(self):
        from zhike_api import safe_state
        value=safe_state(self.state)
        self.values['product_label'].set(self.product_label)
        self.values['email'].set(value.get('email') or '')
        self.values['mail_status'].set(str(value.get('mail_status') or ''))
        self.values['latest_code'].set(value.get('latest_code') or '')
        remaining=value.get('remaining_seconds')
        self.values['remaining'].set('未知' if remaining is None else f'{remaining} 秒')
        self.values['exchange'].set('是' if value.get('can_exchange') else '否')
        self.values['cancel'].set('是' if value.get('can_cancel') else '否')
        self.values['job'].set(str(value.get('job_status') or ''))
        if not self.busy:
            self.buttons['job'].configure(state='normal' if self.state.get('job_token') and self.state.get('job_id') else 'disabled')
            self.buttons['mail'].configure(state='normal' if self.state.get('mail_token') else 'disabled')
            self.buttons['exchange'].configure(state='normal' if self.state.get('can_exchange') and not self.state.get('all_codes') else 'disabled')
            self.buttons['cancel'].configure(state='normal' if self.state.get('can_cancel') and not self.state.get('all_codes') else 'disabled')
            self.buttons['save_state'].configure(state='normal' if self.pending_state_save else 'disabled')

    @staticmethod
    def _retry_message(state):
        delay = state.get('retry_after')
        return f'；建议 {delay} 秒后再查' if type(delay) is int and delay > 0 else ''

    def pump(self):
        try:
            while True:
                kind, label, action, data = self.events.get_nowait()
                self._set_busy(False)
                if kind == 'error':
                    self.status.set(str(action))
                    if self.pending_state_save:
                        self.status.set('API已返回订单状态，但本机主状态保存失败。加密恢复文件或当前界面已保留最新订单，请勿关闭软件并点击“重试保存订单”。')
                        self.buttons['save_state'].configure(state='normal')
                    self._log(label + '：' + str(action))
                    self.render()
                    continue
                try:
                    if action == 'inspect':
                        self.product_label = data.get('product_label', '')
                        self.status.set('预检完成：' + str(data.get('status', 'unknown')))
                        self._log('CDK 预检完成：' + str(data.get('status', 'unknown')) + '；本次只读，未兑换。')
                    elif action == 'redeem':
                        self.status.set('发货任务状态：' + str(self.state.get('job_status') or 'unknown')
                                        + self._retry_message(self.state))
                    elif action == 'job':
                        self.status.set('发货任务状态：' + str(self.state.get('job_status') or 'unknown')
                                        + self._retry_message(self.state))
                    elif action in ('mail', 'exchange', 'cancel'):
                        if action == 'exchange':
                            self.status.set('换号完成；旧 mailToken 已替换，请使用新邮箱。')
                        elif action == 'cancel':
                            self.status.set('服务端确认 CDK 已退回；再次兑换将创建新的幂等订单。')
                        else:
                            self.status.set('订单已刷新：' + str(self.state.get('mail_status') or 'unknown')
                                            + self._retry_message(self.state))
                    self.render()
                except Exception as exc:
                    self.status.set(str(exc)); self._log(label + '：结果未能完成显示。')
        except queue.Empty:
            pass
        finally:
            if not getattr(self.app, 'closed', False):
                self.root.after(100, self.pump)
