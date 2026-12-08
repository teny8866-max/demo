"""Manual, single-CDK client for the ZhikeAI mailbox API.

The client is intentionally separate from the browser/signup workflow. Requests
are made only by an explicit UI action; the current order state is protected by
the current Windows user's DPAPI and no bearer token is sent to the application
log.
"""
from __future__ import annotations

import json
import hashlib
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid

from roxy_helper import DATA
from secret_store import transform


BASE_URL = 'https://api.zkaiusfree.com'
MAX_RESPONSE = 256 * 1024
CDK_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{7,127}')


class ZhikeApiError(RuntimeError):
    def __init__(self, message, *, status=None, code=None, retry_after=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.retry_after = retry_after


def _safe_server_error(status, code):
    messages = {
        'INVALID_CDK_FORMAT': 'CDK 格式无效，请核对后再试。',
        'REQUEST_INVALID': '请求参数无效。',
        'ACTION_NOT_READY': '订单尚未满足操作条件，请先刷新订单状态。',
        'BATCH_ORDER_UNSUPPORTED': '当前订单不支持换号或退回。',
        'TOKEN_REQUIRED': '缺少订单访问凭据，请检查本机加密状态。',
        'TOKEN_INVALID': '订单访问凭据已失效，请重新查询或兑换。',
        'API_KEY_INVALID': '知客 API Key 无效或已停用。',
        'API_KEY_DISABLED': '知客 API Key 已停用。',
        'EXCHANGE_NOT_ALLOWED': '当前 API Key 未开放换号或退回权限。',
        'CODE_ALREADY_ARRIVED': '验证码刚刚到达；请刷新邮箱订单读取验证码。',
        'VENDOR_IN_PROGRESS': '服务端正在同步订单，请稍后刷新。',
        'ORDER_BUSY': '订单正在处理中，请稍后刷新。',
        'RECEIPT_PENDING': '订单回执正在同步，请稍后刷新。',
        'ORDER_RETURNED': '该订单已退回；如需再次兑换，请使用原 CDK 发起新请求。',
        'RATE_LIMITED': '请求过于频繁；请按 Retry-After 提示等待后再操作。',
        'BACKEND_UNAVAILABLE': '知客服务暂不可用，请稍后再试。',
        'VENDOR_NO_STOCK': '当前暂时缺货，请稍后再试。',
    }
    if code in messages:
        return messages[code]
    if status == 401:
        return '订单凭据或 API Key 未通过认证。'
    if status == 429:
        return '请求过于频繁；请按 Retry-After 提示等待后再操作。'
    if status in (502, 503, 504):
        return '知客服务暂不可用，请稍后再试。'
    return '知客 API 请求失败；原订单状态已保留。'


def validate_base_url(value):
    if not isinstance(value, str) or not value.strip():
        return BASE_URL
    value = value.strip().rstrip('/')
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.query or parsed.fragment:
        raise ValueError('知客 API 地址必须是 HTTPS 根地址。')
    if parsed.username or parsed.password or (parsed.port is not None and not 1 <= parsed.port <= 65535):
        raise ValueError('知客 API 地址格式无效。')
    if parsed.path not in ('', '/'):
        raise ValueError('知客 API 地址只填写根地址，不要填写 /v1 路径。')
    if parsed.hostname.lower() != 'api.zkaiusfree.com' or parsed.port is not None:
        raise ValueError('API 文档指定的固定服务地址为 https://api.zkaiusfree.com。')
    return BASE_URL


def validate_cdk(value):
    if not isinstance(value, str):
        raise ValueError('请填写一张 CDK。')
    value = value.strip()
    if not CDK_RE.fullmatch(value) or not value.upper().startswith('ZKAI-'):
        raise ValueError('CDK 格式不正确；请只输入一张有效 CDK。')
    return value


def _json_object(raw):
    try:
        value = json.loads(raw.decode('utf-8-sig'))
    except (UnicodeError, ValueError):
        raise ZhikeApiError('知客 API 返回了无法解析的 JSON。') from None
    if not isinstance(value, dict):
        raise ZhikeApiError('知客 API 返回格式无效。')
    return value


def _order_from_response(data):
    value = data.get('order')
    return value if isinstance(value, dict) else data


def _one_item(data):
    items = data.get('items')
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise ZhikeApiError('服务端未返回唯一 CDK 的订单结果；未自动重发兑换。')
    return items[0]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, new_url):
        return None


class ZhikeClient:
    def __init__(self, base_url=BASE_URL, api_key='', *, opener=None, timeout=25):
        self.base_url = validate_base_url(base_url)
        self.api_key = api_key.strip() if isinstance(api_key, str) else ''
        self.opener = opener or urllib.request.build_opener(_NoRedirect())
        self.timeout = timeout

    def _request(self, method, path, *, payload=None, token=None, idempotency_key=None,
                 query=None, timeout=None, use_api_key=False):
        if not path.startswith('/v1/') or '://' in path:
            raise ValueError('Zhike endpoint must be a fixed v1 path.')
        url = self.base_url + path
        if query:
            url += '?' + urllib.parse.urlencode(query)
        headers = {'Accept': 'application/json', 'User-Agent': 'RoxyWorkflow/3.10',
                   'Content-Type': 'application/json'}
        if self.api_key and use_api_key:
            headers['X-API-Key'] = self.api_key
        if token:
            headers['Authorization'] = 'Bearer ' + token
        if idempotency_key:
            headers['Idempotency-Key'] = idempotency_key
        raw = None if payload is None else json.dumps(payload, ensure_ascii=False).encode('utf-8')
        request = urllib.request.Request(url, data=raw, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=timeout or self.timeout)
        except urllib.error.HTTPError as error:
            try:
                body = error.read(MAX_RESPONSE + 1)
                data = _json_object(body) if len(body) <= MAX_RESPONSE else {}
            except Exception:
                data = {}
            detail = data.get('error') if isinstance(data.get('error'), dict) else {}
            code = detail.get('code') if isinstance(detail.get('code'), str) else None
            retry = error.headers.get('Retry-After') if error.headers else None
            try:
                retry = max(0, min(3600, int(retry))) if retry is not None else None
            except (TypeError, ValueError):
                retry = None
            message = _safe_server_error(error.code, code)
            if error.code == 429 and retry is not None:
                message += f' 请等待 {retry} 秒。'
            raise ZhikeApiError(message, status=error.code,
                                code=code, retry_after=retry) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ZhikeApiError('无法连接知客 API；兑换请求不会自动重发，请使用同一订单状态继续。') from None
        try:
            with response:
                status = response.status
                if status not in (200, 202):
                    raise ZhikeApiError(_safe_server_error(status, None), status=status)
                raw = response.read(MAX_RESPONSE + 1)
                if len(raw) > MAX_RESPONSE:
                    raise ZhikeApiError('知客 API 响应超过允许大小。', status=status)
                data = _json_object(raw)
                if data.get('ok') is False:
                    error = data.get('error') if isinstance(data.get('error'), dict) else {}
                    code = error.get('code') if isinstance(error.get('code'), str) else None
                    raise ZhikeApiError(_safe_server_error(status, code), status=status, code=code)
                data['_http_status'] = status
                retry = response.headers.get('Retry-After')
                if not retry and type(data.get('retryAfter')) is int:
                    retry = data['retryAfter']
                try:
                    data['_retry_after'] = max(0, min(3600, int(retry))) if retry is not None else None
                except (TypeError, ValueError):
                    data['_retry_after'] = None
                return data
        except ZhikeApiError:
            raise
        except (OSError, ValueError, AttributeError):
            raise ZhikeApiError('读取知客 API 响应失败；原订单状态已保留。') from None

    def inspect_one(self, cdk):
        cdk = validate_cdk(cdk)
        data = self._request('POST', '/v1/cdks/inspect', payload={'cdks': [cdk]}, timeout=15,
                             use_api_key=True)
        item = _one_item(data)
        status = item.get('status') if isinstance(item.get('status'), str) else 'unknown'
        return {'status': status, 'claimable': item.get('claimable') is True,
                'consumed': item.get('consumed') is True, 'recoverable': item.get('recoverable') is True,
                'product_label': item.get('productLabel') if isinstance(item.get('productLabel'), str) else '',
                'message': item.get('message') if isinstance(item.get('message'), str) else ''}

    def redeem_one(self, cdk, idempotency_key):
        cdk = validate_cdk(cdk)
        if not isinstance(idempotency_key, str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', idempotency_key):
            raise ValueError('兑换幂等标识无效。')
        return self._request('POST', '/v1/redeem', payload={'cdks': [cdk], 'waitSeconds': 8},
                             idempotency_key=idempotency_key, timeout=25, use_api_key=True)

    def poll_job(self, job_id, job_token):
        if not isinstance(job_id, str) or not re.fullmatch(r'[0-9a-fA-F-]{16,64}', job_id):
            raise ValueError('发货任务标识无效。')
        if not isinstance(job_token, str) or not job_token or len(job_token) > 4096:
            raise ValueError('发货任务凭据缺失或无效。')
        return self._request('GET', '/v1/jobs/' + urllib.parse.quote(job_id, safe=''), token=job_token, timeout=15)

    def poll_mail(self, mail_token, since=0):
        if not isinstance(mail_token, str) or not mail_token or len(mail_token) > 4096:
            raise ValueError('邮箱订单凭据缺失或无效。')
        if type(since) is not int or since < 0:
            raise ValueError('验证码序号无效。')
        return self._request('GET', '/v1/mail/order', token=mail_token,
                             query={'wait': 5, 'since': since}, timeout=20)

    def exchange(self, mail_token):
        if not isinstance(mail_token, str) or not mail_token or len(mail_token) > 4096:
            raise ValueError('邮箱订单凭据缺失或无效。')
        return self._request('POST', '/v1/mail/order/exchange', token=mail_token, timeout=25,
                             use_api_key=True)

    def cancel(self, mail_token):
        if not isinstance(mail_token, str) or not mail_token or len(mail_token) > 4096:
            raise ValueError('邮箱订单凭据缺失或无效。')
        return self._request('POST', '/v1/mail/order/cancel', token=mail_token, timeout=25,
                             use_api_key=True)


def protected_path(kind):
    if kind not in ('state', 'state-recovery', 'api-key'):
        raise ValueError('Zhike protected record kind is invalid.')
    folder = DATA / 'zhike-ai'
    folder.mkdir(parents=True, exist_ok=True)
    return folder / (kind + '.bin')


def save_protected(kind, value):
    path = protected_path(kind)
    raw = json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    encrypted = transform(raw)
    if kind == 'state':
        # The recovery copy is committed first. This covers a server-side
        # mailbox-token rotation followed by a local failure replacing state.bin.
        _write_protected_file(protected_path('state-recovery'), encrypted)
    _write_protected_file(path, encrypted)
    if kind == 'state':
        clear_state_recovery()


def _write_protected_file(path, encrypted):
    temp = path.with_suffix('.tmp')
    try:
        temp.write_bytes(encrypted)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def clear_state_recovery():
    """Remove a durable post-response recovery record after state is saved."""
    try:
        clear_protected('state-recovery')
    except ZhikeApiError:
        # A stale recovery record is harmless while the primary state is valid.
        pass


def load_protected(kind, default=None):
    path = protected_path(kind)
    candidates = ([protected_path('state-recovery'), path]
                  if kind == 'state' else [path])
    existing = [candidate for candidate in candidates if candidate.exists()]
    if not existing:
        return default

    def modified_at(candidate):
        try:
            return candidate.stat().st_mtime_ns
        except OSError:
            return -1

    existing.sort(key=modified_at, reverse=True)
    for candidate in existing:
        try:
            return json.loads(transform(candidate.read_bytes(), decrypt=True).decode('utf-8'))
        except (OSError, UnicodeError, ValueError, TypeError):
            continue
    raise ZhikeApiError('本机加密的知客订单信息无法读取；请在原 Windows 用户下运行。') from None


def clear_protected(kind):
    path = protected_path(kind)
    try:
        path.unlink(missing_ok=True)
        if kind == 'state':
            protected_path('state-recovery').unlink(missing_ok=True)
    except OSError:
        raise ZhikeApiError('无法清除本机保存的知客订单状态；原状态仍保留。') from None


def update_order_state(state, data):
    """Keep only expected order fields; never copy arbitrary API data to disk."""
    if not isinstance(state, dict) or not isinstance(data, dict):
        raise ValueError('知客订单状态格式无效。')
    order = _order_from_response(data)
    status = order.get('status') if isinstance(order.get('status'), str) else data.get('status', '')
    codes = order.get('all_codes')
    if not isinstance(codes, list):
        codes = order.get('codes') if isinstance(order.get('codes'), list) else []
    codes = [value for value in codes if isinstance(value, str) and len(value) <= 4096][-50:]
    latest = order.get('now_code') if isinstance(order.get('now_code'), str) else (codes[-1] if codes else '')
    email = order.get('email') if isinstance(order.get('email'), str) else state.get('email', '')
    token = order.get('mailToken') if isinstance(order.get('mailToken'), str) else state.get('mail_token', '')
    remaining = order.get('remainingSeconds')
    if type(remaining) is not int:
        remaining = None
    values = {
        'order_id': order.get('orderId') if isinstance(order.get('orderId'), str) else state.get('order_id', ''),
        'email': email, 'mail_token': token, 'mail_status': status, 'latest_code': latest,
        'all_codes': codes, 'remaining_seconds': remaining, 'is_expired': order.get('isExpired') is True,
        'can_exchange': order.get('canExchange') is True, 'can_cancel': order.get('canCancel') is True,
        'exchange_after_seconds': order.get('exchangeAfterSeconds') if type(order.get('exchangeAfterSeconds')) is int else None,
        'cdk_returned': order.get('cdkReturned') is True,
        'retry_after': data.get('_retry_after') if type(data.get('_retry_after')) is int else None,
    }
    state.update(values)
    return state


def record_order_mailbox_cost(state):
    """Charge each delivered mailbox once using the existing 50-cent ledger."""
    if not isinstance(state, dict) or state.get('cdk_returned') is True:
        return False
    email = state.get('email') if isinstance(state, dict) else None
    if not isinstance(email, str) or '@' not in email:
        return False
    identity = hashlib.sha256(email.strip().lower().encode('utf-8')).hexdigest()
    from mailbox_costs import record_cost
    try:
        added = record_cost(DATA, identity)
    except Exception:
        # Order data is already saved encrypted; a cost-ledger issue is retried
        # on the next manual refresh and never stops mailbox/registration use.
        state['cost_charge_pending'] = True
        return False
    state['cost_charge_pending'] = False
    return added


def apply_delivery(state, data):
    """Persist only one mailbox order; account-product payloads stay hidden."""
    if not isinstance(state, dict) or not isinstance(data, dict):
        raise ValueError('兑换结果格式无效。')
    item = _one_item(data)
    status = item.get('status')
    state['job_status'] = status if isinstance(status, str) else 'unknown'
    state['job_done'] = data.get('done') is True or data.get('_http_status') == 200
    if status not in ('delivered', 'already_consumed'):
        state['job_id'] = data.get('jobId', state.get('job_id', '')) if isinstance(data.get('jobId', state.get('job_id', '')), str) else ''
        state['job_token'] = data.get('jobToken', state.get('job_token', '')) if isinstance(data.get('jobToken', state.get('job_token', '')), str) else ''
        return state
    mail_order = item.get('mailOrder')
    if not isinstance(mail_order, dict):
        raise ZhikeApiError('此 CDK 返回的不是邮箱订单；本页仅显示邮箱订单。')
    state['job_id'] = ''
    state['job_token'] = ''
    return update_order_state(state, {'order': mail_order})


def new_order_state(cdk):
    return {'version': 1, 'cdk': validate_cdk(cdk), 'idempotency_key': str(uuid.uuid4()),
            'redeem_started': False,
            'job_id': '', 'job_token': '', 'job_status': '', 'job_done': False,
            'order_id': '', 'mail_token': '', 'email': '', 'mail_status': '',
            'latest_code': '', 'all_codes': [], 'remaining_seconds': None,
            'is_expired': False, 'can_exchange': False, 'can_cancel': False,
            'exchange_after_seconds': None, 'cdk_returned': False, 'retry_after': None}


def safe_state(state):
    """Return only fields suitable for the UI; bearer tokens stay in memory."""
    if not isinstance(state, dict):
        return {}
    return {key: state.get(key) for key in (
        'job_status', 'job_done', 'email', 'mail_status', 'latest_code', 'all_codes',
        'remaining_seconds', 'is_expired', 'can_exchange', 'can_cancel',
        'exchange_after_seconds', 'cdk_returned', 'retry_after')}
