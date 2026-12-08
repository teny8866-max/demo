"""Close only the worker's own browser after its verified receipt is persisted."""
def close_completed_window(settings, result, flow, gate, log, tracker):
    if settings.get('close_after_success', True) is not True:
        return
    if result.get('status') != 'completed' or result.get('workbuddy_authorized') is not True:
        return
    signup = getattr(flow, 'signup_flow', None)
    session = getattr(signup, 'oauth_session', {})
    if (session.get('stage') != 'completed' or session.get('gateway_status') != 'ok'
            or not session.get('gateway_uid') or not session.get('request_id')
            or session.get('gateway_confirmed_request_id') != session.get('request_id')
            or session.get('profile') != settings.get('profile')):
        result['browser_close_status'] = 'receipt_unavailable'
        return
    # Business success has already been written. Closing failure is a separate
    # result and must never turn an imported account back into a failed task.
    result['browser_close_status'] = 'pending'
    try:
        from browser_pickup import browser_info
        from roxy_helper import close_roxy_browser
        info = getattr(signup, 'info', None)
        current = browser_info(settings['profile'], gate)
        if not info or any(current.get(key) != info.get(key) for key in ('hwnd', 'port')):
            result['browser_close_status'] = 'browser_changed'
            log('本轮已入库，目标窗口实例发生变化，保留当前窗口。')
            return
        close_roxy_browser(settings['profile'], gate)
        result['browser_close_status'] = 'closed'
        tracker.value['browser_close_status'] = 'closed'
        tracker.write()
        log('本轮账号已入库且成功记录已保存，仅关闭窗口“' + settings['profile'] + '”；其他线程继续。')
    except Exception:
        result['browser_close_status'] = 'pending'
        log('本轮账号已成功入库；关闭此窗口暂未完成，成功状态保留，其他线程继续。')
