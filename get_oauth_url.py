"""Return a WorkBuddy OAuth authorization URL using the existing external API."""
import argparse
import getpass
import json
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit


def validate_request_id(request_id):
    """Validate the opaque gateway identifier before putting it in a URL/path."""
    if not isinstance(request_id, str) or not re.fullmatch(r"ar_[A-Za-z0-9_-]{1,128}", request_id):
        raise ValueError("A valid gateway authorization request_id is required")
    return request_id


def sanitize_oauth_status(result, request_id):
    """Keep only the correlated status and public account receipt; never tokens."""
    validate_request_id(request_id)
    if not isinstance(result, dict) or result.get("request_id") != request_id:
        raise RuntimeError("The gateway authorization response did not match this request")
    status = result.get("status")
    realm = result.get("realm")
    if status not in ("pending", "ok", "expired", "error", "unknown") or realm not in ("intl", "cn"):
        raise RuntimeError("The gateway returned an invalid authorization status")
    clean = {"request_id": request_id, "status": status, "realm": realm}
    if status == "ok":
        account = result.get("account")
        if (not isinstance(account, dict) or not isinstance(account.get("uid"), str)
                or not account["uid"].strip() or len(account["uid"]) > 512
                or account.get("realm", realm) != realm):
            raise RuntimeError("The gateway did not confirm a saved account")
        clean["account"] = {"uid": account["uid"], "realm": realm}
        for name in ("nickname", "health", "health_summary"):
            if isinstance(account.get(name), str):
                clean["account"][name] = account[name][:512]
        if isinstance(account.get("enabled"), bool):
            clean["account"]["enabled"] = account["enabled"]
    return clean


def gateway_url(base_url=None):
    """Use an explicitly configured gateway; a clean install has no account service."""
    if base_url is None:
        from roxy_helper import BASE
        settings = {}
        for filename in ('settings.json', 'ui-preferences.json'):
            try:
                saved = json.loads((BASE / filename).read_text(encoding='utf-8-sig'))
            except FileNotFoundError:
                continue
            if not isinstance(saved, dict):
                raise ValueError('OAuth 设置格式无效，请重新保存设置。')
            settings.update(saved)
        base_url = settings.get('oauth_base_url', '')
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError('请在 OAuth 设置填写你自己的 HTTPS 网关根地址。')
    base_url = base_url.strip().rstrip('/')
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
        valid = (parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password
                 and not parsed.path and not parsed.query and not parsed.fragment
                 and (port is None or 0 < port <= 65535)
                 and not any(character.isspace() for character in base_url)
                 and not any(ord(character) < 32 for character in base_url))
    except ValueError:
        valid = False
    if not valid:
        raise ValueError('网关地址须为 HTTPS 根地址，不含 /v1、账号密码、查询参数或片段。')
    return base_url


def get_oauth_status(external_api_key, request_id, base_url=None):
    """Query the existing gateway session, which completes token exchange/import."""
    validate_request_id(request_id)
    if not isinstance(external_api_key, str) or not external_api_key.strip():
        raise ValueError("An external account API key with account:auth scope is required")
    base_url = gateway_url(base_url)
    request = urllib.request.Request(
        base_url + "/v1/accounts/authorize/" + request_id,
        headers={"Authorization": "Bearer " + external_api_key.strip(), "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=35) as response:
            result = json.load(response)
    except urllib.error.HTTPError as error:
        messages = {400: "Authorization request parameters are invalid",
                    401: "External account API key is missing or invalid",
                    403: "External account API key needs account:auth scope",
                    404: "Authorization request is unknown or belongs to another external key",
                    502: "The gateway could not query WorkBuddy authorization",
                    503: "The gateway account pool is unavailable"}
        raise RuntimeError("HTTP %s: %s" % (error.code, messages.get(error.code, "Authorization status request failed"))) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError("Could not reach the gateway authorization status endpoint") from None
    except (ValueError, TypeError):
        raise RuntimeError("The gateway returned an invalid authorization status response") from None
    return sanitize_oauth_status(result, request_id)


def get_oauth_url(external_api_key, realm="intl", base_url=None):
    if realm not in ("intl", "cn"):
        raise ValueError("realm must be intl or cn")
    if not external_api_key or not external_api_key.strip():
        raise ValueError("An external account API key with account:auth scope is required")
    base_url = gateway_url(base_url)
    request = urllib.request.Request(
        base_url + "/v1/accounts/authorize",
        data=json.dumps({"realm": realm}).encode("utf-8"),
        headers={"Authorization": "Bearer " + external_api_key.strip(),
                 "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.load(response)
    except urllib.error.HTTPError as error:
        messages = {400: "Check realm: intl or cn", 401: "External account API key is missing or invalid",
                    403: "External account API key needs account:auth scope",
                    502: "The gateway could not obtain an authorization URL from WorkBuddy"}
        raise RuntimeError("HTTP %s: %s" % (error.code, messages.get(error.code, "Authorization request failed"))) from None
    if not isinstance(result, dict) or not isinstance(result.get("auth_url"), str) or not result["auth_url"]:
        raise RuntimeError("The gateway response did not contain auth_url")
    return result


def main():
    parser = argparse.ArgumentParser(description="Get only a WorkBuddy OAuth authorization URL.")
    parser.add_argument("--realm", choices=("intl", "cn"), default="intl")
    parser.add_argument("--base-url", help="Your HTTPS gateway root URL; otherwise use the saved application setting")
    parser.add_argument("--json", action="store_true", help="Print the full API response instead of only auth_url")
    args = parser.parse_args()
    key = os.environ.get("WB_EXTERNAL_API_KEY", "")
    if not key:
        if not sys.stdin.isatty():
            parser.error("Set WB_EXTERNAL_API_KEY when running without an interactive terminal")
        key = getpass.getpass("External account API key (hidden): ")
    result = get_oauth_url(key, args.realm, args.base_url)
    print(json.dumps(result, ensure_ascii=False) if args.json else result["auth_url"])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, urllib.error.URLError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
