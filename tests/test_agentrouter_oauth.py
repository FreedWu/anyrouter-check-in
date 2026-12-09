import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from utils import agentrouter_oauth
from utils.agentrouter_oauth import (
	_cookies_to_string,
	extract_code,
	load_github_session,
	load_linuxdo_session,
	save_github_session,
	save_linuxdo_session,
)


def test_extract_code_from_callback_location():
	assert extract_code('https://agentrouter.org/api/oauth/linuxdo?code=abc123&state=xyz') == 'abc123'


def test_extract_code_ignores_github_login_redirect():
	assert extract_code('https://github.com/login?client_id=x') is None


def test_extract_code_returns_none_without_code():
	assert extract_code(None) is None
	assert extract_code('https://connect.linux.do/oauth2/authorize?state=x') is None


def test_linuxdo_session_roundtrip(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='agentrouter', api_user='104680', linuxdo_session='_t=old')
	assert load_linuxdo_session(account) is None
	save_linuxdo_session(account, '_t=new; _forum_session=def')
	assert load_linuxdo_session(account) == '_t=new; _forum_session=def'


def test_linuxdo_session_ignored_after_config_change(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='agentrouter', api_user='104680', linuxdo_session='_t=old')
	save_linuxdo_session(account, '_t=new')
	account.linuxdo_session = '_t=manual-refresh'
	assert load_linuxdo_session(account) is None


def test_github_session_roundtrip(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='agentrouter', api_user='1', github_session='old', github_cookies=None)
	assert load_github_session(account) is None
	save_github_session(account, 'user_session=new; _device_id=d')
	assert load_github_session(account) == 'user_session=new; _device_id=d'


def test_github_session_ignored_after_cookies_change(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='agentrouter', api_user='1', github_session='old', github_cookies='user_session=a')
	save_github_session(account, 'user_session=b')
	account.github_cookies = 'user_session=manual'
	assert load_github_session(account) is None


def test_relogin_replaces_stale_session_cookie(tmp_path, monkeypatch):
	"""配置里的旧 session 必须被回调新签发的那条替换，否则同名并发服务端取到旧值 401。"""
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))

	async def fake_exchange(client, account, domain, provider, linuxdo_session, *, github_header=None, use_proxy):
		client.cookies.set('session', 'fresh', domain='agentrouter.org')
		return {'success': True, 'data': {'checked_in': True}}

	monkeypatch.setattr(agentrouter_oauth, '_exchange', fake_exchange)
	account = SimpleNamespace(
		name='acc', api_user='1', github_session=None, github_cookies='user_session=x; _device_id=d'
	)
	client = httpx.Client()
	client.cookies.update({'session': 'stale', 'acw_tc': 'waf'})

	ok, checked_in, _ = asyncio.run(agentrouter_oauth.relogin(client, account, 'https://agentrouter.org'))

	assert (ok, checked_in) == (True, True)
	assert [c.value for c in client.cookies.jar if c.name == 'session'] == ['fresh']
	assert any(c.name == 'acw_tc' for c in client.cookies.jar)


def test_cookies_to_string_keeps_linuxdo_only():
	cookies = [
		{'name': '_t', 'value': 'a', 'domain': '.linux.do'},
		{'name': '_t', 'value': 'b', 'domain': 'connect.linux.do'},
		{'name': 'cf_clearance', 'value': 'c', 'domain': '.linux.do'},
		{'name': 'session', 'value': 'd', 'domain': '.agentrouter.org'},
	]
	assert _cookies_to_string(cookies) == '_t=a; cf_clearance=c'
