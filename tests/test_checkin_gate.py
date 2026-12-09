import sys
from pathlib import Path

import httpx

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import checkin
from utils.config import AccountConfig, ProviderConfig


class _FakeClient:
	def __init__(self, *args, **kwargs):
		self.cookies = httpx.Cookies()

	def __enter__(self):
		return self

	def __exit__(self, *args):
		return False


def _snapshot(quota):
	return {'success': True, 'quota': quota, 'used_quota': 0.0, 'display': f'balance ${quota}'}


def _stub_user_info(monkeypatch, before, after):
	responses = iter([before, after])
	monkeypatch.setattr(checkin, 'get_user_info', lambda *a, **k: next(responses))
	monkeypatch.setattr(checkin.httpx, 'Client', _FakeClient)


async def _run(account, provider):
	return await checkin.run_check_in_requests({'a': 'b'}, account, 'acc', provider)


async def test_manual_check_in_is_pending_without_balance_increase(monkeypatch):
	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: True)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	outcome, _, _ = await _run(account, provider)
	assert outcome == 'pending'


async def test_manual_check_in_fails_on_api_error(monkeypatch):
	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: False)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	outcome, _, _ = await _run(account, provider)
	assert outcome == 'failed'


async def test_manual_check_in_succeeds_with_balance_increase(monkeypatch):
	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(125.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: True)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	outcome, _, _ = await _run(account, provider)
	assert outcome == 'success'


async def test_manual_check_in_unknown_balance_is_not_recorded(monkeypatch):
	_stub_user_info(monkeypatch, None, _snapshot(100.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: True)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	outcome, _, _ = await _run(account, provider)
	assert outcome == 'pending'


async def test_agentrouter_relogin_uses_checked_in_flag(monkeypatch):
	async def relogin(*args, **kwargs):
		return True, False, '登录成功，今日已签到'

	monkeypatch.setattr(checkin.agentrouter_oauth, 'relogin', relogin)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='agentrouter', name='acc')
	provider = ProviderConfig(name='agentrouter', domain='https://agent.example', sign_in_path=None)

	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.0))
	outcome, _, _ = await _run(account, provider)
	assert outcome == 'pending'

	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.5))
	outcome, _, _ = await _run(account, provider)
	assert outcome == 'success'


async def test_agentrouter_relogin_succeeds_when_checked_in_but_before_snapshot_failed(monkeypatch):
	async def relogin(*args, **kwargs):
		return True, True, '签到成功，额度已到账'

	monkeypatch.setattr(checkin.agentrouter_oauth, 'relogin', relogin)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='agentrouter', name='acc')
	provider = ProviderConfig(name='agentrouter', domain='https://agent.example', sign_in_path=None)

	_stub_user_info(monkeypatch, None, _snapshot(100.0))
	outcome, _, _ = await _run(account, provider)
	assert outcome == 'success'
