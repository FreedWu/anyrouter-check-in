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


async def test_manual_check_in_fails_without_balance_increase(monkeypatch):
	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: True)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	success, _, _ = await _run(account, provider)
	assert success is False


async def test_manual_check_in_succeeds_with_balance_increase(monkeypatch):
	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(125.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: True)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	success, _, _ = await _run(account, provider)
	assert success is True


async def test_manual_check_in_unknown_balance_is_not_recorded(monkeypatch):
	_stub_user_info(monkeypatch, None, _snapshot(100.0))
	monkeypatch.setattr(checkin, 'checkin_disabled', lambda *a: False)
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: True)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='anyrouter', name='acc')
	provider = ProviderConfig(name='anyrouter', domain='https://example.com', sign_in_path='/api/user/checkin')

	success, _, _ = await _run(account, provider)
	assert success is False


async def test_agentrouter_relogin_requires_balance_increase(monkeypatch):
	async def relogin(*args, **kwargs):
		return True, '登录成功，今日已签到'

	monkeypatch.setattr(checkin.agentrouter_oauth, 'relogin', relogin)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='agentrouter', name='acc')
	provider = ProviderConfig(name='agentrouter', domain='https://agent.example', sign_in_path=None)

	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.0))
	success, _, _ = await _run(account, provider)
	assert success is False

	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.5))
	success, _, _ = await _run(account, provider)
	assert success is True
