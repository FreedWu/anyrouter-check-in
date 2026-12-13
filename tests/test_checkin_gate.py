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


async def test_claimed_today_skips_post(monkeypatch):
	_stub_user_info(monkeypatch, _snapshot(100.0), _snapshot(100.0))
	monkeypatch.setattr(checkin, 'get_checkin_status', lambda *a: {'claimed_today': True})
	monkeypatch.setattr(checkin, 'execute_check_in', lambda *a: (_ for _ in ()).throw(AssertionError('posted')))
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='xingchiapi', name='acc')
	provider = ProviderConfig(
		name='xingchiapi',
		domain='https://xingchiapi.com',
		sign_in_path='/api/v1/user/checkin',
		checkin_status_path='/api/v1/user/checkin',
	)

	outcome, _, _ = await _run(account, provider)
	assert outcome == 'success'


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


class _FakeResponse:
	def __init__(self, payload):
		self.status_code = 200
		self._payload = payload

	def json(self):
		return self._payload


class _FakeInfoClient:
	def __init__(self, payload):
		self._payload = payload

	def get(self, *args, **kwargs):
		return _FakeResponse(self._payload)


def test_get_user_info_reads_sub2api_balance_field():
	provider = ProviderConfig(
		name='xingchiapi',
		domain='https://xingchiapi.com',
		quota_field='balance',
		used_quota_field=None,
		quota_scale=1,
	)

	info = checkin.get_user_info(
		_FakeInfoClient({'code': 0, 'data': {'balance': 5694.54183376}}),
		{},
		'https://xingchiapi.com/api/v1/auth/me',
		provider,
	)

	assert info['quota'] == 5694.54
	assert info['used_quota'] == 0
	assert 'Used' not in info['display']


class _FakeCheckinResponse:
	def __init__(self, status_code, payload):
		self.status_code = status_code
		self.text = str(payload)
		self._payload = payload

	def json(self):
		return self._payload


class _FakeCheckinClient:
	def __init__(self, response):
		self._response = response

	def post(self, *args, **kwargs):
		return self._response


def test_execute_check_in_reads_sub2api_response():
	provider = ProviderConfig(
		name='xingchiapi',
		domain='https://xingchiapi.com',
		sign_in_path='/api/v1/user/checkin',
	)

	success = _FakeCheckinClient(_FakeCheckinResponse(200, {'code': 0, 'message': 'success'}))
	assert checkin.execute_check_in(success, 'acc', provider, {}) is True

	already = _FakeCheckinClient(
		_FakeCheckinResponse(400, {'code': 400, 'reason': 'CHECKIN_ALREADY_CLAIMED', 'message': 'already claimed'})
	)
	assert checkin.execute_check_in(already, 'acc', provider, {}) is True


def test_refresh_xingchiapi_token_rotates_and_persists(tmp_path, monkeypatch):
	from utils import xingchiapi_session

	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	provider = ProviderConfig(
		name='xingchiapi',
		domain='https://xingchiapi.com',
		refresh_path='/api/v1/auth/refresh',
	)
	account = AccountConfig(cookies={}, api_user='1', provider='xingchiapi', name='acc')
	client = _FakeCheckinClient(
		_FakeCheckinResponse(
			200,
			{'code': 0, 'data': {'access_token': 'new-access', 'refresh_token': 'new-refresh'}},
		)
	)

	token = checkin.refresh_xingchiapi_token(client, account, 'old-refresh', provider)

	assert token == 'new-access'
	assert xingchiapi_session.load_refresh(account, 'old-refresh') == 'new-refresh'
	assert xingchiapi_session.load_refresh(account, 'other') == 'other'


def test_get_user_info_keeps_new_api_quota_scale():
	provider = ProviderConfig(name='anyrouter', domain='https://example.com')

	info = checkin.get_user_info(
		_FakeInfoClient({'success': True, 'data': {'quota': 500000, 'used_quota': 250000}}),
		{},
		'https://example.com/api/user/self',
		provider,
	)

	assert info['quota'] == 1.0
	assert info['used_quota'] == 0.5


async def test_agentrouter_relogin_succeeds_when_checked_in_but_before_snapshot_failed(monkeypatch):
	async def relogin(*args, **kwargs):
		return True, True, '签到成功，额度已到账'

	monkeypatch.setattr(checkin.agentrouter_oauth, 'relogin', relogin)
	account = AccountConfig(cookies={'a': 'b'}, api_user='1', provider='agentrouter', name='acc')
	provider = ProviderConfig(name='agentrouter', domain='https://agent.example', sign_in_path=None)

	_stub_user_info(monkeypatch, None, _snapshot(100.0))
	outcome, _, _ = await _run(account, provider)
	assert outcome == 'success'
