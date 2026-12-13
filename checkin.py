#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import base64
import hashlib
import json
import os
import sys
import time
from datetime import datetime
from urllib.parse import urlparse

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, 'reconfigure'):
	sys.stderr.reconfigure(line_buffering=True)

import httpx
from cloakbrowser import launch_async
from dotenv import load_dotenv

from utils import agentrouter_oauth, xingchiapi_session
from utils.anyrouter_session import load_refresh_state, save_refresh_state
from utils.browser import (
	BrowserLoginResult,
	has_session_cookie,
	is_logged_in,
	launch_login_context,
	load_browser_login_settings,
	login_with_email_form,
	navigate_login_page,
	prepare_browser_page,
	save_login_screenshot,
	take_pending_screenshots,
	verify_browser_login,
	wait_for_waf_ready,
)
from utils.checkin_record import load_today, record
from utils.config import AccountConfig, AppConfig, load_accounts_config
from utils.debug import debug_print, is_debug_enabled
from utils.notify import notify
from utils.proxy import get_playwright_proxy, get_proxy_server

load_dotenv()

BALANCE_HASH_FILE = 'balance_hash.txt'


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	simple_balances = (
		{k: {'quota': v.get('quota'), 'used': v.get('used')} for k, v in balances.items()} if balances else {}
	)
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


def parse_cookies(cookies_data):
	"""解析 cookies 数据"""
	if isinstance(cookies_data, dict):
		return cookies_data

	if isinstance(cookies_data, str):
		cookies_dict = {}
		for cookie in cookies_data.split(';'):
			if '=' in cookie:
				key, value = cookie.strip().split('=', 1)
				cookies_dict[key] = value
		return cookies_dict
	return {}


def bearer_token(cookies: dict) -> str | None:
	"""anyrouter 新版用 JWT：凭据放在 cookies.session 里时按 Bearer 头发。"""
	value = str(cookies.get('session') or '')
	if value.startswith('Bearer '):
		return value[7:].strip()
	if value.startswith('eyJ') and value.count('.') == 2:
		return value
	return None


def refresh_anyrouter_token(client, account, configured: str, domain: str, headers: dict) -> str | None:
	"""new_api_refresh 换 15 分钟的 access_token；refresh token 单次使用且轮换，换完立刻存。"""
	if not configured:
		return None
	state = load_refresh_state(account, configured)
	host = urlparse(domain).hostname or domain
	client.cookies.set('new_api_refresh', state['refresh'], domain=host)
	client.cookies.set('new_api_has_session', state['has_session'], domain=host)
	req_headers = dict(headers)
	if state['sid']:
		req_headers['X-Auth-Session'] = state['sid']
	try:
		response = client.post(f'{domain}/api/user/auth/refresh', headers=req_headers, timeout=30)
	except Exception as e:
		print(f'[WARN] {account.name}: anyrouter refresh failed - {str(e)[:60]}')
		return None
	if response.status_code != 200:
		print(f'[WARN] {account.name}: anyrouter refresh HTTP {response.status_code}')
		return None
	try:
		data = response.json().get('data') or {}
	except ValueError:
		return None
	rotated = {'refresh': state['refresh'], 'has_session': state['has_session']}
	for raw in response.headers.get_list('set-cookie'):
		name, _, rest = raw.partition('=')
		name = name.strip()
		if name in ('new_api_refresh', 'new_api_has_session'):
			value = rest.split(';', 1)[0]
			if value:
				rotated[name.removeprefix('new_api_')] = value
	sid = str((data.get('session') or {}).get('sid') or state['sid'])
	save_refresh_state(
		account,
		configured,
		refresh=rotated['refresh'],
		has_session=rotated['has_session'],
		sid=sid,
	)
	return data.get('access_token')


def token_expiring(token: str, margin: int = 300) -> bool:
	"""JWT exp 已到或即将到期；解析不了就当作有效，交给服务端判断。"""
	try:
		payload = token.split('.')[1]
		payload += '=' * (-len(payload) % 4)
		exp = json.loads(base64.urlsafe_b64decode(payload)).get('exp')
		return bool(exp) and exp <= time.time() + margin
	except Exception:
		return False


def refresh_xingchiapi_token(
	client, account, configured_refresh: str, provider_config, access_token: str | None = None
) -> str | None:
	"""sub2api：用 refresh token 换 access token，refresh token 每次轮换并立刻存。"""
	if not configured_refresh or not provider_config.refresh_path:
		return None
	refresh = xingchiapi_session.load_refresh(account, configured_refresh)
	headers = {'Content-Type': 'application/json'}
	if access_token:
		headers['Authorization'] = f'Bearer {access_token}'
	try:
		response = client.post(
			f'{provider_config.domain}{provider_config.refresh_path}',
			json={'refresh_token': refresh},
			headers=headers,
			timeout=30,
		)
	except Exception as e:
		print(f'[WARN] {account.name or account.api_user}: 星驰 token refresh failed - {str(e)[:60]}')
		return None
	if response.status_code != 200:
		print(f'[WARN] {account.name or account.api_user}: 星驰 token refresh HTTP {response.status_code}')
		return None
	try:
		data = response.json().get('data') or {}
	except ValueError:
		return None
	if not data.get('access_token'):
		print(f'[WARN] {account.name or account.api_user}: 星驰 token refresh 未返回 access_token')
		return None
	xingchiapi_session.save_refresh(account, configured_refresh, data.get('refresh_token') or refresh)
	return data['access_token']


def checkin_disabled(client, domain: str, headers: dict) -> bool:
	"""anyrouter 升级后签到是站点级开关，关了就跳过，别报 404 失败。"""
	try:
		response = client.get(f'{domain}/api/status', headers=headers, timeout=20)
		return (response.json().get('data') or {}).get('checkin_enabled') is False
	except Exception:
		return False


def get_checkin_status(client, provider_config, headers: dict) -> dict | None:
	"""sub2api 状态接口：enabled / claimed_today 直接可用，省掉重复 POST。"""
	try:
		response = client.get(
			f'{provider_config.domain}{provider_config.checkin_status_path}', headers=headers, timeout=20
		)
		data = response.json().get('data')
		return data if isinstance(data, dict) else None
	except Exception:
		return None


WAF_COOKIE_ATTEMPTS = 3


async def get_waf_cookies_with_browser(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
):
	"""使用浏览器获取 WAF cookies；代理抖动会让单次尝试失败，故重试。"""
	for attempt in range(1, WAF_COOKIE_ATTEMPTS + 1):
		waf_cookies = await _fetch_waf_cookies_once(account_name, login_url, required_cookies, use_proxy=use_proxy)
		if waf_cookies:
			return waf_cookies
		if attempt < WAF_COOKIE_ATTEMPTS:
			print(f'[WARN] {account_name}: WAF cookie attempt {attempt} failed, retrying...')
			await asyncio.sleep(3)
	return None


async def _fetch_waf_cookies_once(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
):
	"""单次获取 WAF cookies 的尝试"""
	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')

	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy

	browser = None
	try:
		browser = await launch_async(**launch_kwargs)
		page = await browser.new_page()
		await prepare_browser_page(page)
		print(f'[PROCESSING] {account_name}: Access login page to get initial cookies...')

		await page.goto(login_url, wait_until='domcontentloaded')
		await wait_for_waf_ready(page)

		cookies = await page.context.cookies()

		waf_cookies = {}
		for cookie in cookies:
			cookie_name = cookie.get('name')
			cookie_value = cookie.get('value')
			if cookie_name in required_cookies and cookie_value is not None:
				waf_cookies[cookie_name] = cookie_value

		print(f'[INFO] {account_name}: Got {len(waf_cookies)} WAF cookies')

		missing_cookies = [c for c in required_cookies if c not in waf_cookies]

		if missing_cookies:
			print(f'[FAILED] {account_name}: Missing WAF cookies: {missing_cookies}')
			return None

		print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
		return waf_cookies

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred while getting WAF cookies: {e}')
		return None
	finally:
		if browser is not None:
			await browser.close()


async def login_with_credentials(
	account_name: str,
	provider_config,
	provider_name: str,
	email: str,
	password: str,
) -> BrowserLoginResult | None:
	"""使用邮箱密码通过浏览器登录，返回 cookies 与拦截到的 api user id。"""
	print(f'[PROCESSING] {account_name}: Logging in with email/password...')

	login_url = f'{provider_config.domain}{provider_config.login_path}'
	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	debug_print(
		f'[INFO] {account_name}: Browser profile={settings.profile_dir}, '
		f'persist={settings.persist_profile}, headless={settings.headless}, '
		f'humanize={settings.humanize}, timeout={timeout_ms}ms'
	)

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)
		await navigate_login_page(
			page,
			login_url,
			timeout_ms,
			provider=provider_name,
			account_name=account_name,
		)

		if not await is_logged_in(page):
			if await has_session_cookie(page):
				print(f'[WARN] {account_name}: Stale session cookie on login page, forcing email login')
			await save_login_screenshot(page, provider_name, account_name, 'before-email-login')
			await login_with_email_form(
				page,
				email,
				password,
				timeout_ms,
				provider=provider_name,
				account_name=account_name,
			)
		else:
			print(f'[INFO] {account_name}: Browser profile already logged in')

		console_url = f'{provider_config.domain}/console'
		user_profile = await verify_browser_login(page, console_url, timeout_ms)
		if not user_profile:
			cookies = await context.cookies()
			cookie_names = [c.get('name') for c in cookies if c.get('name')]
			print(f'[FAILED] {account_name}: Login failed - /api/user/self not verified')
			debug_print(f'[INFO] {account_name}: Current URL: {page.url}')
			debug_print(f'[INFO] {account_name}: Got cookies: {cookie_names}')
			await save_login_screenshot(page, provider_name, account_name, 'not-authenticated')
			await context.close()
			return None

		cookies = await context.cookies()
		all_cookies = {
			cookie.get('name'): cookie.get('value') for cookie in cookies if cookie.get('name') and cookie.get('value')
		}
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None

		success_msg = f'[SUCCESS] {account_name}: Login successful, got {len(all_cookies)} cookies'
		if is_debug_enabled() and api_user:
			success_msg += f', api_user={api_user}'
		print(success_msg)
		await context.close()
		return BrowserLoginResult(cookies=all_cookies, api_user=api_user)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'login-error')
		await context.close()
		return None


def get_user_info(client, headers, user_info_url: str, provider_config):
	"""获取用户信息；余额字段与单位由 provider 配置决定（new-api 是 quota/500000，sub2api 是 balance）"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)

		if response.status_code == 200:
			data = response.json()
			if data.get('success') or data.get('code') == 0:
				user_data = data.get('data', {})
				scale = provider_config.quota_scale
				quota = round(user_data.get(provider_config.quota_field, 0) / scale, 2)
				used_quota = 0
				display = f':money: Current balance: ${quota}'
				if provider_config.used_quota_field:
					used_quota = round(user_data.get(provider_config.used_quota_field, 0) / scale, 2)
					display += f', Used: ${used_quota}'
				return {
					'success': True,
					'quota': quota,
					'used_quota': used_quota,
					'display': display,
				}
		return {'success': False, 'error': f'Failed to get user info: HTTP {response.status_code}'}
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...'}


def balance_increased(before: dict | None, after: dict | None) -> bool | None:
	"""签到前后总额度（余额+已用）是否增加；快照无效时返回 None。

	奖励进余额，期间消耗只是余额挪到已用，所以看总额才能区分奖励和消费。
	"""
	if not (before and before.get('success') and after and after.get('success')):
		return None
	return (after['quota'] + after['used_quota']) > (before['quota'] + before['used_quota'])


async def prepare_cookies(account_name: str, provider_config, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	waf_cookies = {}

	if provider_config.needs_waf_cookies():
		login_url = f'{provider_config.domain}{provider_config.login_path}'
		waf_cookies = await get_waf_cookies_with_browser(
			account_name,
			login_url,
			provider_config.waf_cookie_names,
			use_proxy=provider_config.use_proxy,
		)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')

	return {**waf_cookies, **user_cookies}


def execute_check_in(client, account_name: str, provider_config, headers: dict) -> bool | None:
	"""执行签到请求；接口不存在（站点关签到）时返回 None，表示跳过而非失败。"""
	print(f'[NETWORK] {account_name}: Executing check-in')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	sign_in_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	response = client.post(sign_in_url, headers=checkin_headers, timeout=30)

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

	if response.status_code == 404 and 'Invalid URL' in response.text:
		# anyrouter 新版把签到做成站点开关，关掉时这个路由不存在
		print(f'[INFO] {account_name}: 站点未开启签到（接口不存在），跳过')
		return None

	try:
		result = response.json()
	except json.JSONDecodeError:
		result = None

	# 重复签到可能返回 4xx + reason（如 sub2api 的 CHECKIN_ALREADY_CLAIMED），所以不只看 200
	if isinstance(result, dict):
		if result.get('ret') == 1 or result.get('code') == 0 or result.get('success'):
			print(f'[SUCCESS] {account_name}: Check-in successful!')
			return True
		error_msg = result.get('msg', result.get('message', 'Unknown error'))
		error_text = f'{error_msg} {result.get("reason") or ""}'.lower()
		already_checked_keywords = [
			'已经签到',
			'已签到',
			'重复签到',
			'already checked',
			'already signed',
			'checkin_already_claimed',
		]
		if any(keyword in error_text for keyword in already_checked_keywords):
			# 站点提示已签到时，服务端日期边界可能和本地不一样；最终由余额是否变化判断
			print(f'[INFO] {account_name}: 站点提示今日已签到，等待余额确认')
			return True
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}: {error_msg}')
		return False

	if response.status_code == 200 and 'success' in response.text.lower():
		print(f'[SUCCESS] {account_name}: Check-in successful!')
		return True
	print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
	return False


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  签到前',
		f'     余额: ${detail["before_quota"]:.2f}  |  累计消耗: ${detail["before_used"]:.2f}',
		'  签到后',
		f'     余额: ${detail["after_quota"]:.2f}  |  累计消耗: ${detail["after_used"]:.2f}',
	]

	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		if not has_reward and has_usage:
			lines.append('  今日已签到（期间有使用）')

		if has_reward:
			lines.append(f'  签到获得: +${detail["check_in_reward"]:.2f}')

		if has_usage:
			lines.append(f'  期间消耗: ${detail["usage_increase"]:.2f}')

		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			lines.append(f'  余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  今日已签到，无变化'])

	return '\n'.join(lines)


async def check_in_account(account: AccountConfig, account_index: int, app_config: AppConfig):
	"""为单个账号执行签到操作；返回 success / pending（余额未确认增加）/ failed。"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return 'failed', None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	# 邮箱密码优先
	all_cookies = None
	resolved_api_user: str | None = None
	auth_method = None
	if account.has_login_credentials():
		print(f'[INFO] {account_name}: Attempting email/password login (priority)...')
		assert account.email is not None and account.password is not None
		login_result = await login_with_credentials(
			account_name,
			provider_config,
			account.provider,
			account.email,
			account.password,
		)
		if login_result:
			all_cookies = login_result.cookies
			resolved_api_user = login_result.api_user
			auth_method = 'email/password'
		else:
			print(f'[FAILED] {account_name}: Email/password login failed, will not use stale session cookies')
			return 'failed', None, None
	else:
		user_cookies = parse_cookies(account.cookies)
		if not user_cookies:
			print(f'[FAILED] {account_name}: Invalid configuration format')
			return 'failed', None, None
		all_cookies = await prepare_cookies(account_name, provider_config, user_cookies)
		auth_method = 'session cookies'

	if not all_cookies:
		return 'failed', None, None

	print(f'[AUTH] {account_name}: Using auth method -> {auth_method}')

	return await run_check_in_requests(
		all_cookies,
		account,
		account_name,
		provider_config,
		api_user_override=resolved_api_user,
		use_proxy=provider_config.use_proxy,
	)


async def run_check_in_requests(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config,
	*,
	api_user_override: str | None = None,
	use_proxy: bool = False,
) -> tuple[str, dict | None, dict | None]:
	"""执行 HTTP 签到请求（同步，避免在 async 上下文中使用阻塞 httpx）。"""
	bearer = bearer_token(all_cookies) if provider_config.session_cookie_as_bearer else None
	if bearer:
		all_cookies = {name: value for name, value in all_cookies.items() if name != 'session'}
	configured_refresh = str(all_cookies.get('new_api_refresh') or '')
	if configured_refresh:
		# 轮换后的 refresh 由 state 单独设置；配置里的旧值若留在 jar 里会重复发送，服务端取到旧的返回 401
		all_cookies = {k: v for k, v in all_cookies.items() if k not in ('new_api_refresh', 'new_api_has_session')}
	xingchiapi_refresh = str(all_cookies.get('refresh_token') or '')
	if xingchiapi_refresh:
		all_cookies = {k: v for k, v in all_cookies.items() if k != 'refresh_token'}
	try:
		client_kwargs: dict = {'http2': True, 'timeout': 30.0}
		proxy_url = get_proxy_server(use_proxy=use_proxy)
		if proxy_url:
			client_kwargs['proxy'] = proxy_url
			if is_debug_enabled():
				print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
			else:
				print(f'[INFO] {account_name}: HTTP client proxy enabled')
		elif use_proxy:
			print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')

		with httpx.Client(**client_kwargs) as client:
			client.cookies.update(all_cookies)

			headers = {
				'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
				'Accept': 'application/json, text/plain, */*',
				'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
				'Accept-Encoding': 'gzip, deflate, br, zstd',
				'Referer': provider_config.domain,
				'Origin': provider_config.domain,
				'Connection': 'keep-alive',
				'Sec-Fetch-Dest': 'empty',
				'Sec-Fetch-Mode': 'cors',
				'Sec-Fetch-Site': 'same-origin',
			}

			# anyrouter 新版：用 new_api_refresh 换 access_token（token 只有 15 分钟）
			refreshed = refresh_anyrouter_token(client, account, configured_refresh, provider_config.domain, headers)
			if refreshed:
				bearer = refreshed
			# 星驰（sub2api）：access token 只有 24h，过期前用 refresh token 换新的
			if provider_config.refresh_path and xingchiapi_refresh and (not bearer or token_expiring(bearer)):
				refreshed = refresh_xingchiapi_token(client, account, xingchiapi_refresh, provider_config, bearer)
				if refreshed:
					bearer = refreshed
			if bearer:
				headers['Authorization'] = f'Bearer {bearer}'

			api_user = api_user_override or account.api_user
			if api_user:
				headers[provider_config.api_user_key] = api_user

			user_info_url = f'{provider_config.domain}{provider_config.user_info_path}'
			user_info_before = get_user_info(client, headers, user_info_url, provider_config)
			if user_info_before and user_info_before.get('success'):
				print(user_info_before['display'])
			elif user_info_before:
				print(user_info_before.get('error', 'Unknown error'))

			if provider_config.needs_manual_check_in():
				result = None
				status = (
					get_checkin_status(client, provider_config, headers)
					if provider_config.checkin_status_path
					else None
				)
				if status is not None:
					if status.get('enabled') is False:
						print(f'[INFO] {account_name}: 站点未开启签到，跳过 check-in')
					elif status.get('claimed_today') is True:
						print(f'[INFO] {account_name}: 今日已签到，跳过 check-in')
						user_info_after = get_user_info(client, headers, user_info_url, provider_config)
						return 'success', user_info_before, user_info_after
					else:
						result = execute_check_in(client, account_name, provider_config, headers)
				elif checkin_disabled(client, provider_config.domain, headers):
					print(f'[INFO] {account_name}: 站点未开启签到，跳过 check-in')
				else:
					result = execute_check_in(client, account_name, provider_config, headers)
				user_info_after = get_user_info(client, headers, user_info_url, provider_config)
				if result is None:
					return 'success', user_info_before, user_info_after
				# 接口说成功不等于到账：余额真增加才算成功并记录
				if balance_increased(user_info_before, user_info_after) is True:
					return 'success', user_info_before, user_info_after
				if result is False:
					return 'failed', user_info_before, user_info_after
				print(f'[PENDING] {account_name}: 签到接口返回成功但余额未增加，不记录，下次运行重试')
				return 'pending', user_info_before, user_info_after

			# agentrouter 没有签到接口，额度只在登录鉴权回调里发放
			if account.provider == 'agentrouter':
				ok, checked_in, message = await agentrouter_oauth.relogin(
					client, account, provider_config.domain, use_proxy=use_proxy
				)
				print(f'[{"SUCCESS" if ok else "FAILED"}] {account_name}: {message}')
				user_info_after = get_user_info(client, headers, user_info_url, provider_config)
				if balance_increased(user_info_before, user_info_after) is True:
					return 'success', user_info_before, user_info_after
				if not ok:
					return 'failed', user_info_before, user_info_after
				# 配置里的旧 session 失效时拿不到签到前余额，无法比对；checked_in 表示今日已签到
				if checked_in:
					return 'success', user_info_before, user_info_after
				print(f'[PENDING] {account_name}: 登录成功但今日未签到，不记录，下次运行重试')
				return 'pending', user_info_before, user_info_after

			user_info_after = get_user_info(client, headers, user_info_url, provider_config)
			if user_info_after and user_info_after.get('success'):
				if balance_increased(user_info_before, user_info_after) is True:
					print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
					return 'success', user_info_before, user_info_after
				print(f'[PENDING] {account_name}: 自动签到未带来余额变化，不记录，下次运行重试')
				return 'pending', user_info_before, user_info_after
			error = user_info_after.get('error', 'Unknown error') if user_info_after else 'Unknown error'
			print(f'[FAILED] {account_name}: Auto check-in failed - {error}')
			return 'failed', user_info_before, user_info_after

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return 'failed', None, None


async def main():
	"""主函数"""
	if is_debug_enabled():
		print('[INFO] DEBUG_MODE enabled')
		proxy_server = os.getenv('CHECKIN_PROXY_URL', '').strip()
		if proxy_server:
			print(f'[INFO] Proxy endpoint available: {proxy_server} (enabled per provider use_proxy)')
		else:
			print('[INFO] CHECKIN_PROXY_URL not set; providers with use_proxy=true will run without proxy')
	else:
		print('[INFO] Debug mode disabled (set DEBUG_MODE=true to enable screenshots and verbose logs)')

	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')
	if is_debug_enabled():
		for provider_name, provider in sorted(app_config.providers.items()):
			print(f'[INFO] Provider "{provider_name}": use_proxy={provider.use_proxy}')

	accounts = load_accounts_config()
	if not accounts:
		error_msg = '[FAILED] Unable to load account configuration, program exits'
		print(error_msg)
		notify.push_message('AnyRouter Check-in Alert', error_msg, msg_type='text')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	pending_count = 0
	failure_count = 0
	total_count = len(accounts)
	notification_content = []
	current_balances = {}
	account_check_in_details = {}
	need_notify = False
	balance_changed = False
	ran_any = False
	skipped_count = 0
	skip_lines = []

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		try:
			recorded = load_today(account)
			if recorded:
				account_name = account.get_display_name(i)
				print(f'[INFO] {account_name}: 今日已签到（{recorded.get("at", "")}），跳过')
				success_count += 1
				skipped_count += 1
				if recorded.get('quota') is not None:
					current_balances[account_key] = {'quota': recorded['quota'], 'used': recorded.get('used') or 0}
					skip_lines.append(
						f'[SKIP] {account_name}: 今日已签到（{recorded.get("at", "")}），'
						f'余额 ${recorded["quota"]:.2f}  |  累计消耗 ${recorded.get("used") or 0:.2f}'
					)
				else:
					skip_lines.append(f'[SKIP] {account_name}: 今日已签到（{recorded.get("at", "")}）')
				continue

			ran_any = True
			outcome, user_info_before, user_info_after = await check_in_account(account, i, app_config)
			if outcome == 'success':
				success_count += 1
				record(
					account,
					quota=user_info_after['quota'] if user_info_after and user_info_after.get('success') else None,
					used=user_info_after['used_quota'] if user_info_after and user_info_after.get('success') else None,
				)
			elif outcome == 'pending':
				pending_count += 1
			else:
				failure_count += 1

			should_notify_this_account = False

			if outcome == 'failed':
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')
			elif outcome == 'pending':
				should_notify_this_account = True

			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					total_before = before_quota + before_used
					total_after = after_quota + after_used

					check_in_reward = total_after - total_before
					usage_increase = after_used - before_used
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,
						'usage_increase': usage_increase,
						'balance_change': balance_change,
						'success': outcome == 'success',
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[PENDING]' if outcome == 'pending' else '[FAIL]'
				account_result = f'{status} {account_name}'
				if outcome == 'pending':
					account_result += '\n余额未增加，下次重试'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			failure_count += 1
			need_notify = True
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')

	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	# 有账号实际执行了签到（不是整天跳过）就发通知，即使余额没变
	if ran_any:
		need_notify = True
		print('[NOTIFY] Check-in executed, will send notification')

	if balance_changed or ran_any:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']
				account_result = format_check_in_notification(detail)
				if not any(account_name in item for item in notification_content):
					notification_content.append(account_result)

	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	# 跳过的账号也列出来，避免通知里只出现当天实际跑的少数账号
	if skip_lines:
		notification_content.append('\n'.join(skip_lines))

	if need_notify and notification_content:
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {failure_count}/{total_count}',
		]
		if skipped_count:
			summary.insert(2, f'[SKIP] Already checked in today: {skipped_count}')
		if pending_count:
			summary.insert(2, f'[PENDING] Pending: {pending_count}/{total_count}')

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in successful!')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		elif pending_count and not failure_count:
			summary.append('[INFO] None confirmed yet, will retry next run')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])
		screenshot_paths = take_pending_screenshots() if is_debug_enabled() else []
		if screenshot_paths:
			github_run_id = os.getenv('GITHUB_RUN_ID', '').strip()
			github_repo = os.getenv('GITHUB_REPOSITORY', '').strip()
			screenshot_hint = f'[SCREENSHOT] {len(screenshot_paths)} debug screenshot(s) saved'
			if github_run_id and github_repo:
				run_url = f'https://github.com/{github_repo}/actions/runs/{github_run_id}'
				screenshot_hint += f'. Download artifact `checkin-screenshots-{github_run_id}` from: {run_url}'
			else:
				screenshot_hint += ' to `checkin_screenshots/`'
			notify_content += f'\n\n{screenshot_hint}'

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	# pending 只是还没到账，不算任务失败
	sys.exit(0 if success_count > 0 or (failure_count == 0 and pending_count > 0) else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
