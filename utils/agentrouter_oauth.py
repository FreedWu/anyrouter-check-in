"""AgentRouter 没有签到接口：额度只在登录鉴权回调中发放（官方 FAQ：需退出后重新登录才到账）。

所以用账号绑定的第三方 OAuth 会话走一次静默重登录，回调返回 checked_in 即代表发奖。
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from cloakbrowser import launch_async

from utils.browser import prepare_browser_page
from utils.proxy import get_playwright_proxy

GITHUB_AUTHORIZE = 'https://github.com/login/oauth/authorize'
LINUXDO_AUTHORIZE = 'https://connect.linux.do/oauth2/authorize'
LINUXDO_CALLBACK_PATH = '/oauth/linuxdo'
LINUXDO_SESSION_FILE = 'linuxdo_sessions.json'
GITHUB_SESSION_FILE = 'github_sessions.json'
CF_WAIT_ROUNDS = 20
CF_WAIT_MS = 2000
GOTO_ATTEMPTS = 3
RATE_LIMIT_ATTEMPTS = 4
RATE_LIMIT_BACKOFF_SECONDS = 10


def extract_code(location: str | None) -> str | None:
	"""从 302 Location 中取授权码；跳回登录页说明第三方会话已失效。"""
	if not location or 'code=' not in location:
		return None
	if location.startswith('https://github.com/login'):
		return None
	codes = parse_qs(urlparse(location).query).get('code')
	return codes[0] if codes else None


def _authorize(client: httpx.Client, url: str, params: dict, cookies: dict, label: str) -> str:
	# 第三方会话 cookie 按域名放进 jar，不会发给 AgentRouter
	domain = urlparse(url).hostname
	for name, value in cookies.items():
		client.cookies.set(name, value, domain=domain)
	response = client.get(url, params=params)
	code = extract_code(response.headers.get('location'))
	if not code:
		raise RuntimeError(f'{label} 未返回授权码（HTTP {response.status_code}），会话可能已失效')
	return code


def parse_cookie_string(cookie_str: str) -> dict[str, str]:
	"""解析从浏览器复制的 "name1=value1; name2=value2"，值保持 URL 编码原样。"""
	pairs: dict[str, str] = {}
	for part in cookie_str.split(';'):
		name, sep, value = part.strip().partition('=')
		if sep and name:
			pairs[name] = value
	return pairs


def _session_file() -> Path:
	return Path(os.getenv('CHECKIN_STATE_DIR', '.')).resolve() / LINUXDO_SESSION_FILE


def _github_session_file() -> Path:
	return Path(os.getenv('CHECKIN_STATE_DIR', '.')).resolve() / GITHUB_SESSION_FILE


def _github_source(account) -> str:
	"""配置里手填的值；改了它就丢弃缓存的会话。"""
	return str(getattr(account, 'github_cookies', None) or getattr(account, 'github_session', None) or '')


def _account_key(account) -> str:
	return str(account.api_user or account.name or 'default')


def load_linuxdo_session(account) -> str | None:
	"""读取上次运行刷新后的 linux.do cookie；配置里的 cookie 改过则忽略旧记录。"""
	try:
		data = json.loads(_session_file().read_text(encoding='utf-8'))
	except (OSError, ValueError):
		return None
	entry = data.get(_account_key(account)) if isinstance(data, dict) else None
	if not isinstance(entry, dict) or entry.get('source') != account.linuxdo_session:
		return None
	value = entry.get('session')
	return value if isinstance(value, str) and value else None


def save_linuxdo_session(account, cookie_str: str) -> None:
	"""linux.do 每次授权都会轮换 _t，把浏览器里的新 cookie 存下来给下次用。"""
	path = _session_file()
	try:
		data = json.loads(path.read_text(encoding='utf-8'))
	except (OSError, ValueError):
		data = {}
	if not isinstance(data, dict):
		data = {}
	data[_account_key(account)] = {'source': account.linuxdo_session, 'session': cookie_str}
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')
	print(f'[INFO] {account.name or _account_key(account)}: LinuxDO 会话已刷新并保存到 {path.name}')


def load_github_session(account) -> str | None:
	"""读取上次刷新后的完整 GitHub cookie 头；配置里的值改过则忽略旧记录。"""
	try:
		data = json.loads(_github_session_file().read_text(encoding='utf-8'))
	except (OSError, ValueError):
		return None
	entry = data.get(_account_key(account)) if isinstance(data, dict) else None
	if not isinstance(entry, dict) or entry.get('source') != _github_source(account):
		return None
	value = entry.get('session')
	return value if isinstance(value, str) and value else None


def save_github_session(account, cookie_header: str) -> None:
	"""GitHub 只认完整 cookie（缺 _device_id / __Host-* 就不算活跃），把刷新后的整串存下来。"""
	path = _github_session_file()
	try:
		data = json.loads(path.read_text(encoding='utf-8'))
	except (OSError, ValueError):
		data = {}
	if not isinstance(data, dict):
		data = {}
	data[_account_key(account)] = {'source': _github_source(account), 'session': cookie_header}
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')


def _github_cookie_header(client: httpx.Client) -> str:
	"""把 jar 里 github.com 的 cookie 拼回 "name=value; ..."。"""
	picked: dict[str, str] = {}
	for cookie in client.cookies.jar:
		if cookie.name and cookie.value and cookie.domain and 'github.com' in cookie.domain:
			picked[cookie.name] = cookie.value
	return '; '.join(f'{name}={value}' for name, value in picked.items())


def _cookies_to_string(cookies: list[dict]) -> str:
	"""把浏览器里 linux.do 域下的 cookie 拼回 "name=value; ..."，同名优先父域。"""
	picked: dict[str, str] = {}
	domains: dict[str, str] = {}
	for cookie in cookies:
		name = cookie.get('name')
		value = cookie.get('value')
		domain = str(cookie.get('domain', ''))
		if not name or not value or not domain.endswith('linux.do'):
			continue
		if name not in picked or (domain.startswith('.') and not domains[name].startswith('.')):
			picked[name] = value
			domains[name] = domain
	return '; '.join(f'{name}={value}' for name, value in picked.items())


async def _goto_with_retry(page, url: str) -> None:
	for attempt in range(GOTO_ATTEMPTS):
		try:
			await page.goto(url, wait_until='domcontentloaded', timeout=60_000)
			return
		except Exception:
			if attempt == GOTO_ATTEMPTS - 1:
				raise
			await page.wait_for_timeout(3000)


async def _wait_out_challenge(page) -> None:
	"""Cloudflare 挑战页标题是「请稍候…」，等它自己跳走。"""
	for _ in range(CF_WAIT_ROUNDS):
		try:
			title = await page.title()
		except Exception:
			title = ''
		if title and '请稍候' not in title and 'Just a moment' not in title:
			return
		await page.wait_for_timeout(CF_WAIT_MS)


async def _authorize_linuxdo(params: dict, session: str, *, use_proxy: bool) -> tuple[str, str]:
	"""connect.linux.do 有 Cloudflare 挑战，httpx 一律 403，只能让浏览器过挑战拿 code。

	返回 (授权码, 浏览器里刷新后的 linux.do cookie)。
	"""
	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy

	cookies = parse_cookie_string(session)
	if not cookies:
		raise RuntimeError('linuxdo_session 不是合法的 cookie 字符串（应形如 "_t=...; _forum_session=..."）')

	browser = await launch_async(**launch_kwargs)
	captured: list[str] = []

	async def capture(route) -> None:
		code = extract_code(route.request.url)
		if code:
			captured.append(code)
			await route.abort()
		else:
			await route.continue_()

	try:
		context = await browser.new_context()
		# 统一种到父域 .linux.do：connect.linux.do 的 sso_provider 会跳回 linux.do 读会话
		await context.add_cookies(
			[
				{'name': name, 'value': value, 'domain': '.linux.do', 'path': '/', 'secure': True, 'httpOnly': True}
				for name, value in cookies.items()
			]
		)
		page = await context.new_page()
		await page.route(f'**{LINUXDO_CALLBACK_PATH}**', capture)
		await prepare_browser_page(page)
		# 先在 linux.do 过掉 Cloudflare 拿 cf_clearance，否则直接开 connect.linux.do 会被 ERR_CONNECTION_CLOSED
		await _goto_with_retry(page, 'https://linux.do/')
		await _wait_out_challenge(page)
		await _goto_with_retry(page, f'{LINUXDO_AUTHORIZE}?{urlencode(params)}')

		approved = False
		for _ in range(CF_WAIT_ROUNDS):
			if captured:
				return captured[0], _cookies_to_string(await context.cookies())
			# 首次授权要点头「允许」，之后会话记住了授权就直接跳回调
			if not approved:
				approve = page.locator('a[href*="/oauth2/approve/"]')
				if await approve.count():
					await approve.first.click()
					approved = True
			await page.wait_for_timeout(CF_WAIT_MS)
			if page.url.startswith('https://linux.do/login'):
				raise RuntimeError('LinuxDO 会话已失效（被跳回登录页），请重新取 _t')
		if captured:
			return captured[0], _cookies_to_string(await context.cookies())
		raise RuntimeError(f'LinuxDO 未返回授权码（最终停在 {page.url[:60]}）')
	finally:
		await browser.close()


async def relogin(
	client: httpx.Client, account, domain: str, *, use_proxy: bool = False
) -> tuple[bool, bool, str]:
	"""静默重登录一次，触发服务端发放当日额度；返回 (登录成功, 今日已签到, 说明)。"""
	github_header = None
	if getattr(account, 'github_session', None) or getattr(account, 'github_cookies', None):
		provider = 'github'
		linuxdo_session = None
		github_header = (
			load_github_session(account)
			or getattr(account, 'github_cookies', None)
			or f'user_session={account.github_session}; logged_in=yes'
		)
	else:
		linuxdo_session = load_linuxdo_session(account) or account.linuxdo_session
		if not linuxdo_session:
			return False, False, '未配置 github_session / github_cookies 或 linuxdo_session，无法触发 AgentRouter 发奖'
		provider = 'linuxdo'

	# 带上旧 session 取 state 会被服务端判为「state is empty or not same」，OAuth 交换必须用干净会话
	saved = list(client.cookies.jar)
	client.cookies.clear()
	try:
		body = await _exchange(
			client, account, domain, provider, linuxdo_session, github_header=github_header, use_proxy=use_proxy
		)
	finally:
		fresh = list(client.cookies.jar)
		fresh_names = {cookie.name for cookie in fresh}
		client.cookies.clear()
		for cookie in saved:
			# 旧 session 和回调新签发的同名 cookie 会一起发出去，服务端取到旧值就 401
			if cookie.name == 'session' and cookie.name in fresh_names:
				continue
			client.cookies.jar.set_cookie(cookie)
		for cookie in fresh:
			client.cookies.jar.set_cookie(cookie)

	if not body.get('success'):
		return False, False, body.get('message', 'OAuth 回调登录失败')

	checked_in = bool((body.get('data') or {}).get('checked_in'))
	return True, checked_in, '签到成功，额度已到账' if checked_in else '登录成功，今日已签到'


async def _exchange(
	client: httpx.Client,
	account,
	domain: str,
	provider: str,
	linuxdo_session: str | None,
	*,
	github_header: str | None = None,
	use_proxy: bool,
) -> dict:
	# client_id 由平台自己发布，不写死
	status = _get_json(client, f'{domain}/api/status').get('data') or {}
	state = _get_json(client, f'{domain}/api/oauth/state', params={'mode': 'login'})['data']

	if provider == 'github':
		cookies = parse_cookie_string(github_header or f'user_session={account.github_session}; logged_in=yes')
		code = _authorize(
			client,
			GITHUB_AUTHORIZE,
			{'client_id': status['github_client_id'], 'state': state, 'scope': 'user:email'},
			cookies,
			'GitHub',
		)
		# 完整 cookie 才会刷新 GitHub 的活跃计时；把响应里新种的 cookie 存回去
		refreshed = _github_cookie_header(client)
		if refreshed:
			save_github_session(account, refreshed)
	else:
		code, refreshed = await _authorize_linuxdo(
			{'response_type': 'code', 'client_id': status['linuxdo_client_id'], 'state': state},
			linuxdo_session or '',
			use_proxy=use_proxy,
		)
		if refreshed:
			save_linuxdo_session(account, refreshed)

	return _get_json(client, f'{domain}/api/oauth/{provider}', params={'code': code, 'state': state, 'mode': 'login'})


def _get_json(client: httpx.Client, url: str, *, params: dict | None = None) -> dict:
	"""取 JSON；429 是 AgentRouter 的限流，退避重试几次。"""
	for attempt in range(RATE_LIMIT_ATTEMPTS):
		response = client.get(url, params=params)
		if response.status_code != 429:
			response.raise_for_status()
			return response.json()
		if attempt == RATE_LIMIT_ATTEMPTS - 1:
			raise RuntimeError(f'AgentRouter 限流（429），稍后重试：{url}')
		time.sleep(RATE_LIMIT_BACKOFF_SECONDS * (attempt + 1))
	return {}
