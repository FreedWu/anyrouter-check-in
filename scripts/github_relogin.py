"""方案 B 测试：用账号密码（+ TOTP）自动登录 GitHub，拿一个新的 user_session。

用法（凭据只放环境变量，不落盘）：
  GITHUB_USERNAME=xxx GITHUB_PASSWORD=xxx [GITHUB_TOTP_SECRET=BASE32] \
    .venv/Scripts/python.exe scripts/github_relogin.py

可选：
  GITHUB_EMAIL_CODE=123456   设备验证的邮箱验证码（没有 TOTP 时用）
  GITHUB_HEADFUL=1           有头模式，方便看验证码/滑块
  GITHUB_PROFILE_DIR=...     持久化浏览器 profile，默认 .browser_profiles/github

成功后会写 secrets/github_session_<username>.txt（一行 Cookie 头），只打印 cookie 名/长度/哈希。
"""

import asyncio
import base64
import hashlib
import hmac
import os
import struct
import sys
import time

from cloakbrowser import launch_persistent_context_async

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(encoding='utf-8')

UA_WAIT_MS = 3000
MAX_ROUNDS = 15


def totp(secret: str) -> str:
	key = base64.b32decode(secret.upper().replace(' ', '').replace('-', ''))
	counter = int(time.time()) // 30
	digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
	offset = digest[-1] & 0x0F
	code = (struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
	return f'{code:06d}'


def mask_cookies(cookies: list[dict]) -> str:
	return ', '.join(
		f"{c['name']}(len={len(c['value'])},sha={hashlib.sha256(c['value'].encode()).hexdigest()[:8]})"
		for c in sorted(cookies, key=lambda x: x['name'])
	)


def build_header(cookies: list[dict]) -> str:
	picked: dict[str, tuple[str, str]] = {}
	for c in cookies:
		name, value, domain = c['name'], c.get('value'), c['domain']
		if not name or not value:
			continue
		# 同名优先 host-only（__Host- 只能是 host-only），否则保留父域
		if name not in picked or (not domain.startswith('.') and picked[name][1].startswith('.')):
			picked[name] = (value, domain)
	return '; '.join(f'{k}={v}' for k, (v, _) in picked.items())


async def fill(page, selector: str, value: str) -> bool:
	loc = page.locator(selector)
	if await loc.count():
		await loc.first.fill(value)
		return True
	return False


async def submit(page) -> None:
	for selector in ['input[type="submit"][name="commit"]', 'button[type="submit"]', 'input[type="submit"]']:
		loc = page.locator(selector)
		if await loc.count():
			await loc.first.click()
			return
	await page.keyboard.press('Enter')


def load_totp_secret(username: str) -> str:
	"""从 secrets/totp_secret.txt 的 issuer:name:base32 行里找对应用户。"""
	try:
		lines = [line.strip() for line in open('secrets/totp_secret.txt', encoding='utf-8') if line.strip()]
	except OSError:
		return ''
	for line in lines:
		if username.lower() in line.lower():
			return line.split(':')[-1].strip()
	return lines[0].split(':')[-1].strip() if lines else ''


async def main() -> int:
	username = os.getenv('GITHUB_USERNAME', '').strip()
	password = os.getenv('GITHUB_PASSWORD', '')
	if not password:
		# 密码里有引号/特殊字符时，用文件避免 shell 转义
		try:
			password = open('secrets/github_password.txt', encoding='utf-8').read().strip('\r\n')
		except OSError:
			pass
	totp_secret = os.getenv('GITHUB_TOTP_SECRET', '').strip() or load_totp_secret(username)
	email_code = os.getenv('GITHUB_EMAIL_CODE', '').strip()
	headful = os.getenv('GITHUB_HEADFUL') == '1'
	profile_dir = os.getenv('GITHUB_PROFILE_DIR', '.browser_profiles/github')
	if not username or not password:
		print('需要 GITHUB_USERNAME 和 GITHUB_PASSWORD 环境变量')
		return 2

	os.makedirs(profile_dir, exist_ok=True)
	context = await launch_persistent_context_async(
		profile_dir,
		headless=not headful,
		humanize=True,
		human_preset='careful',
		viewport={'width': 1920, 'height': 1080},
	)
	page = context.pages[0] if context.pages else await context.new_page()
	try:
		await page.goto('https://github.com/login', wait_until='domcontentloaded', timeout=60_000)
		await page.wait_for_timeout(UA_WAIT_MS)
		print('login page:', page.url)

		if '/login' in page.url:
			ok_user = await fill(page, '#login_field', username)
			ok_pass = await fill(page, '#password', password)
			print(f'login form filled: user={ok_user} password={ok_pass} password_len={len(password)}')
			if not (ok_user and ok_pass):
				print('FAIL: 登录表单没找到（页面结构变了？）')
				await page.screenshot(path='secrets/github_login_fail.png')
				return 8
			await submit(page)
			await page.wait_for_load_state('domcontentloaded')
			await page.wait_for_timeout(UA_WAIT_MS)

		otp_attempts = 0
		for _ in range(MAX_ROUNDS):
			url = page.url
			text = await page.locator('body').inner_text()
			low = text.lower()
			if 'captcha' in low or await page.locator('#captcha').count():
				print('FAIL: 出现验证码，需要人工处理（可设 GITHUB_HEADFUL=1）')
				return 3
			if 'incorrect username or password' in low:
				print('FAIL: 账号或密码错误')
				await page.screenshot(path='secrets/github_login_fail.png')
				return 4
			otp = page.locator('#app_totp, input[name="otp"], input[autocomplete="one-time-code"]')
			if await otp.count():
				# 只试一次，避免连续错误触发风控
				if otp_attempts:
					snippet = ' '.join(text.split())[:220]
					print(f'FAIL: 验证码没通过（页面：{snippet}）')
					return 7
				is_totp = any(k in low for k in ['authentication app', 'authenticator', 'browser extension', 'two-factor authentication'])
				is_email = ('sent to' in low or 'email address' in low) and not is_totp
				code = email_code if is_email else (totp(totp_secret) if totp_secret else '')
				if not code:
					snippet = ' '.join(text.split())[:220]
					print(f'FAIL: 需要{"邮箱" if is_email else ""}验证码（页面：{snippet}）')
					return 5
				print('submitting', 'email code' if is_email else 'TOTP code')
				await otp.first.fill(code)
				otp_attempts += 1
				await submit(page)
				await page.wait_for_load_state('domcontentloaded')
				await page.wait_for_timeout(5000)
				continue
			if '/login' not in url:
				break
			await page.wait_for_timeout(UA_WAIT_MS)

		if '/login' in page.url:
			print(f'FAIL: 仍停在登录页 {page.url}')
			return 6

		cookies = await context.cookies('https://github.com')
		header = build_header(cookies)
		out = os.path.join('secrets', f'github_session_{username}.txt')
		os.makedirs('secrets', exist_ok=True)
		open(out, 'w', encoding='utf-8').write(header)
		print('SUCCESS: 已登录，cookie 头写入', out)
		print('cookies:', mask_cookies(cookies))

		await page.goto('https://github.com/settings/sessions', wait_until='domcontentloaded', timeout=60_000)
		await page.wait_for_timeout(2000)
		import re

		labels = re.findall(r'aria-label="View details of session from ([^"]+)"', await page.content())
		print('sessions:', labels)
		return 0
	finally:
		await context.close()


if __name__ == '__main__':
	sys.exit(asyncio.run(main()))
