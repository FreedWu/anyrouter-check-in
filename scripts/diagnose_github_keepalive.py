"""方案 A 测试：完整浏览器 Cookie 头能不能刷新 GitHub 会话的活跃时间。

用法：
  1. 浏览器打开 github.com，F12 → Network → 任意 github.com 请求 → Request Headers
     → 复制整行 `Cookie: ...` 的值（不含 "Cookie: " 前缀）。
  2. 存到 secrets/github_cookie_header.txt（一行），或设 GITHUB_COOKIE_HEADER。
  3. .venv/Scripts/python.exe scripts/diagnose_github_keepalive.py

只打印 cookie 名/长度/哈希和会话的 last accessed 日期，不打印 cookie 值。
"""

import hashlib
import os
import re
import sys
import time

import httpx

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(encoding='utf-8')

HEADER_FILE = 'secrets/github_cookie_header.txt'
SESSIONS_URL = 'https://github.com/settings/sessions'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36'
ARIA_RE = re.compile(r'aria-label="View details of session from ([^"]+)"')


def load_header() -> str | None:
	value = os.getenv('GITHUB_COOKIE_HEADER', '').strip()
	if value:
		return value
	if os.path.exists(HEADER_FILE):
		return open(HEADER_FILE, encoding='utf-8').read().strip()
	return None


def summarize_header(header: str) -> list[str]:
	out = []
	for part in header.split(';'):
		name, sep, value = part.strip().partition('=')
		if sep and name:
			out.append(f'{name}(len={len(value)},sha={hashlib.sha256(value.encode()).hexdigest()[:8]})')
	return out


def current_session(page: str) -> str | None:
	idx = page.find('Your current session')
	if idx < 0:
		return None
	# Details 按钮的 aria-label 在「Your current session」之后，属于当前会话
	after = [m for m in ARIA_RE.finditer(page) if m.start() > idx]
	return after[0].group(1) if after else None


def set_cookie_names(resp) -> list[str]:
	return [raw.split('=', 1)[0].strip() for raw in resp.headers.get_list('set-cookie')]


def fetch(client: httpx.Client, header: str):
	headers = {'Cookie': header, 'User-Agent': UA, 'Accept': 'text/html', 'Cache-Control': 'no-cache'}
	resp = client.get(SESSIONS_URL, headers=headers)
	label = current_session(resp.text)
	print(f'  status={resp.status_code} url={resp.url} current_session={label!r}')
	print(f'  set-cookie={set_cookie_names(resp)}')
	return label


def main() -> int:
	header = load_header()
	if not header:
		print(f'缺少 cookie 头：请把浏览器里的 Cookie 请求头存到 {HEADER_FILE}，或设 GITHUB_COOKIE_HEADER')
		return 2
	if 'user_session=' not in header:
		print('警告：cookie 头里没有 user_session，GitHub 不会认登录态')

	print('cookies in header:', ', '.join(summarize_header(header)))
	with httpx.Client(follow_redirects=True, timeout=30, http2=True) as client:
		print('\n[1] 请求前：')
		before = fetch(client, header)

		print('\n[2] 用完整 cookie 访问 github.com 首页（模拟浏览器活跃）：')
		home = client.get('https://github.com/', headers={'Cookie': header, 'User-Agent': UA, 'Accept': 'text/html'})
		print(f'  status={home.status_code} final={home.url} set-cookie={set_cookie_names(home)}')
		time.sleep(5)

		print('\n[3] 请求后：')
		after = fetch(client, header)

	print('\n===== 结论 =====')
	if before and after and before != after:
		print('PASS：会话的 last accessed 变了 → 完整 cookie 能让 GitHub 续期，方案 A 可行')
	elif before and after:
		print('FAIL：last accessed 没变 → 方案 A 不可行，需要方案 B（自动登录）')
	else:
		print('无法判断：没拿到当前会话（可能 cookie 已失效或页面结构变了）')
	return 0


if __name__ == '__main__':
	sys.exit(main())
