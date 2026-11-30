"""anyrouter 新版认证：new_api_refresh 单次使用、每次 refresh 轮换。

refresh 响应同时轮换 new_api_has_session，并带 session.sid；下次 refresh 需要
`X-Auth-Session: <sid>`。三者必须一起存，少一个下次就 401 AUTH_SESSION_REVOKED。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

STATE_FILE = 'anyrouter_sessions.json'


def _path() -> Path:
	return Path(os.getenv('CHECKIN_STATE_DIR', '.')).resolve() / STATE_FILE


def _key(account) -> str:
	return str(account.api_user or account.name or 'default')


def load_refresh_state(account, configured: str) -> dict[str, str]:
	default = {'refresh': configured, 'has_session': '1', 'sid': ''}
	try:
		data = json.loads(_path().read_text(encoding='utf-8'))
	except (OSError, ValueError):
		return default
	entry = data.get(_key(account)) if isinstance(data, dict) else None
	if not isinstance(entry, dict) or entry.get('source') != configured:
		return default
	return {
		'refresh': entry.get('refresh') or configured,
		'has_session': entry.get('has_session') or '1',
		'sid': entry.get('sid') or '',
	}


def save_refresh_state(account, source: str, *, refresh: str, has_session: str, sid: str) -> None:
	path = _path()
	try:
		data = json.loads(path.read_text(encoding='utf-8'))
	except (OSError, ValueError):
		data = {}
	if not isinstance(data, dict):
		data = {}
	data[_key(account)] = {'source': source, 'refresh': refresh, 'has_session': has_session, 'sid': sid}
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')
	print(f'[INFO] {account.name or _key(account)}: anyrouter 会话已轮换并保存到 {path.name}')
