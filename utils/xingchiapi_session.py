"""xingchiapi（sub2api）refresh token 单次使用、每次轮换，换完立刻存。

配置里的 refresh token 只作为 source；轮换后的值写进状态文件，下次优先用新的。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

STATE_FILE = 'xingchiapi_sessions.json'


def _path() -> Path:
	return Path(os.getenv('CHECKIN_STATE_DIR', '.')).resolve() / STATE_FILE


def _key(account) -> str:
	return str(account.api_user or account.name or 'default')


def load_refresh(account, configured: str) -> str:
	try:
		data = json.loads(_path().read_text(encoding='utf-8'))
	except (OSError, ValueError):
		return configured
	entry = data.get(_key(account)) if isinstance(data, dict) else None
	if not isinstance(entry, dict) or entry.get('source') != configured:
		return configured
	return entry.get('refresh') or configured


def save_refresh(account, source: str, refresh: str) -> None:
	path = _path()
	try:
		data = json.loads(path.read_text(encoding='utf-8'))
	except (OSError, ValueError):
		data = {}
	if not isinstance(data, dict):
		data = {}
	data[_key(account)] = {'source': source, 'refresh': refresh}
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')
	print(f'[INFO] {account.name or _key(account)}: 星驰 refresh token 已轮换并保存到 {path.name}')
