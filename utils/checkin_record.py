"""本地签到记录：同一天（北京时间）成功签到过就跳过，避免重复启动浏览器。

只记成功，失败不记，下次还能重试。余额一并存下，跳过的账号用它填回，
免得余额 hash 因为少账号而误报「余额变化」。
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

RECORD_FILE = 'checkin_records.json'
CHINA_TZ = timezone(timedelta(hours=8))


def _path() -> Path:
	return Path(os.getenv('CHECKIN_STATE_DIR', '.')).resolve() / RECORD_FILE


def _key(account) -> str:
	return str(account.api_user or account.name or 'default')


def _today() -> str:
	return datetime.now(CHINA_TZ).date().isoformat()


def load_today(account) -> dict | None:
	"""返回今天已成功签到的记录；没有则 None。"""
	try:
		data = json.loads(_path().read_text(encoding='utf-8'))
	except (OSError, ValueError):
		return None
	entry = data.get(_key(account)) if isinstance(data, dict) else None
	if not isinstance(entry, dict) or entry.get('date') != _today():
		return None
	return entry


def record(account, *, quota: float | None = None, used: float | None = None) -> None:
	path = _path()
	try:
		data = json.loads(path.read_text(encoding='utf-8'))
	except (OSError, ValueError):
		data = {}
	if not isinstance(data, dict):
		data = {}
	data[_key(account)] = {
		'date': _today(),
		'at': datetime.now(CHINA_TZ).strftime('%Y-%m-%d %H:%M:%S'),
		'quota': quota,
		'used': used,
	}
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')
