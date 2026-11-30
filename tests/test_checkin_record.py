import json
import sys
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from utils import checkin_record


def test_record_then_load_today(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='anyrouter', api_user='166161')
	assert checkin_record.load_today(account) is None
	checkin_record.record(account, quota=1896.78, used=3.22)
	entry = checkin_record.load_today(account)
	assert entry['quota'] == 1896.78
	assert entry['used'] == 3.22


def test_yesterday_is_not_skipped(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='anyrouter', api_user='166161')
	checkin_record.record(account)
	path = tmp_path / checkin_record.RECORD_FILE
	data = json.loads(path.read_text(encoding='utf-8'))
	data['166161']['date'] = (datetime.now(checkin_record.CHINA_TZ).date() - timedelta(days=1)).isoformat()
	path.write_text(json.dumps(data), encoding='utf-8')
	assert checkin_record.load_today(account) is None


def test_accounts_are_isolated(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	a = SimpleNamespace(name='a', api_user='1')
	b = SimpleNamespace(name='b', api_user='2')
	checkin_record.record(a)
	assert checkin_record.load_today(a) is not None
	assert checkin_record.load_today(b) is None
