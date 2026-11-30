import sys
from pathlib import Path
from types import SimpleNamespace

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from utils.anyrouter_session import load_refresh_state, save_refresh_state


def test_refresh_state_roundtrip(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='agentrouter', api_user='166161')
	assert load_refresh_state(account, 'old') == {'refresh': 'old', 'has_session': '1', 'sid': ''}
	save_refresh_state(account, 'old', refresh='new', has_session='2', sid='sid-1')
	assert load_refresh_state(account, 'old') == {'refresh': 'new', 'has_session': '2', 'sid': 'sid-1'}


def test_refresh_state_ignored_after_config_change(tmp_path, monkeypatch):
	monkeypatch.setenv('CHECKIN_STATE_DIR', str(tmp_path))
	account = SimpleNamespace(name='agentrouter', api_user='166161')
	save_refresh_state(account, 'old', refresh='new', has_session='2', sid='sid-1')
	assert load_refresh_state(account, 'manual-refresh') == {'refresh': 'manual-refresh', 'has_session': '1', 'sid': ''}
