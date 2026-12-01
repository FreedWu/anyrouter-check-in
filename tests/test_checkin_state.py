import sys
from pathlib import Path

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from checkin import balance_increased, generate_balance_hash


def test_balance_hash_changes_when_quota_changes():
	before = {'account_1': {'quota': 100.0, 'used': 20.0}}
	after = {'account_1': {'quota': 125.0, 'used': 20.0}}

	assert generate_balance_hash(before) != generate_balance_hash(after)


def test_balance_hash_changes_when_used_quota_changes():
	before = {'account_1': {'quota': 100.0, 'used': 20.0}}
	after = {'account_1': {'quota': 100.0, 'used': 21.0}}

	assert generate_balance_hash(before) != generate_balance_hash(after)


def test_balance_hash_is_stable_for_equivalent_balances():
	left = {
		'account_2': {'quota': 50.0, 'used': 1.0},
		'account_1': {'quota': 100.0, 'used': 20.0},
	}
	right = {
		'account_1': {'used': 20.0, 'quota': 100.0},
		'account_2': {'used': 1.0, 'quota': 50.0},
	}

	assert generate_balance_hash(left) == generate_balance_hash(right)


def _snapshot(quota, used):
	return {'success': True, 'quota': quota, 'used_quota': used}


def test_balance_increased_detects_reward():
	assert balance_increased(_snapshot(100.0, 0.0), _snapshot(100.1, 0.0)) is True


def test_balance_increased_false_when_unchanged():
	assert balance_increased(_snapshot(100.0, 0.0), _snapshot(100.0, 0.0)) is False


def test_balance_increased_ignores_usage_during_check_in():
	assert balance_increased(_snapshot(100.0, 0.0), _snapshot(99.9, 0.1)) is False


def test_balance_increased_unknown_without_snapshot():
	assert balance_increased(None, _snapshot(1.0, 0.0)) is None
	assert balance_increased(_snapshot(1.0, 0.0), {'success': False}) is None
