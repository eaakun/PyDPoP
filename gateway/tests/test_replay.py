"""SQLite replay store: atomic one-win-one-loss, TTL sweep, persistence."""

import time

from pydpop_gateway.replay import SqliteReplayStore


def test_first_seen_wins_second_loses(tmp_path):
    store = SqliteReplayStore(str(tmp_path / "replay.sqlite3"))
    now = int(time.time())
    assert store.check_and_record("jti-1", now) is True
    assert store.check_and_record("jti-1", now) is False
    assert store.check_and_record("jti-2", now) is True
    store.close()


def test_ttl_sweep_frees_old_jti(tmp_path):
    store = SqliteReplayStore(str(tmp_path / "replay.sqlite3"), ttl_seconds=600)
    now = int(time.time())
    assert store.check_and_record("old", now - 3600) is True
    # The first record is swept on the next call (older than ttl).
    assert store.check_and_record("old", now) is True
    store.close()


def test_persistence_across_instances(tmp_path):
    path = str(tmp_path / "replay.sqlite3")
    store = SqliteReplayStore(path)
    now = int(time.time())
    assert store.check_and_record("jti-9", now) is True
    store.close()
    store2 = SqliteReplayStore(path)
    assert store2.check_and_record("jti-9", now) is False
    assert store2.check_and_record("jti-10", now) is True
    store2.close()


def test_memory_store_works():
    store = SqliteReplayStore(":memory:")
    now = int(time.time())
    assert store.check_and_record("a", now) is True
    assert store.check_and_record("a", now) is False
    store.close()
