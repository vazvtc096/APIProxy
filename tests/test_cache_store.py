"""缓存 glob 失效回归测试。"""
import urllib.error

from APIProxy import cache_store


def test_memory_delete_pattern_removes_only_matching_keys():
    backend = cache_store._MemoryBackend()
    backend.set("notif:list:u1:20:0", "a")
    backend.set("notif:list:u1:30:1", "b")
    backend.set("notif:list:u1:expired", "stale", ttl=-1)
    backend.set("notif:list:u2:20:0", "c")
    backend.set("session:u1", "d")

    assert backend.delete_pattern("notif:list:u1:*") == 2
    assert backend.get("notif:list:u1:20:0") is None
    assert backend.get("notif:list:u1:30:1") is None
    assert "notif:list:u1:expired" not in backend._data
    assert backend.get("notif:list:u2:20:0") == "c"
    assert backend.get("session:u1") == "d"


def test_cache_store_uses_redis_scan_and_batched_delete(monkeypatch):
    class FakeRedis:
        def __init__(self):
            self.batches = []
            self.scan_options = None

        def scan_iter(self, **kwargs):
            self.scan_options = kwargs
            yield from ("cache:1", "cache:2", "cache:3", "cache:4", "cache:5")

        def delete(self, *keys):
            self.batches.append(keys)
            return len(keys)

    redis = FakeRedis()
    store = cache_store.CacheStore()
    monkeypatch.setattr(store, "_backend", lambda: redis)

    assert store.delete_pattern("cache:*", batch_size=2) == 5
    assert redis.scan_options == {"match": "cache:*", "count": 2}
    assert [len(batch) for batch in redis.batches] == [2, 2, 1]


def test_proxy_delete_pattern_uses_single_lb_request(monkeypatch):
    backend = cache_store._ProxyBackend()
    calls = []

    def fake_call(op, key=None, value=None, ttl=None):
        calls.append((op, key, value, ttl))
        return 7

    monkeypatch.setattr(backend, "_call", fake_call)

    assert backend.delete_pattern("notif:list:u1:*") == 7
    assert calls == [("delete_pattern", None, "notif:list:u1:*", None)]


def test_proxy_delete_pattern_falls_back_for_older_lb(monkeypatch):
    backend = cache_store._ProxyBackend()
    calls = []

    def fake_call(op, key=None, value=None, ttl=None):
        calls.append((op, key, value, ttl))
        if op == "delete_pattern":
            raise urllib.error.HTTPError("http://lb/internal/cache", 400, "unsupported", {}, None)
        if op == "keys":
            return ["notif:list:u1:20:0", "notif:list:u1:30:1"]
        if op == "delete":
            return True
        raise AssertionError(f"unexpected cache operation: {op}")

    monkeypatch.setattr(backend, "_call", fake_call)

    assert backend.delete_pattern("notif:list:u1:*") == 2
    assert calls[0][0] == "delete_pattern"
    assert calls[1] == ("keys", None, "notif:list:u1:*", None)
    assert [call[1] for call in calls[2:]] == ["notif:list:u1:20:0", "notif:list:u1:30:1"]


def test_internal_cache_delete_pattern_runs_on_lb_store(monkeypatch):
    backend = cache_store._MemoryBackend()
    backend.set("notif:list:u1:20:0", "a")
    backend.set("notif:list:u2:20:0", "b")
    monkeypatch.setattr(cache_store, "LB_CACHE", backend)

    assert cache_store._serve_cache_op("delete_pattern", None, "notif:list:u1:*", None) == 1
    assert backend.get("notif:list:u1:20:0") is None
    assert backend.get("notif:list:u2:20:0") == "b"
