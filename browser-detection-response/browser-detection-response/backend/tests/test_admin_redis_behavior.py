import importlib
import time

mod = importlib.import_module('app')
app = mod.app


# Prefer fakeredis when available for more realistic behavior; otherwise use
# a minimal in-file fake redis implementation.
try:
    import fakeredis
    def _make_redis():
        # fakeredis returns a client with similar methods
        return fakeredis.FakeRedis(decode_responses=True)
except Exception:
    class SimpleFakeRedis:
        def __init__(self):
            self.sets = {}
            self.counters = {}
            self.expiries = {}

        def smembers(self, key):
            return set(self.sets.get(key, set()))

        def sadd(self, key, *members):
            s = self.sets.setdefault(key, set())
            before = len(s)
            for m in members:
                s.add(m)
            return len(s) - before

        def incr(self, key):
            v = self.counters.get(key, 0) + 1
            self.counters[key] = v
            return v

        def expire(self, key, seconds):
            self.expiries[key] = time.time() + seconds
            return True

        def delete(self, key):
            self.counters.pop(key, None)
            self.sets.pop(key, None)
            self.expiries.pop(key, None)
            return True

    def _make_redis():
        return SimpleFakeRedis()


def test_redis_revocation_and_rate_limit(monkeypatch):
    fake = _make_redis()
    # Patch redis client in module
    monkeypatch.setattr(mod, '_redis_client', fake)

    # Ensure empty revoked set
    assert not mod._load_revoked_jtis()

    # Revoke a jti via helper
    j = 'test-jti-123'
    assert mod._revoke_jti(j) in (True, 1)
    assert j in mod._load_revoked_jtis()

    # Rate limiting: hit less than limit
    remote = '1.2.3.4'
    monkeypatch.setattr(mod, 'ADMIN_RATE_LIMIT_WINDOW', 60)
    monkeypatch.setattr(mod, 'ADMIN_RATE_LIMIT_MAX', 3)
    # clear counters
    fake.delete(f'bdr:rate:{remote}')
    assert mod._rate_allow(remote) is True
    assert mod._rate_allow(remote) is True
    assert mod._rate_allow(remote) is True
    # next should be denied
    assert mod._rate_allow(remote) is False
