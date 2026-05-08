import importlib
import os
import time
import json

mod = importlib.import_module('app')
app = mod.app


def cleanup_files():
    for p in (mod.ADMIN_KEYS_FILE, mod.ADMIN_REVOKE_FILE, mod.AUDIT_LOG_FILE):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


def test_cleanup_removes_retired_and_audited():
    cleanup_files()
    client = app.test_client()

    try:
        mod._ADMIN_RATE.clear()
    except Exception:
        pass

    mod.ADMIN_API_KEY = 'unit-test-key'
    mod.ADMIN_JWT_SECRET = 'initial-test-secret-0123456789abcdef'

    # Issue initial token and rotate with retire_after_seconds=1
    r = client.post('/admin/token', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert r.status_code == 200
    data = r.get_json()
    old_token = data['token']
    old_kid = __import__('jwt').get_unverified_header(old_token).get('kid')

    r = client.post('/admin/key/rotate', headers={'X-ADMIN-KEY': 'unit-test-key'}, json={'retire_after_seconds': 1})
    assert r.status_code == 200

    # Wait for retirement to be in the past
    time.sleep(1.2)

    # Trigger cleanup with retention_days=0 to immediately purge retired keys
    r = client.post('/admin/key/cleanup', headers={'X-ADMIN-KEY': 'unit-test-key'}, json={'retention_days': 0})
    assert r.status_code == 200
    res = r.get_json()
    assert 'removed' in res

    # Ensure old_kid no longer present in list
    r2 = client.get('/admin/keys', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert r2.status_code == 200
    keys = r2.get_json().get('keys', [])
    kids = [k.get('kid') for k in keys]
    assert old_kid not in kids

    # Check audit log contains a remove_retired_key entry
    assert os.path.exists(mod.AUDIT_LOG_FILE)
    found = False
    with open(mod.AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                j = json.loads(line)
                if j.get('action') == 'remove_retired_key' and j.get('details', {}).get('kid') == old_kid:
                    found = True
                    break
            except Exception:
                continue
    assert found

    cleanup_files()
