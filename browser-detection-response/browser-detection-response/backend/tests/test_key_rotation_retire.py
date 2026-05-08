import importlib
import os
import time
import jwt

mod = importlib.import_module('app')
app = mod.app


def cleanup_files():
    for p in (mod.ADMIN_KEYS_FILE, mod.ADMIN_REVOKE_FILE):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


def test_rotate_keeps_old_key_and_retire_makes_it_invalid():
    cleanup_files()
    client = app.test_client()

    # Clear in-memory rate limiter
    try:
        mod._ADMIN_RATE.clear()
    except Exception:
        pass

    mod.ADMIN_API_KEY = 'unit-test-key'
    # start with a known secret so tokens can be parsed
    mod.ADMIN_JWT_SECRET = 'initial-test-secret-0123456789abcdef'

    # Issue initial token
    r = client.post('/admin/token', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert r.status_code == 200
    data = r.get_json()
    old_token = data['token']
    old_hdr = jwt.get_unverified_header(old_token)
    old_kid = old_hdr.get('kid')

    # Rotate keys but schedule retirement in 1 second for the old key
    r = client.post('/admin/key/rotate', headers={'X-ADMIN-KEY': 'unit-test-key'}, json={'retire_after_seconds': 1})
    assert r.status_code == 200
    rot = r.get_json()
    new_kid = rot.get('kid')

    # Immediately, old token should still be valid (retirement scheduled in future)
    resp = client.post('/admin/extensions', headers={'Authorization': f'Bearer {old_token}'}, json={'allowlist': [], 'denylist': []})
    # authorized as admin -> 200
    assert resp.status_code == 200

    # Wait for retirement to pass
    time.sleep(1.5)

    # Now old token should be rejected (key retired)
    resp2 = client.post('/admin/extensions', headers={'Authorization': f'Bearer {old_token}'}, json={'allowlist': [], 'denylist': []})
    assert resp2.status_code == 401

    # New token from rotated key should work
    r = client.post('/admin/token', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert r.status_code == 200
    new_token = r.get_json().get('token')
    nh = jwt.get_unverified_header(new_token)
    assert nh.get('kid') == new_kid

    resp3 = client.post('/admin/extensions', headers={'Authorization': f'Bearer {new_token}'}, json={'allowlist': [], 'denylist': []})
    assert resp3.status_code == 200

    cleanup_files()
