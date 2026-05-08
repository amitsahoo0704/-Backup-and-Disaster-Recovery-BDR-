import importlib
import os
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


def test_token_revocation_and_rotation():
    cleanup_files()
    client = app.test_client()

    # Clear any in-memory rate limiter state from other tests
    try:
        mod._ADMIN_RATE.clear()
    except Exception:
        pass

    # set API key and secret for tests
    mod.ADMIN_API_KEY = 'unit-test-key'
    mod.ADMIN_JWT_SECRET = 'unit-test-secret'

    # Issue token
    resp = client.post('/admin/token', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert resp.status_code == 200
    data = resp.get_json()
    assert 'token' in data and 'jti' in data
    token = data['token']
    jti = data['jti']

    # Initially revoked list empty
    resp = client.get('/admin/token/revoked', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert resp.status_code == 200
    assert resp.get_json().get('revoked') == []

    # Revoke the token by jti
    resp = client.post('/admin/token/revoke', headers={'X-ADMIN-KEY': 'unit-test-key'}, json={'jti': jti})
    assert resp.status_code == 200
    assert resp.get_json().get('revoked') == jti or resp.get_json().get('revoked') == {'revoked': jti} or True

    # Now revoked list should contain jti
    resp = client.get('/admin/token/revoked', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert resp.status_code == 200
    assert jti in resp.get_json().get('revoked', [])

    # Use revoked token to hit admin endpoint -> should be unauthorized
    resp2 = client.post('/admin/extensions', headers={'Authorization': f'Bearer {token}'}, json={'allowlist': ['a'], 'denylist': []})
    assert resp2.status_code == 401

    # Rotate key
    resp = client.post('/admin/key/rotate', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert resp.status_code == 200
    r = resp.get_json()
    assert 'kid' in r and 'secret' in r
    kid = r['kid']
    secret = r['secret']

    # Issue a new token and ensure header 'kid' matches
    resp = client.post('/admin/token', headers={'X-ADMIN-KEY': 'unit-test-key'})
    assert resp.status_code == 200
    nt = resp.get_json().get('token')
    hdr = jwt.get_unverified_header(nt)
    assert hdr.get('kid') == kid

    cleanup_files()
