import base64
import hashlib
import logging
import os

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import zap_client

logger = logging.getLogger(__name__)


def cryptojs_aes_encrypt(plaintext, passphrase):
    """Encrypt using CryptoJS-compatible AES (OpenSSL EVP_BytesToKey with MD5)."""
    salt = os.urandom(8)
    d, d_i = b"", b""
    while len(d) < 48:
        d_i = hashlib.md5(d_i + passphrase.encode("utf-8") + salt).digest()
        d += d_i
    key, iv = d[:32], d[32:48]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return base64.b64encode(b"Salted__" + salt + encrypted).decode("utf-8")


def authenticate(login_url, username, password, encryption_key):
    """Authenticate against TTS-RE by encrypting password and POSTing to login endpoint.

    Returns the Bearer token string on success, or raises an exception on failure.
    """
    encrypted_password = cryptojs_aes_encrypt(password, encryption_key)
    logger.info("Encrypted password for user %s (length=%d)", username, len(encrypted_password))

    payload = {"username": username, "password": encrypted_password}
    resp = requests.post(
        login_url,
        json=payload,
        headers={"Content-Type": "application/json"},
        timeout=30,
        verify=False,
    )

    if resp.status_code != 200:
        raise RuntimeError(
            f"TTS-RE authentication failed: HTTP {resp.status_code} - {resp.text[:200]}"
        )

    data = resp.json()
    token = data.get("token")
    if not token:
        raise RuntimeError(f"TTS-RE authentication response missing token: {data}")

    logger.info("TTS-RE authentication successful for user %s, token=%s...", username, token[:20])
    return token


def inject_auth_into_zap(token):
    """Add Bearer token to ZAP via the Replacer API so all proxied requests include it."""
    api_url = zap_client._api_url()
    api_key = zap_client._api_key()

    # Remove existing rule if present (ignore errors)
    try:
        requests.get(
            f"{api_url}/JSON/replacer/action/removeRule/",
            params={"apikey": api_key, "description": "TTS Bearer Token"},
            timeout=10,
        )
    except Exception:
        pass

    resp = requests.get(
        f"{api_url}/JSON/replacer/action/addRule/",
        params={
            "apikey": api_key,
            "description": "TTS Bearer Token",
            "enabled": "true",
            "matchType": "REQ_HEADER",
            "matchRegex": "false",
            "matchString": "Authorization",
            "replacement": f"Bearer {token}",
        },
        timeout=10,
    )

    if resp.status_code != 200:
        raise RuntimeError(f"Failed to set ZAP Replacer rule: {resp.status_code} - {resp.text[:200]}")

    logger.info("Bearer token injected into ZAP Replacer successfully")
    return True
