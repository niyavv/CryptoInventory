"""Legacy hashes used for non-security purposes (test fixture)."""

import hashlib


def content_etag(body: bytes) -> str:
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def cache_key(url: str) -> str:
    cache_key = hashlib.sha1(url.encode()).hexdigest()
    return cache_key
