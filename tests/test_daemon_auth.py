"""Regression: TokenAuthenticator must not clobber a live daemon.token
when smoke / in-process servers start with persist=False."""
from __future__ import annotations

from daemon.auth import TokenAuthenticator, read_token


def test_persist_false_does_not_write_token_file(tmp_path, monkeypatch):
    token_path = tmp_path / 'daemon.token'
    preexisting = 'preexisting-live-daemon-token-value'
    token_path.write_text(preexisting, encoding='utf-8')

    monkeypatch.setattr('daemon.auth.get_token_path', lambda: str(token_path))

    authn = TokenAuthenticator(token='ephemeral-smoke-token', persist=False)
    assert authn.token == 'ephemeral-smoke-token'
    assert token_path.read_text(encoding='utf-8') == preexisting
    assert read_token() == preexisting


def test_persist_true_writes_token_file(tmp_path, monkeypatch):
    token_path = tmp_path / 'daemon.token'
    monkeypatch.setattr('daemon.auth.get_token_path', lambda: str(token_path))

    authn = TokenAuthenticator(token='new-daemon-token', persist=True)
    assert authn.token == 'new-daemon-token'
    assert token_path.read_text(encoding='utf-8').strip() == 'new-daemon-token'
