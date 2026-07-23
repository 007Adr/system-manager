"""JSON-RPC 2.0 encode/decode helpers (one JSON object per line)."""
from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any, Dict, Optional


JSONRPC_VERSION = '2.0'

# Standard JSON-RPC error codes + application extensions
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
AUTH_REQUIRED = -32001
AUTH_FAILED = -32002
RATE_LIMITED = -32003
TIMEOUT = -32004
DESTRUCTIVE_BLOCKED = -32010


class RpcError(Exception):
    """Raised inside handlers / auth to produce a structured JSON-RPC error."""

    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _json_default(obj: Any) -> Any:
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if hasattr(obj, '__dict__'):
        return {k: v for k, v in vars(obj).items() if not k.startswith('_')}
    return str(obj)


def encode_line(obj: Dict[str, Any]) -> bytes:
    """Serialize a JSON-RPC message as one UTF-8 line ending with ``\\n``."""
    return (json.dumps(obj, ensure_ascii=False, default=_json_default) + '\n').encode('utf-8')


def decode_line(raw: bytes) -> Dict[str, Any]:
    """Parse one JSON-RPC line. Raises :class:`RpcError` on parse failure."""
    try:
        text = raw.decode('utf-8').strip()
        if not text:
            raise RpcError(INVALID_REQUEST, 'Empty request')
        data = json.loads(text)
    except RpcError:
        raise
    except Exception as exc:
        raise RpcError(PARSE_ERROR, f'Parse error: {exc}') from exc
    if not isinstance(data, dict):
        raise RpcError(INVALID_REQUEST, 'Request must be a JSON object')
    return data


def make_success(request_id: Any, result: Any) -> Dict[str, Any]:
    return {'jsonrpc': JSONRPC_VERSION, 'id': request_id, 'result': result}


def make_error(
    request_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> Dict[str, Any]:
    err: Dict[str, Any] = {'code': code, 'message': message}
    if data is not None:
        err['data'] = data
    return {'jsonrpc': JSONRPC_VERSION, 'id': request_id, 'error': err}


def validate_request(msg: Dict[str, Any]) -> tuple[Any, str, Dict[str, Any], Optional[str], Optional[str]]:
    """Return ``(id, method, params, bearer_token, actor)``.

    ``Authorization`` may appear as a top-level field or under ``params``.
    ``actor`` is an optional RBAC hook (phase 4 stub).
    """
    if msg.get('jsonrpc') != JSONRPC_VERSION:
        raise RpcError(INVALID_REQUEST, 'jsonrpc must be "2.0"')
    method = msg.get('method')
    if not isinstance(method, str) or not method.strip():
        raise RpcError(INVALID_REQUEST, 'method is required')
    params = msg.get('params')
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise RpcError(INVALID_PARAMS, 'params must be an object')
    req_id = msg.get('id')
    auth = msg.get('Authorization') or msg.get('authorization') or params.pop('Authorization', None) or params.pop('authorization', None)
    token: Optional[str] = None
    if isinstance(auth, str):
        auth = auth.strip()
        if auth.lower().startswith('bearer '):
            token = auth[7:].strip()
        else:
            token = auth
    actor = msg.get('actor') or params.pop('actor', None)
    if actor is not None:
        actor = str(actor)
    return req_id, method.strip(), params, token, actor
