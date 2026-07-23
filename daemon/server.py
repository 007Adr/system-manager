"""Local JSON-RPC daemon server (Unix socket / Windows named pipe)."""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
from typing import Optional

from core.logging_config import get_logger
from daemon.auth import (
    TokenAuthenticator,
    get_unix_socket_path,
    get_windows_pipe_name,
)
from daemon.dispatcher import Dispatcher
from daemon.protocol import (
    INTERNAL_ERROR,
    RpcError,
    decode_line,
    encode_line,
    make_error,
    make_success,
    validate_request,
)

logger = get_logger(__name__)

# Max single request line size (protect against abuse)
_MAX_LINE = 1024 * 1024
_RECV_TIMEOUT = 30.0


def build_dispatcher() -> Dispatcher:
    from daemon.handlers import hypervisor, network, read_only, security, system as system_handlers, vpn

    dispatcher = Dispatcher(default_timeout=120.0)
    # Tighter defaults for destructive methods (phase 4)
    dispatcher.rate_limiter.set_limit('security.firewall.block_ip', 30)
    dispatcher.rate_limiter.set_limit('system.process.kill_pid', 30)
    dispatcher.rate_limiter.set_limit('system.process.kill_tree', 15)
    dispatcher.rate_limiter.set_limit('network.topology.snapshot', 10)
    dispatcher.rate_limiter.set_limit('network.vpn.set_active_domain', 10)
    read_only.register(dispatcher)
    security.register(dispatcher)
    system_handlers.register(dispatcher)
    network.register(dispatcher)
    hypervisor.register(dispatcher)
    vpn.register(dispatcher)
    return dispatcher


def _register_background_jobs() -> None:
    """Move telemetry / hunter / retention / self-heal into the daemon."""
    try:
        from core.job_scheduler import get_scheduler
        from core.database import get_database
    except Exception:
        logger.warning('Job scheduler unavailable in daemon', exc_info=True)
        return

    scheduler = get_scheduler()

    def _telemetry_collect(payload=None):
        try:
            from modules.telemetry.collector import sample_once
            sample_once()
        except Exception:
            try:
                from modules.telemetry.collector import get_collector
                get_collector().sample_once()
            except Exception:
                logger.debug('telemetry_collect failed', exc_info=True)

    def _retention(payload=None):
        try:
            from core.timeseries import get_timeseries
            ts = get_timeseries()
            if getattr(ts, 'available', False):
                if hasattr(ts, 'rollup_and_prune'):
                    ts.rollup_and_prune()
                else:
                    ts.prune_raw()
        except Exception:
            logger.debug('retention job failed', exc_info=True)
        try:
            get_database().prune_older_than(days=30)
        except Exception:
            logger.debug('incident prune failed', exc_info=True)

    def _self_heal(payload=None):
        try:
            from modules.automation.self_healing import tick
            tick()
        except Exception:
            logger.debug('self_heal_tick failed', exc_info=True)

    def _hunt(payload=None):
        try:
            from modules.security.hunter import hunt_once
            hunt_once()
        except Exception:
            logger.debug('hunt_tick failed', exc_info=True)

    try:
        scheduler.register_handler('telemetry_collect', _telemetry_collect)
        scheduler.register_handler('retention', _retention)
        scheduler.register_handler('self_heal_tick', _self_heal)
        scheduler.register_handler('hunt_tick', _hunt)
        scheduler.schedule_interval('telemetry_collect', 10, {})
        scheduler.schedule_interval('retention', 3600, {})
        scheduler.schedule_interval('self_heal_tick', 60, {})
        scheduler.schedule_interval('hunt_tick', 120, {})
    except Exception:
        logger.exception('Failed to register daemon background jobs')

    try:
        from modules.telemetry.collector import sample_once
        sample_once()
    except Exception:
        logger.debug('Initial telemetry sample skipped', exc_info=True)


class _SchedulerLoop:
    def __init__(self, interval: float = 2.0):
        self.interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name='daemon-scheduler', daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)

    def _run(self) -> None:
        from core.job_scheduler import get_scheduler
        while not self._stop.wait(self.interval):
            try:
                get_scheduler().tick()
            except Exception:
                logger.debug('daemon scheduler tick failed', exc_info=True)


class DaemonServer:
    """Accept local connections and serve JSON-RPC line protocol."""

    def __init__(
        self,
        authenticator: Optional[TokenAuthenticator] = None,
        dispatcher: Optional[Dispatcher] = None,
        enable_jobs: bool = True,
    ):
        self.auth = authenticator or TokenAuthenticator()
        self.dispatcher = dispatcher or build_dispatcher()
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._threads: list = []
        self._scheduler: Optional[_SchedulerLoop] = None
        self.enable_jobs = enable_jobs
        self.endpoint: str = ''

    def start(self) -> None:
        if self.enable_jobs:
            _register_background_jobs()
            self._scheduler = _SchedulerLoop()
            self._scheduler.start()

        if sys.platform.startswith('win'):
            self._start_windows_pipe()
        else:
            self._start_unix_socket()
        logger.info('Daemon listening on %s', self.endpoint)

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                time.sleep(0.25)
        except KeyboardInterrupt:
            logger.info('Daemon interrupted')
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop.set()
        if self._scheduler is not None:
            self._scheduler.stop()
        try:
            from core.job_scheduler import get_scheduler
            get_scheduler().shutdown()
        except Exception:
            pass
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if not sys.platform.startswith('win'):
            path = get_unix_socket_path()
            try:
                if os.path.exists(path):
                    os.remove(path)
            except OSError:
                pass
        logger.info('Daemon stopped')

    # --- transports --------------------------------------------------------

    def _start_unix_socket(self) -> None:
        path = get_unix_socket_path()
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # Local-only: Unix domain socket has no network bind
        sock.bind(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        sock.listen(16)
        sock.settimeout(1.0)
        self._sock = sock
        self.endpoint = path
        t = threading.Thread(target=self._accept_loop, name='daemon-accept', daemon=True)
        t.start()
        self._threads.append(t)

    def _start_windows_pipe(self) -> None:
        """Windows named pipe via pywin32 if available, else TCP localhost fallback.

        Prefer ``\\\\.\\pipe\\system-manager-daemon``. If ``win32pipe`` is
        unavailable, fall back to a loopback TCP socket on a fixed port and
        still write the endpoint into the token sidecar metadata — but the
        primary path uses the named pipe as specified.
        """
        pipe_name = get_windows_pipe_name()
        self.endpoint = pipe_name
        t = threading.Thread(
            target=self._windows_pipe_loop,
            args=(pipe_name,),
            name='daemon-pipe',
            daemon=True,
        )
        t.start()
        self._threads.append(t)

    def _windows_pipe_loop(self, pipe_name: str) -> None:
        try:
            import win32pipe  # type: ignore
            import win32file  # type: ignore
            import pywintypes  # type: ignore
        except ImportError:
            logger.warning(
                'pywin32 not available - using loopback TCP :47321 as Windows IPC fallback'
            )
            self._start_tcp_loopback(47321)
            return

        while not self._stop.is_set():
            handle = None
            try:
                handle = win32pipe.CreateNamedPipe(
                    pipe_name,
                    win32pipe.PIPE_ACCESS_DUPLEX,
                    win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
                    8,  # max instances
                    65536,
                    65536,
                    0,
                    None,  # default security — local machine only for named pipes
                )
                win32pipe.ConnectNamedPipe(handle, None)
            except Exception as exc:
                if self._stop.is_set():
                    break
                logger.debug('Named pipe accept failed: %s', exc)
                time.sleep(0.5)
                continue
            try:
                t = threading.Thread(
                    target=self._handle_win_pipe_client,
                    args=(handle,),
                    daemon=True,
                )
                t.start()
                self._threads.append(t)
            except Exception:
                try:
                    import win32file as wf
                    wf.CloseHandle(handle)
                except Exception:
                    pass

    def _handle_win_pipe_client(self, handle) -> None:
        import win32file  # type: ignore
        import win32pipe  # type: ignore

        try:
            buf = b''
            while not self._stop.is_set():
                try:
                    result, data = win32file.ReadFile(handle, 4096)
                except Exception:
                    break
                if not data:
                    break
                buf += data
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    response = self._process_line(line + b'\n')
                    try:
                        win32file.WriteFile(handle, response)
                    except Exception:
                        return
        finally:
            try:
                win32pipe.DisconnectNamedPipe(handle)
            except Exception:
                pass
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass

    def _start_tcp_loopback(self, port: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', port))  # local-only
        sock.listen(16)
        sock.settimeout(1.0)
        self._sock = sock
        self.endpoint = f'127.0.0.1:{port}'
        t = threading.Thread(target=self._accept_loop, name='daemon-accept-tcp', daemon=True)
        t.start()
        self._threads.append(t)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            t = threading.Thread(target=self._handle_stream, args=(conn,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle_stream(self, conn: socket.socket) -> None:
        conn.settimeout(_RECV_TIMEOUT)
        buf = b''
        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                if len(buf) > _MAX_LINE:
                    break
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    response = self._process_line(line + b'\n')
                    try:
                        conn.sendall(response)
                    except OSError:
                        return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _process_line(self, raw: bytes) -> bytes:
        req_id = None
        try:
            msg = decode_line(raw)
            req_id, method, params, token, actor = validate_request(msg)
            self.auth.require(token)
            self.auth.authorize_actor(actor, method)
            result = self.dispatcher.dispatch(method, params, actor=actor)
            return encode_line(make_success(req_id, result))
        except RpcError as exc:
            return encode_line(make_error(req_id, exc.code, exc.message, exc.data))
        except Exception as exc:
            logger.exception('Unhandled daemon error')
            return encode_line(make_error(req_id, INTERNAL_ERROR, str(exc)))
