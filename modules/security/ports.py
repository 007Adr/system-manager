"""Security ports audit: list listening ports with process info.
"""
from dataclasses import dataclass
from typing import List, Optional
import psutil
import socket
import logging

logger = logging.getLogger('system_manager.security.ports')


@dataclass
class ListeningPort:
    protocol: str
    local_address: str
    local_port: Optional[int]
    pid: Optional[int]
    process_name: Optional[str]


def list_listening_ports() -> List[ListeningPort]:
    results: List[ListeningPort] = []
    try:
        conns = psutil.net_connections(kind='inet')
    except Exception as e:
        logger.exception('Failed to retrieve network connections: %s', e)
        return results

    for c in conns:
        try:
            sock_type = getattr(c, 'type', None)
            if sock_type == socket.SOCK_STREAM:
                proto = 'TCP'
                # only keep listening TCP sockets
                status = getattr(c, 'status', '') or ''
                if status.upper() != 'LISTEN':
                    continue
            elif sock_type == socket.SOCK_DGRAM:
                proto = 'UDP'
                # UDP: treat sockets with a local address as "listening"/bound
                if not getattr(c, 'laddr', None):
                    continue
            else:
                proto = 'OTHER'

            laddr = getattr(c, 'laddr', None)
            if laddr:
                try:
                    # laddr can be a tuple or an address-like object
                    if isinstance(laddr, tuple) or isinstance(laddr, list):
                        ip = laddr[0]
                        port = laddr[1] if len(laddr) > 1 else None
                    else:
                        ip = getattr(laddr, 'ip', str(laddr))
                        port = getattr(laddr, 'port', None)
                except Exception:
                    ip = str(laddr)
                    port = None
            else:
                ip = ''
                port = None

            pid = getattr(c, 'pid', None)
            proc_name = None
            if pid:
                try:
                    p = psutil.Process(pid)
                    proc_name = p.name()
                except psutil.AccessDenied:
                    proc_name = 'Accès restreint'
                except psutil.NoSuchProcess:
                    proc_name = 'Inconnu'
                except Exception:
                    proc_name = 'Inconnu'
            else:
                proc_name = 'Inconnu'

            results.append(ListeningPort(
                protocol=proto,
                local_address=ip,
                local_port=port,
                pid=pid,
                process_name=proc_name
            ))
        except Exception as e:
            # per-socket guard: do not fail entire enumeration
            logger.debug('Skipping connection due to parsing error: %s', e)
            continue

    return results
