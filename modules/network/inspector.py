"""Network Traffic Inspector: Monitor active connections and perform port scanning."""
import psutil
import socket
import threading
import time
from dataclasses import dataclass
from typing import List, Dict, Optional, Set, Tuple
from collections import OrderedDict
import subprocess
import platform


@dataclass
class NetworkConnection:
    """Active network connection record."""
    pid: int
    process_name: str
    protocol: str  # 'TCP' or 'UDP'
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str  # 'ESTABLISHED', 'LISTEN', etc.
    remote_hostname: Optional[str] = None


@dataclass
class PortScanResult:
    """Result of a port scan attempt."""
    port: int
    state: str  # 'open', 'closed', 'timeout'
    service: Optional[str] = None


class DNSResolver:
    """Thread-safe DNS resolver with caching."""

    # Bounds each reverse-lookup so a single slow/unresolvable IP can never
    # stall a connections refresh (or the app's shutdown grace period) for
    # more than a fraction of a second.
    LOOKUP_TIMEOUT_SECONDS = 1.0

    def __init__(self, ttl: int = 600):  # 10 minutes cache
        self.cache: Dict[str, Optional[str]] = OrderedDict()
        self.ttl = ttl
        self._timestamps: Dict[str, float] = {}
        self._lock = threading.Lock()
    
    def resolve(self, ip: str) -> Optional[str]:
        """Resolve IP to hostname (with cache)."""
        with self._lock:
            now = time.time()
            
            # Check cache validity
            if ip in self.cache:
                if now - self._timestamps.get(ip, 0) < self.ttl:
                    return self.cache[ip]
                else:
                    del self.cache[ip]
                    if ip in self._timestamps:
                        del self._timestamps[ip]
        
        # Perform DNS lookup, bounded by a short timeout so an
        # unresolvable/slow IP never blocks the caller for long.
        previous_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(self.LOOKUP_TIMEOUT_SECONDS)
            hostname, _, _ = socket.gethostbyaddr(ip)
            hostname = hostname.split('.')[0]  # short name
        except (socket.herror, socket.timeout, OSError):
            hostname = None
        finally:
            socket.setdefaulttimeout(previous_timeout)
        
        # Store in cache
        with self._lock:
            self.cache[ip] = hostname
            self._timestamps[ip] = time.time()
            # Keep cache size reasonable (max 1000 entries)
            if len(self.cache) > 1000:
                oldest_key = next(iter(self.cache))
                del self.cache[oldest_key]
                del self._timestamps[oldest_key]
        
        return hostname


class ConnectionMonitor:
    """Monitor active network connections."""
    
    # Common port-to-service mapping
    COMMON_SERVICES = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3306: 'MySQL', 3389: 'RDP',
        5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP-Alt',
        27017: 'MongoDB', 6379: 'Redis'
    }
    
    def __init__(self):
        self.dns_resolver = DNSResolver(ttl=600)
        self._stop_requested = False
        self._lock = threading.Lock()
    
    def request_stop(self):
        with self._lock:
            self._stop_requested = True
    
    def should_stop(self) -> bool:
        with self._lock:
            return self._stop_requested
    
    def get_active_connections(self, kinds: List[str] = None) -> List[NetworkConnection]:
        """
        Fetch active connections.
        
        Args:
            kinds: list of connection types ('inet', 'inet4', 'inet6', 'unix')
        
        Returns:
            List of NetworkConnection objects
        """
        if kinds is None:
            kinds = ['inet', 'inet4', 'inet6']
        
        connections = []
        
        try:
            conns = psutil.net_connections(kind='inet')
        except psutil.AccessDenied:
            conns = []
        
        for conn in conns:
            try:
                # Get process info
                try:
                    proc = psutil.Process(conn.pid)
                    proc_name = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = f'PID:{conn.pid}'
                
                # Determine protocol
                protocol = 'TCP' if conn.type == socket.SOCK_STREAM else 'UDP'
                
                # Extract IPs and ports
                local_ip = conn.laddr.ip if conn.laddr else 'N/A'
                local_port = conn.laddr.port if conn.laddr else 0
                remote_ip = conn.raddr.ip if conn.raddr else 'N/A'
                remote_port = conn.raddr.port if conn.raddr else 0
                
                # Get state
                state = conn.status or 'UNKNOWN'
                
                # Attempt async DNS resolution (non-blocking via cache)
                remote_hostname = None
                if remote_ip and remote_ip != 'N/A':
                    remote_hostname = self.dns_resolver.resolve(remote_ip)
                
                nc = NetworkConnection(
                    pid=conn.pid,
                    process_name=proc_name,
                    protocol=protocol,
                    local_ip=local_ip,
                    local_port=local_port,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    state=state,
                    remote_hostname=remote_hostname
                )
                connections.append(nc)
            except Exception:
                pass
        
        return connections


class PortScanner:
    """Asynchronous TCP port scanner."""
    
    # Top 100 common ports
    TOP_100_PORTS = [
        1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37,
        42, 43, 49, 53, 69, 70, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100,
        106, 109, 110, 111, 113, 119, 125, 135, 139, 143, 144, 146, 161, 163, 179,
        199, 211, 212, 222, 254, 255, 259, 264, 280, 301, 306, 311, 340, 366, 389,
        406, 407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500,
        512, 513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563, 587, 593,
        616, 617, 625, 631, 636, 646, 648, 666, 667, 668, 683, 687, 691, 700, 705,
        711, 714, 720, 722, 726, 749, 765, 777, 783, 787, 800, 801, 808, 843, 873,
        880, 888, 898, 900, 903, 911, 920, 925, 975, 989, 990, 992, 993, 995
    ]
    
    COMMON_SERVICES = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3306: 'MySQL', 3389: 'RDP',
        5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP-Alt'
    }
    
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
        self._stop_requested = False
        self._lock = threading.Lock()
    
    def request_stop(self):
        with self._lock:
            self._stop_requested = True
    
    def should_stop(self) -> bool:
        with self._lock:
            return self._stop_requested
    
    def scan_port(self, host: str, port: int) -> PortScanResult:
        """
        Scan a single port.
        
        Args:
            host: Target IP or hostname
            port: Port number to scan
        
        Returns:
            PortScanResult with state ('open', 'closed', 'timeout')
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:
                state = 'open'
            else:
                state = 'closed'
        except socket.gaierror:
            state = 'timeout'
        except Exception:
            state = 'timeout'
        
        service = self.COMMON_SERVICES.get(port)
        
        return PortScanResult(port=port, state=state, service=service)
    
    def scan_ports(self, host: str, ports: List[int] = None) -> List[PortScanResult]:
        """
        Scan multiple ports.
        
        Args:
            host: Target IP or hostname
            ports: List of ports to scan (default: TOP_100_PORTS)
        
        Returns:
            List of PortScanResult objects
        """
        if ports is None:
            ports = self.TOP_100_PORTS
        
        results = []
        for port in ports:
            if self.should_stop():
                break
            
            result = self.scan_port(host, port)
            results.append(result)
        
        return results


def get_service_name(port: int) -> Optional[str]:
    """Get common service name for port."""
    services = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3306: 'MySQL', 3389: 'RDP',
        5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP-Alt',
        27017: 'MongoDB', 6379: 'Redis', 9200: 'Elasticsearch'
    }
    return services.get(port)


def quick_ping(ip: str) -> Tuple[bool, Optional[float]]:
    """
    Quick ping to test connectivity.
    
    Returns:
        (success: bool, latency_ms: float or None)
    """
    try:
        if platform.system().lower().startswith('win'):
            result = subprocess.run(
                ['ping', '-n', '1', '-w', '2000', ip],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='ignore',
                timeout=3
            )
            if result.returncode == 0:
                # Parse latency — Windows FR uses "temps=", EN uses "time="
                import re
                match = re.search(
                    r'(?:time|temps|zeit|tiempo)[<=]\s*(\d+(?:\.\d+)?)\s*ms',
                    result.stdout,
                    re.IGNORECASE,
                )
                if match:
                    return True, float(match.group(1))
                return True, None
            return False, None
        else:
            result = subprocess.run(
                ['ping', '-c', '1', '-W', '2', ip],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='ignore',
                timeout=3
            )
            if result.returncode == 0:
                import re
                match = re.search(
                    r'(?:time|temps|zeit|tiempo)=(\d+(?:\.\d+)?)\s*ms',
                    result.stdout,
                    re.IGNORECASE,
                )
                if match:
                    return True, float(match.group(1))
                return True, None
            return False, None
    except Exception:
        return False, None


# Global instances
_connection_monitor = None


def get_connection_monitor() -> ConnectionMonitor:
    """Get or create global connection monitor."""
    global _connection_monitor
    if _connection_monitor is None:
        _connection_monitor = ConnectionMonitor()
    return _connection_monitor
