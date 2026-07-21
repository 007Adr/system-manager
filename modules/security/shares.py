"""Discovery of local file shares (SMB on Windows/Linux, NFS on Linux).
Best-effort: uses PowerShell Get-SmbShare on Windows, and parses Samba config or /etc/exports on Linux.
"""
from dataclasses import dataclass
from typing import List, Optional, Tuple
import sys
import subprocess
import logging
import os
import re
import stat
# pwd and grp are Unix-only; import them lazily within Linux-specific functions

logger = logging.getLogger('system_manager.security.shares')


@dataclass
class ShareEntry:
    name: str
    path: str
    description: Optional[str]
    protocol: str  # 'SMB' or 'NFS' or 'UNKNOWN'
    permissions: Optional[str] = None
    is_public: bool = False


# --- permission helpers ---

def _get_windows_permissions(path: str) -> Tuple[Optional[str], bool]:
    """Use icacls to get ACL summary. Return (summary_text, is_public)
    is_public True if 'Everyone' or localized equivalent is present in ACL.
    """
    try:
        # icacls outputs lines with principals and rights
        proc = subprocess.run(['icacls', path], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
        out = proc.stdout.strip()
        if not out:
            return None, False
        # look for lines containing principals
        # join lines for compactness
        joined = ' | '.join([ln.strip() for ln in out.splitlines() if ln.strip()])
        lowered = joined.lower()
        # common public identifiers
        public_tokens = ('everyone', 'tout le monde', 'utilisateurs', 'users', 'authenticated users', 'all users')
        is_public = any(tok in lowered for tok in public_tokens)
        return joined, is_public
    except Exception as e:
        logger.debug('icacls failed for %s: %s', path, e)
        return None, False


def _get_linux_permissions(path: str) -> Tuple[Optional[str], bool]:
    try:
        st = os.stat(path)
        mode = st.st_mode
        perms = stat.filemode(mode)
        # pwd/grp are Unix-specific; import lazily and fall back to numeric ids
        try:
            import pwd as _pwd, grp as _grp
            owner = _pwd.getpwuid(st.st_uid).pw_name
        except Exception:
            owner = str(st.st_uid)
        try:
            import grp as _grp2
            group = _grp2.getgrgid(st.st_gid).gr_name
        except Exception:
            group = str(st.st_gid)
        # determine if others have write/read
        others_write = bool(mode & stat.S_IWOTH)
        others_read = bool(mode & stat.S_IROTH)
        is_public = others_read or others_write
        summary = f"{perms} ({owner}:{group})"
        return summary, is_public
    except Exception as e:
        logger.debug('stat failed for %s: %s', path, e)
        return None, False


# --- share discovery ---

def _windows_shares() -> List[ShareEntry]:
    shares: List[ShareEntry] = []
    try:
        ps_cmd = "Get-SmbShare | Select-Object Name,Path,Description | ConvertTo-Json"
        proc = subprocess.run(['powershell', '-NoProfile', '-Command', ps_cmd], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=5)
        out = proc.stdout.strip()
        if not out:
            return shares
        import json
        parsed = json.loads(out)
        items = parsed if isinstance(parsed, list) else [parsed]
        for it in items:
            name = it.get('Name')
            path = it.get('Path')
            desc = it.get('Description')
            perm, public = _get_windows_permissions(path) if path else (None, False)
            shares.append(ShareEntry(name=name or '', path=path or '', description=desc or '', protocol='SMB', permissions=perm, is_public=public))
    except Exception as e:
        logger.debug('Get-SmbShare failed: %s', e)
    return shares


def _linux_samba_shares() -> List[ShareEntry]:
    shares: List[ShareEntry] = []
    smb_conf = '/etc/samba/smb.conf'
    if os.path.exists(smb_conf):
        try:
            # naive parsing: find sections [name] and look for path/description
            section_re = re.compile(r'^\s*\[(.+?)\]\s*$')
            keyval_re = re.compile(r'^\s*([\w-]+)\s*=\s*(.*)$')
            current = None
            props = {}
            with open(smb_conf, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    msec = section_re.match(line)
                    if msec:
                        if current and 'path' in props:
                            pth = props.get('path','')
                            perm, public = _get_linux_permissions(pth) if pth else (None, False)
                            shares.append(ShareEntry(name=current, path=pth, description=props.get('comment',''), protocol='SMB', permissions=perm, is_public=public))
                        current = msec.group(1)
                        props = {}
                        continue
                    mkv = keyval_re.match(line)
                    if mkv and current:
                        k = mkv.group(1).lower()
                        v = mkv.group(2).strip()
                        props[k] = v
                # final section
                if current and 'path' in props:
                    pth = props.get('path','')
                    perm, public = _get_linux_permissions(pth) if pth else (None, False)
                    shares.append(ShareEntry(name=current, path=pth, description=props.get('comment',''), protocol='SMB', permissions=perm, is_public=public))
        except Exception as e:
            logger.debug('Parsing smb.conf failed: %s', e)
    else:
        # try testparm -s
        try:
            proc = subprocess.run(['testparm', '-s'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
            out = proc.stdout
            # sections like [share]
            for m in re.finditer(r'^\s*\[(.+?)\]\s*$', out, flags=re.MULTILINE):
                name = m.group(1)
                # simple: try to find 'path = ' after the section
                sec_start = m.end()
                sec_tail = out[sec_start:sec_start+1000]
                mpath = re.search(r'path\s*=\s*(.+)', sec_tail)
                mcomment = re.search(r'comment\s*=\s*(.+)', sec_tail)
                path = mpath.group(1).strip() if mpath else ''
                comment = mcomment.group(1).strip() if mcomment else ''
                perm, public = _get_linux_permissions(path) if path else (None, False)
                if path:
                    shares.append(ShareEntry(name=name, path=path, description=comment, protocol='SMB', permissions=perm, is_public=public))
        except Exception:
            pass
    return shares


def _linux_nfs_exports() -> List[ShareEntry]:
    shares: List[ShareEntry] = []
    exports = '/etc/exports'
    if os.path.exists(exports):
        try:
            with open(exports, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    # format: /path client(options)
                    parts = line.split()
                    if parts:
                        path = parts[0]
                        name = path
                        perm, public = _get_linux_permissions(path) if path else (None, False)
                        shares.append(ShareEntry(name=name, path=path, description='NFS export', protocol='NFS', permissions=perm, is_public=public))
        except Exception as e:
            logger.debug('Parsing /etc/exports failed: %s', e)
    return shares


def list_local_shares() -> List[ShareEntry]:
    entries: List[ShareEntry] = []
    if sys.platform.startswith('win'):
        entries = _windows_shares()
    else:
        entries = _linux_samba_shares()
        # add NFS exports if present
        entries.extend(_linux_nfs_exports())
    return entries
