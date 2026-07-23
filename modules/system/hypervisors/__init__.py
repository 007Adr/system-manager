"""Agnostic hypervisor provider layer.

Normalized abstraction over multiple hypervisors (Proxmox VE, Hyper-V,
VirtualBox, VMware Workstation, KVM/libvirt). Each provider implements
the same :class:`~modules.system.hypervisors.base.HypervisorProvider`
interface; :mod:`modules.system.hypervisors.registry` detects which ones
are usable and routes generic calls by ``provider_id``.

Everything here is best-effort and Qt-free: public functions never
raise, they return ``[{'error': ...}]`` / ``{'success': False, ...}``
dicts like the existing ``modules/system/proxmox.py`` conventions.
"""
