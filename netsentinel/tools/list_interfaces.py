"""List capture interfaces: python -m netsentinel.tools.list_interfaces"""
from scapy.all import conf

for i in conf.ifaces.values():
    print(f"{i.name!s:40} ip={getattr(i, 'ip', '')!s:16} desc={getattr(i, 'description', '')}")
