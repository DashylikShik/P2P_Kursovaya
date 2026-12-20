"""Addresses for a controlled lab network."""
from ipaddress import IPv4Address, IPv4Network

LAB_NETWORKS = tuple(map(IPv4Network, ('127.0.0.0/8', '10.0.0.0/8',
                                      '172.16.0.0/12', '192.168.0.0/16')))

def lab_host(value):
    if not isinstance(value, str):
        return False
    try:
        ip = IPv4Address(value)
    except ValueError:
        return False
    return any(ip in net for net in LAB_NETWORKS)
