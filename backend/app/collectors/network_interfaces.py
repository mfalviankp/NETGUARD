"""Windows IP Helper collector. Reads adapter configuration; never invokes a shell.
Reference: https://learn.microsoft.com/windows/win32/api/iptypes/ns-iptypes-ip_adapter_addresses_lh
"""
import ctypes as C
import ipaddress
import socket
import sys

U32 = C.c_uint32
PTR = C.c_void_p


class SocketAddress(C.Structure):
    _fields_ = [("pointer", PTR), ("length", C.c_int)]


class AddressNode(C.Structure):
    _fields_ = [("alignment", C.c_uint64), ("next", PTR), ("address", SocketAddress)]


class Unicast(C.Structure):
    _fields_ = AddressNode._fields_ + [
        ("prefix_origin", C.c_int), ("suffix_origin", C.c_int), ("dad_state", C.c_int),
        ("valid", U32), ("preferred", U32), ("lease", U32), ("prefix_length", C.c_ubyte),
    ]


class Adapter(C.Structure):
    _fields_ = [
        ("length", U32), ("index", U32), ("next", PTR), ("name", C.c_char_p),
        ("unicast", PTR), ("anycast", PTR), ("multicast", PTR), ("dns", PTR),
        ("suffix", C.c_wchar_p), ("description", C.c_wchar_p), ("friendly", C.c_wchar_p),
        ("physical", C.c_ubyte * 8), ("physical_length", U32), ("flags", U32),
        ("mtu", U32), ("kind", U32), ("oper_status", C.c_int), ("ipv6_index", U32),
        ("zones", U32 * 16), ("prefix", PTR), ("tx_speed", C.c_uint64), ("rx_speed", C.c_uint64),
        ("wins", PTR), ("gateway", PTR),
    ]


def _ip(address):
    if not address.pointer or address.length < 8:
        return None
    raw = C.string_at(address.pointer, address.length)
    family = int.from_bytes(raw[:2], "little")
    if family == socket.AF_INET:
        return socket.inet_ntop(socket.AF_INET, raw[4:8])
    if family == socket.AF_INET6 and len(raw) >= 28:
        return socket.inet_ntop(socket.AF_INET6, raw[8:24])
    return None


def _addresses(pointer):
    result = []
    while pointer:
        node = C.cast(pointer, C.POINTER(AddressNode)).contents
        address = _ip(node.address)
        if address:
            result.append(address)
        pointer = node.next
    return result


def get_interfaces():
    if sys.platform != "win32":
        raise RuntimeError("Local interface collection currently supports Windows only")
    api = C.WinDLL("iphlpapi.dll")
    api.GetAdaptersAddresses.argtypes = [U32, U32, PTR, PTR, C.POINTER(U32)]
    api.GetAdaptersAddresses.restype = U32
    size = U32(15000)
    for _ in range(3):
        buffer = C.create_string_buffer(size.value)
        result = api.GetAdaptersAddresses(0, 0x80, None, buffer, C.byref(size))
        if result == 111:
            continue
        if result == 232:
            return []
        if result:
            raise OSError(result, "GetAdaptersAddresses failed")
        break
    else:
        raise RuntimeError("Adapter configuration changed repeatedly; retry")
    interfaces = []
    pointer = C.addressof(buffer)
    while pointer:
        item = C.cast(pointer, C.POINTER(Adapter)).contents
        addresses = []
        current = item.unicast
        while current:
            node = C.cast(current, C.POINTER(Unicast)).contents
            address = _ip(node.address)
            if address:
                maximum = 32 if ":" not in address else 128
                prefix = int(node.prefix_length)
                if prefix <= maximum:
                    network = ipaddress.ip_interface(f"{address}/{prefix}")
                    addresses.append({"ip_address": address, "prefix_length": prefix, "netmask": str(network.netmask), "network": str(network.network), "family": "IPv4" if maximum == 32 else "IPv6"})
            current = node.next
        mac = ":".join(f"{byte:02X}" for byte in item.physical[:item.physical_length]) if item.physical_length == 6 else None
        interfaces.append({
            "index": item.index, "name": item.friendly or "Unknown",
            "description": item.description or "", "mac_address": mac,
            "is_up": item.oper_status == 1, "interface_type": {6: "ethernet", 71: "wifi", 24: "loopback", 131: "tunnel"}.get(item.kind, "other"),
            "mtu": item.mtu, "dhcp_enabled": bool(item.flags & 4),
            "transmit_speed_bps": item.tx_speed, "receive_speed_bps": item.rx_speed,
            "addresses": addresses, "dns_servers": _addresses(item.dns),
            "gateways": _addresses(item.gateway) if item.length >= C.sizeof(Adapter) else [],
        })
        pointer = item.next
    return interfaces


def resolve_mac(ip_address, source_ip):
    """Active ARP; callers must validate the isolated lab interface first."""
    api = C.WinDLL("iphlpapi.dll")
    api.SendARP.argtypes = [U32, U32, PTR, C.POINTER(U32)]
    api.SendARP.restype = U32
    physical = (U32 * 2)()
    length = U32(8)
    destination = int.from_bytes(socket.inet_aton(ip_address), "little")
    source = int.from_bytes(socket.inet_aton(source_ip), "little")
    result = api.SendARP(destination, source, physical, C.byref(length))
    if result in {31, 67, 1168}:
        return None
    if result:
        raise OSError(result, "SendARP failed")
    if length.value != 6:
        return None
    return ":".join(f"{byte:02X}" for byte in C.string_at(physical, 6))
