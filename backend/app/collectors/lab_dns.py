"""PTR lookup against a DNS server inside the isolated lab only."""
import ipaddress
import os
import socket
import struct


def decode_name(packet, offset, depth=0):
    if depth > 16:
        raise ValueError("DNS compression loop")
    labels = []
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            return ".".join(labels), offset
        if size & 0xC0 == 0xC0:
            if offset >= len(packet):
                raise ValueError("Truncated DNS pointer")
            target = ((size & 0x3F) << 8) | packet[offset]
            name, _ = decode_name(packet, target, depth + 1)
            return ".".join(labels + [name]), offset + 1
        if size > 63 or offset + size > len(packet):
            raise ValueError("Invalid DNS label")
        labels.append(packet[offset:offset + size].decode("ascii"))
        offset += size
    raise ValueError("Truncated DNS name")


def lab_hostname(ip, interface):
    network = ipaddress.ip_network("192.168.50.0/24")
    servers = [server for server in interface.get("dns_servers", []) if ipaddress.ip_address(server) in network]
    if not servers or ipaddress.ip_address(ip) not in network or ipaddress.ip_address(interface["source_ip"]) not in network:
        return None
    name = ipaddress.ip_address(ip).reverse_pointer
    query_name = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + bytes([0])
    identifier = int.from_bytes(os.urandom(2), "big")
    query = struct.pack("!6H", identifier, 0x100, 1, 0, 0, 0) + query_name + struct.pack("!HH", 12, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.4)
            sock.bind((interface["source_ip"], 0))
            sock.connect((servers[0], 53))
            sock.send(query)
            packet = sock.recv(4096)
        response_id, flags, questions, answers, _, _ = struct.unpack("!6H", packet[:12])
        if response_id != identifier or not flags & 0x8000 or flags & 0xF or flags & 0x200:
            return None
        offset = 12
        for _ in range(questions):
            _, offset = decode_name(packet, offset)
            offset += 4
        for _ in range(answers):
            _, offset = decode_name(packet, offset)
            record_type, record_class, _, length = struct.unpack("!HHIH", packet[offset:offset + 10])
            offset += 10
            if offset + length > len(packet):
                return None
            if record_type == 12 and record_class == 1:
                return decode_name(packet, offset)[0][:255] or None
            offset += length
    except (OSError, ValueError, UnicodeError, struct.error):
        return None
    return None
