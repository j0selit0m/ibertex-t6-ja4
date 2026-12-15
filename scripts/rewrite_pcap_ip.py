#!/usr/bin/env python3
"""Reescribe direcciones IP en un archivo PCAP estándar preservando exactamente `ip.len`
y recalculando los checksums IPv4, TCP y UDP sobre los bytes reales del paquete IP.

Motivo: `tcprewrite --fixcsum` presenta un bug conocido con tramas Ethernet de 60 bytes
que contienen padding de capa 2 (sobreescribe `ip.len` incluyendo el trailer Ethernet,
corrompiendo los números de secuencia TCP siguientes como el ClientHello TLS).
"""
import argparse
import ipaddress
import socket
import struct
from pathlib import Path


def ones_complement_sum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def ipv4_checksum(header: bytes) -> int:
    # Poner campo checksum (bytes 10..12) a cero
    hdr = header[:10] + b"\x00\x00" + header[12:]
    return (~ones_complement_sum(hdr)) & 0xFFFF


def transport_checksum(src_ip: bytes, dst_ip: bytes, proto: int, segment: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, proto, len(segment))
    total = ones_complement_sum(pseudo) + ones_complement_sum(segment)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    csum = (~total) & 0xFFFF
    if proto == 17 and csum == 0:
        csum = 0xFFFF
    return csum


def rewrite_pcap(in_path: Path, out_path: Path, map_from: str, map_to: str) -> int:
    old_ip_bytes = ipaddress.IPv4Address(map_from).packed
    new_ip_bytes = ipaddress.IPv4Address(map_to).packed

    raw = in_path.read_bytes()
    if len(raw) < 24:
        raise ValueError(f"PCAP demasiado corto: {in_path}")

    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(f"Formato no soportado (se esperaba pcap clásico): {in_path}")

    linktype = struct.unpack(endian + "I", raw[20:24])[0]
    if linktype != 1:
        raise ValueError(f"Linktype {linktype} != Ethernet (1) en {in_path}")

    out = bytearray(raw[:24])
    pos = 24
    pkt_count = 0
    modified = 0

    while pos + 16 <= len(raw):
        pkt_hdr = raw[pos : pos + 16]
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", pkt_hdr)
        pos += 16
        pkt_data = bytearray(raw[pos : pos + incl_len])
        pos += incl_len
        pkt_count += 1

        if len(pkt_data) >= 34:
            eth_type = struct.unpack("!H", pkt_data[12:14])[0]
            ip_off = 14
            if eth_type == 0x8100 and len(pkt_data) >= 38:  # 802.1Q VLAN
                eth_type = struct.unpack("!H", pkt_data[16:18])[0]
                ip_off = 18

            if eth_type == 0x0800 and len(pkt_data) >= ip_off + 20:
                ver_ihl = pkt_data[ip_off]
                version = ver_ihl >> 4
                ihl = (ver_ihl & 0x0F) * 4
                if version == 4 and ihl >= 20 and len(pkt_data) >= ip_off + ihl:
                    ip_total_len = struct.unpack("!H", pkt_data[ip_off + 2 : ip_off + 4])[0]
                    proto = pkt_data[ip_off + 9]
                    src = bytes(pkt_data[ip_off + 12 : ip_off + 16])
                    dst = bytes(pkt_data[ip_off + 16 : ip_off + 20])
                    changed = False
                    if src == old_ip_bytes:
                        pkt_data[ip_off + 12 : ip_off + 16] = new_ip_bytes
                        changed = True
                    if dst == old_ip_bytes:
                        pkt_data[ip_off + 16 : ip_off + 20] = new_ip_bytes
                        changed = True

                    if changed:
                        modified += 1
                        new_ip_csum = ipv4_checksum(bytes(pkt_data[ip_off : ip_off + ihl]))
                        struct.pack_into("!H", pkt_data, ip_off + 10, new_ip_csum)

                        l4_off = ip_off + ihl
                        l4_len = ip_total_len - ihl
                        if l4_len > 0 and ip_off + ip_total_len <= len(pkt_data):
                            new_src = bytes(pkt_data[ip_off + 12 : ip_off + 16])
                            new_dst = bytes(pkt_data[ip_off + 16 : ip_off + 20])
                            if proto == 6 and l4_len >= 20:  # TCP
                                pkt_data[l4_off + 16 : l4_off + 18] = b"\x00\x00"
                                csum = transport_checksum(new_src, new_dst, 6, bytes(pkt_data[l4_off : l4_off + l4_len]))
                                struct.pack_into("!H", pkt_data, l4_off + 16, csum)
                            elif proto == 17 and l4_len >= 8:  # UDP
                                pkt_data[l4_off + 6 : l4_off + 8] = b"\x00\x00"
                                csum = transport_checksum(new_src, new_dst, 17, bytes(pkt_data[l4_off : l4_off + l4_len]))
                                struct.pack_into("!H", pkt_data, l4_off + 6, csum)

        out.extend(pkt_hdr)
        out.extend(pkt_data)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(out))
    print(f"[rewrite_pcap_ip] {in_path.name}: {pkt_count} paquetes ({modified} reescritos {map_from} -> {map_to}) -> {out_path}")
    return modified


def main():
    parser = argparse.ArgumentParser(description="Reescritor seguro de IPs en PCAP sin corromper ip.len")
    parser.add_argument("--infile", type=Path, required=True)
    parser.add_argument("--outfile", type=Path, required=True)
    parser.add_argument("--from-ip", required=True)
    parser.add_argument("--to-ip", required=True)
    args = parser.parse_args()
    rewrite_pcap(args.infile, args.outfile, args.from_ip, args.to_ip)


if __name__ == "__main__":
    main()
