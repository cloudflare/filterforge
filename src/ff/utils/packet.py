from scapy.all import IP, SCTP, TCP, UDP, Ether, IPv6, Raw
from scapy.packet import Packet

from ff.constants.pkt import (
    LINK_ETHERNET,
    LINK_RAW,
    HeaderLength,
    IPType,
    IPVersion,
    Protocol,
    pkt_cstruct,
)


def to_packet(raw_bytes: bytes, link_type: str = LINK_ETHERNET) -> Packet:
    """Convert raw packet bytes to a Scapy packet object with proper layer dissection.

    Manually constructs Scapy layers for Ethernet, IPv4/IPv6, and TCP/UDP/SCTP
    to ensure proper display of all header fields.

    Args:
        raw_bytes: The raw packet bytes
        link_type: "ethernet" (with Ethernet header) or "raw" (IP header at offset 0)

    Returns:
        Packet: The assembled Scapy packet.
    """
    if link_type == LINK_RAW:
        return _ip_packet(raw_bytes=raw_bytes)

    if len(raw_bytes) < HeaderLength.ETHERNET.value:
        return Raw(raw_bytes)

    # Parse Ethernet header
    dst_mac = ":".join(f"{b:02x}" for b in raw_bytes[0:6])
    src_mac = ":".join(f"{b:02x}" for b in raw_bytes[6:12])
    ethertype = (raw_bytes[12] << 8) | raw_bytes[13]

    eth = Ether(dst=dst_mac, src=src_mac, type=ethertype)
    payload_start = HeaderLength.ETHERNET.value

    pkt = None
    next_start = 0

    match ethertype:
        case IPType.IPv4.value:
            pkt, next_start = _ipv4(raw_bytes=raw_bytes, offset=payload_start)
            proto = pkt.proto if pkt else None
        case IPType.IPv6.value:
            pkt, next_start = _ipv6(raw_bytes=raw_bytes, offset=payload_start)
            proto = pkt.nh if pkt else None
        case _:
            try:
                pkt = Ether(raw_bytes)
                return pkt
            except Exception:
                pass

            return Raw(raw_bytes)

    if pkt is None or proto is None:
        return Raw(raw_bytes)

    return _assemble_layers(
        raw_bytes=raw_bytes,
        ip_layer=pkt,
        next_offset=next_start,
        protocol=proto,
        base_layer=eth,
    )


def _ip_packet(raw_bytes: bytes) -> Packet:
    """Parse a raw IP packet (no Ethernet header).

    Args:
        raw_bytes: The raw packet bytes.

    Returns:
        Packet: The assembled Scapy packet.
    """
    if len(raw_bytes) < HeaderLength.IPv4_MIN.value:
        return Raw(raw_bytes)

    version = (raw_bytes[0] >> 4) & 0x0F
    pkt = None
    next_start = 0

    match version:
        case IPVersion.IPv4_RAW.value:
            pkt, next_start = _ipv4(raw_bytes=raw_bytes, offset=0)
            proto = pkt.proto if pkt else None
        case IPVersion.IPv6_RAW.value:
            pkt, next_start = _ipv6(raw_bytes=raw_bytes, offset=0)
            proto = pkt.nh if pkt else None
        case _:
            return Raw(raw_bytes)

    if pkt is None or proto is None:
        return Raw(raw_bytes)

    return _assemble_layers(
        raw_bytes=raw_bytes,
        ip_layer=pkt,
        next_offset=next_start,
        protocol=proto,
    )


def _ipv4(raw_bytes: bytes, offset: int) -> tuple[None, int] | tuple[IP, int]:
    """Parse IPv4 header from raw bytes and return (IP packet, next offset).

    Args:
        raw_bytes: The raw packet bytes.
        offset: The offset of the IP header starting position.

    Returns:
        tuple[None, int] | tuple[IP, int]: The `IP` packet and the offset for the packet payload.
    """
    if offset + HeaderLength.IPv4_MIN.value > len(raw_bytes):
        return None, offset

    hdr = pkt_cstruct.ipv4(raw_bytes[offset:])
    ihl = (hdr.version_ihl & 0x0F) * 4

    if offset + ihl > len(raw_bytes):
        return None, offset

    ip_pkt = IP(
        version=(hdr.version_ihl >> 4) & 0x0F,
        ihl=hdr.version_ihl & 0x0F,
        tos=hdr.tos,
        len=hdr.len,
        id=hdr.id,
        flags=(hdr.flags_frag >> 13) & 0x07,
        frag=hdr.flags_frag & 0x1FFF,
        ttl=hdr.ttl,
        proto=hdr.proto,
        chksum=hdr.chksum,
        src=".".join(str(b) for b in hdr.src),
        dst=".".join(str(b) for b in hdr.dst),
    )

    return ip_pkt, offset + ihl


def _ipv6(raw_bytes: bytes, offset: int) -> tuple[None, int] | tuple[IPv6, int]:
    """Parse IPv6 header from raw bytes and return (IPv6 packet, next offset).

    Args:
        raw_bytes: The raw packet bytes.
        offset: The offset of the IP header starting position.

    Returns:
        tuple[None, int] | tuple[IPv6, int]: The `IPv6` packet and the offset for the packet payload.
    """
    if offset + HeaderLength.IPv6.value > len(raw_bytes):
        return None, offset

    hdr = pkt_cstruct.ipv6(raw_bytes[offset:])

    ip6_pkt = IPv6(
        version=(hdr.version_tc_fl >> 28) & 0x0F,
        tc=(hdr.version_tc_fl >> 20) & 0xFF,
        fl=hdr.version_tc_fl & 0xFFFFF,
        plen=hdr.plen,
        nh=hdr.nh,
        hlim=hdr.hlim,
        src=_format_ipv6(addr=hdr.src),
        dst=_format_ipv6(addr=hdr.dst),
    )

    return ip6_pkt, offset + HeaderLength.IPv6.value


def _format_ipv6(addr: bytes) -> str:
    """Format 16 bytes as IPv6 address.

    Args:
        addr: The raw bytes of the IPv6 address.

    Returns:
        str: The `:` delimited IPv6 address.
    """
    parts = [f"{(addr[i] << 8) | addr[i + 1]:x}" for i in range(0, 16, 2)]
    return ":".join(parts)


def _assemble_layers(
    raw_bytes: bytes,
    ip_layer: IP | IPv6,
    next_offset: int,
    protocol: int,
    base_layer: Packet | None = None,
) -> Packet:
    """Assemble packet layers: base + IP + transport + payload.

    Args:
        raw_bytes: The raw packet bytes.
        ip_layer: The parsed IP layer (IPv4 or IPv6).
        next_offset: The offset after the IP header.
        protocol: The protocol number for transport layer parsing.
        base_layer: Optional base layer (e.g., Ethernet) to prepend.

    Returns:
        Packet: The assembled Scapy packet.
    """
    result = base_layer / ip_layer if base_layer else ip_layer

    transport_pkt = _parse_transport(raw_bytes=raw_bytes, offset=next_offset, protocol=protocol)
    if transport_pkt:
        return result / transport_pkt

    if next_offset < len(raw_bytes):
        return result / Raw(raw_bytes[next_offset:])

    return result


def _parse_transport(raw_bytes: bytes, offset: int, protocol: int) -> TCP | UDP | SCTP | None:
    """Parse transport layer from raw bytes.

    Args:
        raw_bytes: The raw packet bytes.
        offset: Offset of the packet payload.
        protocol: The protocol to parse the given `raw_bytes` as.

    Returns:
        Any of the implemented protocols as scapy packets, or None if protocol is not supported.
    """
    match protocol:
        case Protocol.TCP.value:
            return _tcp(raw_bytes=raw_bytes, offset=offset)
        case Protocol.UDP.value:
            return _udp(raw_bytes=raw_bytes, offset=offset)
        case Protocol.SCTP.value:
            return _sctp(raw_bytes=raw_bytes, offset=offset)
        case _:
            return None


def _tcp(raw_bytes: bytes, offset: int) -> TCP | None:
    """Parse TCP header from raw bytes.

    Args:
        raw_bytes: The raw packet bytes.
        offset: Offset of the packet payload.

    Returns:
        TCP: The scapy `TCP` object for the packet, or `None` if we couldn't parse it as such.
    """
    tcp_data = raw_bytes[offset:]
    if len(tcp_data) < HeaderLength.TCP_MIN.value:
        return None

    hdr = pkt_cstruct.tcp(tcp_data)
    dataofs = (hdr.dataofs_reserved >> 4) & 0x0F
    reserved = (hdr.dataofs_reserved >> 1) & 0x07
    flags = ((hdr.dataofs_reserved & 0x01) << 8) | hdr.flags

    tcp_pkt = TCP(
        sport=hdr.sport,
        dport=hdr.dport,
        seq=hdr.seq,
        ack=hdr.ack,
        dataofs=dataofs,
        reserved=reserved,
        flags=flags,
        window=hdr.window,
        chksum=hdr.chksum,
        urgptr=hdr.urgptr,
    )

    header_len = max(HeaderLength.TCP_MIN.value, dataofs * 4)
    if len(tcp_data) > header_len:
        return tcp_pkt / Raw(tcp_data[header_len:])

    return tcp_pkt


def _udp(raw_bytes: bytes, offset: int) -> UDP | None:
    """Parse UDP header from raw bytes.

    Args:
        raw_bytes: The raw packet bytes.
        offset: Offset of the packet payload.

    Returns:
        UDP: The scapy `UDP` object for the packet, or `None` if we couldn't parse it as such.
    """
    udp_data = raw_bytes[offset:]
    if len(udp_data) < HeaderLength.UDP.value:
        return None

    hdr = pkt_cstruct.udp(udp_data)

    udp_pkt = UDP(
        sport=hdr.sport,
        dport=hdr.dport,
        len=hdr.len,
        chksum=hdr.chksum,
    )

    if len(udp_data) > HeaderLength.UDP.value:
        return udp_pkt / Raw(udp_data[HeaderLength.UDP.value :])

    return udp_pkt


def _sctp(raw_bytes: bytes, offset: int) -> SCTP | None:
    """Parse SCTP header from raw bytes.

    Args:
        raw_bytes: The raw packet bytes.
        offset: Offset of the packet payload.

    Returns:
        SCTP: The scapy `SCTP` object for the packet, or `None` if we couldn't parse it as such.
    """
    sctp_data = raw_bytes[offset:]
    if len(sctp_data) < HeaderLength.SCTP.value:
        return None

    hdr = pkt_cstruct.sctp(sctp_data)

    sctp_pkt = SCTP(
        sport=hdr.sport,
        dport=hdr.dport,
        tag=hdr.tag,
        chksum=hdr.chksum,
    )

    if len(sctp_data) > HeaderLength.SCTP.value:
        return sctp_pkt / Raw(sctp_data[HeaderLength.SCTP.value :])

    return sctp_pkt
