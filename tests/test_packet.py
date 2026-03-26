from scapy.all import IP, SCTP, TCP, UDP, Ether, IPv6, Raw

from ff.utils.packet import (
    _assemble_layers,
    _ipv4,
    _ipv6,
    _parse_transport,
    _sctp,
    _tcp,
    _udp,
    to_packet,
)


class TestRawToScapyPacket:
    def test_ethernet_ipv4_tcp(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"  # dst MAC
            "6b75736a6573"  # src MAC
            "0800"  # ethertype IPv4
            "45000028"  # IPv4: version/IHL, TOS, length
            "00010000"  # IPv4: ID, flags/fragment
            "40067cf8"  # IPv4: TTL, proto(TCP), checksum
            "0d212125"  # IPv4: src 13.33.33.37
            "0d212126"  # IPv4: dst 13.33.33.38
            "0050"  # TCP: sport 80
            "1f90"  # TCP: dport 8080
            "00000001"  # TCP: seq
            "00000000"  # TCP: ack
            "5002"  # TCP: offset/flags
            "2000"  # TCP: window
            "0000"  # TCP: checksum
            "0000"  # TCP: urgent
        )

        pkt = to_packet(raw_bytes)

        assert Ether in pkt
        assert IP in pkt
        assert TCP in pkt
        assert pkt[IP].src == "13.33.33.37"
        assert pkt[IP].dst == "13.33.33.38"
        assert pkt[TCP].sport == 80
        assert pkt[TCP].dport == 8080

    def test_ethernet_ipv4_udp(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"
            "6b75736a6573"
            "0800"
            "45000020"
            "00010000"
            "401179f8"  # proto UDP (0x11)
            "0d212125"
            "0d212126"
            "0035"  # UDP: sport 53
            "1f90"  # UDP: dport 8080
            "000c"  # UDP: length
            "0000"  # UDP: checksum
            "74657374"  # payload "test"
        )

        pkt = to_packet(raw_bytes)

        assert Ether in pkt
        assert IP in pkt
        assert UDP in pkt
        assert pkt[IP].src == "13.33.33.37"
        assert pkt[UDP].sport == 53
        assert pkt[UDP].dport == 8080
        assert Raw in pkt
        assert pkt[Raw].load == b"test"

    def test_ethernet_ipv4_sctp(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"
            "6b75736a6573"
            "0800"
            "45000028"
            "00010000"
            "40847cf0"  # proto SCTP (0x84)
            "0d212125"
            "0d212126"
            "0050"  # SCTP: sport 80
            "1f90"  # SCTP: dport 8080
            "00000001"  # SCTP: tag
            "00000000"  # SCTP: checksum
        )

        pkt = to_packet(raw_bytes)

        assert Ether in pkt
        assert IP in pkt
        assert SCTP in pkt
        assert pkt[IP].src == "13.33.33.37"
        assert pkt[SCTP].sport == 80
        assert pkt[SCTP].dport == 8080

    def test_ethernet_ipv6_tcp(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"
            "6b75736a6573"
            "86dd"  # ethertype IPv6
            "60000000"  # IPv6: version/TC/FL
            "0014"  # IPv6: payload length
            "06"  # IPv6: next header TCP
            "40"  # IPv6: hop limit
            "20010db8000000000000000000000001"  # IPv6: src
            "20010db8000000000000000000000002"  # IPv6: dst
            "0050"  # TCP: sport 80
            "1f90"  # TCP: dport 8080
            "00000001"
            "00000000"
            "5002"
            "2000"
            "0000"
            "0000"
        )

        pkt = to_packet(raw_bytes)

        assert Ether in pkt
        assert IPv6 in pkt
        assert TCP in pkt
        assert pkt[IPv6].src == "2001:db8::1"
        assert pkt[IPv6].dst == "2001:db8::2"
        assert pkt[TCP].sport == 80

    def test_ethernet_ipv6_udp(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"
            "6b75736a6573"
            "86dd"
            "60000000"
            "0010"  # payload length
            "11"  # next header UDP
            "40"
            "20010db8000000000000000000000001"
            "20010db8000000000000000000000002"
            "0035"  # UDP: sport 53
            "1f90"  # UDP: dport 8080
            "0008"  # UDP: length
            "0000"  # UDP: checksum
        )

        pkt = to_packet(raw_bytes)

        assert Ether in pkt
        assert IPv6 in pkt
        assert UDP in pkt
        assert pkt[UDP].sport == 53

    def test_raw_ipv4_tcp(self):
        raw_bytes = bytes.fromhex("450000280001000040067cf80d2121250d21212600501f9000000001000000005002200000000000")

        pkt = to_packet(raw_bytes, link_type="raw")

        assert Ether not in pkt
        assert IP in pkt
        assert TCP in pkt
        assert pkt[IP].src == "13.33.33.37"
        assert pkt[TCP].sport == 80

    def test_raw_ipv6_tcp(self):
        raw_bytes = bytes.fromhex(
            "60000000"
            "0014"
            "06"
            "40"
            "20010db8000000000000000000000001"
            "20010db8000000000000000000000002"
            "0050"
            "1f90"
            "00000001"
            "00000000"
            "5002"
            "2000"
            "0000"
            "0000"
        )

        pkt = to_packet(raw_bytes, link_type="raw")

        assert Ether not in pkt
        assert IPv6 in pkt
        assert TCP in pkt
        assert pkt[IPv6].src == "2001:db8::1"

    def test_too_short_ethernet(self):
        raw_bytes = b"\x00\x01\x02\x03\x04"

        pkt = to_packet(raw_bytes)

        assert Raw in pkt
        assert pkt[Raw].load == raw_bytes

    def test_too_short_raw_ip(self):
        raw_bytes = b"\x45\x00\x00\x10"

        pkt = to_packet(raw_bytes, link_type="raw")

        assert Raw in pkt

    def test_ipv4_with_raw_payload(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"
            "6b75736a6573"
            "0800"
            "45000018"  # short length, no transport
            "00010000"
            "40FF7cf8"  # proto 0xFF (unknown)
            "0d212125"
            "0d212126"
            "deadbeef"  # raw payload
        )

        pkt = to_packet(raw_bytes)

        assert Ether in pkt
        assert IP in pkt
        assert Raw in pkt
        assert b"\xde\xad\xbe\xef" in bytes(pkt[Raw])

    def test_unknown_ethertype_fallback(self):
        raw_bytes = bytes.fromhex(
            "76616e535254"
            "6b75736a6573"
            "9999"  # unknown ethertype
            "deadbeef"
        )

        pkt = to_packet(raw_bytes)

        assert pkt is not None


class TestParseIPv4:
    def test_valid_ipv4_minimal(self):
        raw_bytes = bytes.fromhex(
            "45000014"  # version/IHL, TOS, length
            "00010000"  # ID, flags/fragment
            "40067cf8"  # TTL, proto, checksum
            "0d212125"  # src
            "0d212126"  # dst
        )

        ip_pkt, next_offset = _ipv4(raw_bytes, 0)

        assert ip_pkt is not None
        assert ip_pkt.src == "13.33.33.37"
        assert ip_pkt.dst == "13.33.33.38"
        assert ip_pkt.proto == 6  # TCP
        assert ip_pkt.ttl == 64
        assert next_offset == 20  # IHL=5 * 4 = 20

    def test_ipv4_with_options(self):
        raw_bytes = bytes.fromhex(
            "47000018"  # IHL=7 (28 bytes)
            "00010000"
            "40067cf8"
            "0d212125"
            "0d212126"
            "01020304"  # options (8 bytes)
            "05060708"
        )

        ip_pkt, next_offset = _ipv4(raw_bytes, 0)

        assert ip_pkt is not None
        assert ip_pkt.ihl == 7
        assert next_offset == 28

    def test_ipv4_too_short(self):
        raw_bytes = b"\x45\x00\x00\x14\x00\x01"

        ip_pkt, next_offset = _ipv4(raw_bytes, 0)

        assert ip_pkt is None
        assert next_offset == 0

    def test_ipv4_at_offset(self):
        raw_bytes = b"\x00" * 14 + bytes.fromhex("45000014000100004006c0a80d2121250d212126")

        ip_pkt, next_offset = _ipv4(raw_bytes, 14)

        assert ip_pkt is not None
        assert next_offset == 34  # 14 + 20


class TestParseIPv6:
    def test_valid_ipv6(self):
        raw_bytes = bytes.fromhex(
            "60000000"  # version/TC/FL
            "0000"  # payload length
            "06"  # next header
            "40"  # hop limit
            "20010db8000000000000000000000001"  # src
            "20010db8000000000000000000000002"  # dst
        )

        ip6_pkt, next_offset = _ipv6(raw_bytes, 0)

        assert ip6_pkt is not None
        assert ip6_pkt.src == "2001:db8::1"
        assert ip6_pkt.dst == "2001:db8::2"
        assert ip6_pkt.nh == 6  # TCP
        assert ip6_pkt.hlim == 64
        assert next_offset == 40

    def test_ipv6_too_short(self):
        raw_bytes = b"\x60\x00\x00\x00\x00\x00"

        ip6_pkt, next_offset = _ipv6(raw_bytes, 0)

        assert ip6_pkt is None
        assert next_offset == 0

    def test_ipv6_at_offset(self):
        raw_bytes = b"\x00" * 14 + bytes.fromhex(
            "600000000000064020010db800000000000000000000000120010db8000000000000000000000002"
        )

        ip6_pkt, next_offset = _ipv6(raw_bytes, 14)

        assert ip6_pkt is not None
        assert next_offset == 54  # 14 + 40


class TestParseTCP:
    def test_valid_tcp_minimal(self):
        raw_bytes = bytes.fromhex(
            "0050"  # sport 80
            "1f90"  # dport 8080
            "00000001"  # seq
            "00000000"  # ack
            "5002"  # offset/flags
            "2000"  # window
            "0000"  # checksum
            "0000"  # urgent
        )

        tcp_pkt = _tcp(raw_bytes, 0)

        assert tcp_pkt is not None
        assert tcp_pkt.sport == 80
        assert tcp_pkt.dport == 8080
        assert tcp_pkt.seq == 1
        assert tcp_pkt.dataofs == 5

    def test_tcp_with_payload(self):
        raw_bytes = bytes.fromhex("00501f90000000010000000050022000000000006b75736a657376616e535254")

        tcp_pkt = _tcp(raw_bytes, 0)

        assert tcp_pkt is not None
        assert Raw in tcp_pkt
        assert tcp_pkt[Raw].load == b"kusjesvanSRT"

    def test_tcp_too_short(self):
        raw_bytes = b"\x00\x50\x1f\x90"

        tcp_pkt = _tcp(raw_bytes, 0)

        assert tcp_pkt is None


class TestParseUDP:
    def test_valid_udp(self):
        raw_bytes = bytes.fromhex(
            "0035"  # sport 53
            "1f90"  # dport 8080
            "000c"  # length
            "0000"  # checksum
            "6b75736a657376616e535254"  # payload
        )

        udp_pkt = _udp(raw_bytes, 0)

        assert udp_pkt is not None
        assert udp_pkt.sport == 53
        assert udp_pkt.dport == 8080
        assert udp_pkt.len == 12
        assert Raw in udp_pkt
        assert udp_pkt[Raw].load == b"kusjesvanSRT"

    def test_udp_no_payload(self):
        raw_bytes = bytes.fromhex("00351f9000080000")

        udp_pkt = _udp(raw_bytes, 0)

        assert udp_pkt is not None
        assert Raw not in udp_pkt

    def test_udp_too_short(self):
        raw_bytes = b"\x00\x35"

        udp_pkt = _udp(raw_bytes, 0)

        assert udp_pkt is None


class TestParseSCTP:
    def test_valid_sctp(self):
        raw_bytes = bytes.fromhex(
            "0050"  # sport 80
            "1f90"  # dport 8080
            "00000001"  # tag
            "00000000"  # checksum
            "deadbeef"  # payload
        )

        sctp_pkt = _sctp(raw_bytes, 0)

        assert sctp_pkt is not None
        assert sctp_pkt.sport == 80
        assert sctp_pkt.dport == 8080
        assert sctp_pkt.tag == 1
        assert Raw in sctp_pkt
        assert sctp_pkt[Raw].load == b"\xde\xad\xbe\xef"

    def test_sctp_no_payload(self):
        raw_bytes = bytes.fromhex("00501f900000000100000000")

        sctp_pkt = _sctp(raw_bytes, 0)

        assert sctp_pkt is not None
        assert Raw not in sctp_pkt

    def test_sctp_too_short(self):
        raw_bytes = b"\x00\x50"

        sctp_pkt = _sctp(raw_bytes, 0)

        assert sctp_pkt is None


class TestParseTransport:
    def test_tcp_protocol(self):
        raw_bytes = bytes.fromhex("00501f9000000001000000005002200000000000")

        transport_pkt = _parse_transport(raw_bytes, 0, protocol=6)

        assert transport_pkt is not None
        assert TCP in transport_pkt

    def test_udp_protocol(self):
        raw_bytes = bytes.fromhex("00351f90000c0000")

        transport_pkt = _parse_transport(raw_bytes, 0, protocol=17)

        assert transport_pkt is not None
        assert UDP in transport_pkt

    def test_sctp_protocol(self):
        raw_bytes = bytes.fromhex("00501f900000000100000000")

        transport_pkt = _parse_transport(raw_bytes, 0, protocol=132)

        assert transport_pkt is not None
        assert SCTP in transport_pkt

    def test_unknown_protocol_returns_none(self):
        result = _parse_transport(b"test", 0, protocol=255)
        assert result is None


class TestAssemblePacketLayers:
    """Tests for _assemble_layers function."""

    def test_assemble_with_base_and_transport(self):
        eth = Ether(dst="76:61:6e:53:52:54", src="6b:75:73:6a:65:73")
        ip_pkt = IP(src="13.33.33.37", dst="13.33.33.38", proto=6)
        raw_bytes = (
            b"\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00\x00\x01\x08\x00"
            b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x7c\xf8"
            b"\x0d\x21\x21\x25\x0d\x21\x21\x26" + bytes.fromhex("00501f9000000001000000005002200000000000")
        )

        result = _assemble_layers(
            raw_bytes=raw_bytes,
            ip_layer=ip_pkt,
            next_offset=34,
            protocol=6,
            base_layer=eth,
        )

        assert Ether in result
        assert IP in result
        assert TCP in result

    def test_assemble_without_base_layer(self):
        ip_pkt = IP(src="13.33.33.37", dst="13.33.33.38", proto=6)
        raw_bytes = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x7c\xf8\x0d\x21\x21\x25\x0d\x21\x21\x26" + bytes.fromhex(
            "00501f9000000001000000005002200000000000"
        )

        result = _assemble_layers(
            raw_bytes=raw_bytes,
            ip_layer=ip_pkt,
            next_offset=20,
            protocol=6,
        )

        assert Ether not in result
        assert IP in result
        assert TCP in result

    def test_assemble_with_raw_payload_unknown_protocol(self):
        ip_pkt = IP(src="13.33.33.37", dst="13.33.33.38", proto=255)
        raw_bytes = bytes.fromhex("45000020000100004006c0a80d2121250d212126deadbeef")

        result = _assemble_layers(
            raw_bytes=raw_bytes,
            ip_layer=ip_pkt,
            next_offset=20,
            protocol=255,
        )

        assert IP in result
        assert Raw in result
        assert b"\xde\xad\xbe\xef" in bytes(result)

    def test_assemble_no_transport_with_payload(self):
        ip_pkt = IP(src="13.33.33.37", dst="13.33.33.37", proto=6)
        raw_bytes = bytes.fromhex("45000020000100004006c0a80d2121250d212126dead")

        result = _assemble_layers(
            raw_bytes=raw_bytes,
            ip_layer=ip_pkt,
            next_offset=20,
            protocol=6,
        )

        assert IP in result
        assert Raw in result

    def test_assemble_no_transport_no_payload(self):
        ip_pkt = IP(src="13.33.33.37", dst="13.33.33.38", proto=6)
        raw_bytes = bytes.fromhex("45000014000100004006c0a80d2121250d212126")

        result = _assemble_layers(
            raw_bytes=raw_bytes,
            ip_layer=ip_pkt,
            next_offset=20,
            protocol=6,
        )

        assert IP in result
        assert Raw in result or len(bytes(result)) == len(bytes(ip_pkt))
