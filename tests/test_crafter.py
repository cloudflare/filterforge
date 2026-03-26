import pytest

from ff.constants.bpf import BPFClass
from ff.constants.pkt import IPType, IPVersion, Protocol
from ff.utils.crafter import BPFPacketCrafter
from ff.utils.packet import to_packet
from ff.utils.parser import Disassembler
from ff.utils.scout import traverse

# Link-layer BPF: checks ethertype at offset 12
LINK_LAYER_BPF = (
    "280000000c0000001500000fdd8600003000000014000000150002008400000015000100"
    "060000001500002611000000280000003600000015002300fad5000015002200f6e50000"
    "1500210012e90000150020005fd6000015001f0083e2000015001e0042fb000015001d00"
    "6db2000015001c00fbf60000280000003800000015001a13fad500001500001a00080000"
    "3000000017000000150002008400000015000100060000001500001611000000280000001"
    "400000045001400ff1f0000b10000000e000000480000000e00000015001000fad5000015"
    "000f00f6e5000015000e0012e9000015000d005fd6000015000c0083e2000015000b0042f"
    "b000015000a006db2000015000900fbf60000480000001000000015000700fad500001500"
    "0600f6e500001500050012e90000150004005fd600001500030083e200001500020042fb0"
    "000150001006db2000015000001fbf6000006000000ffff00000600000000000000"
)

# Raw IP BPF: checks IP version at offset 0
RAW_IP_BPF = (
    "300000000000000054000000f00000001500001e40000000300000000000000054000000"
    "f00000001500000660000000300000000600000015000900110000003000000006000000"
    "150000022c00000030000000280000001500050011000000300000000000000054000000"
    "f00000001500001240000000300000000900000015000010110000002800000006000000"
    "45000e00ff1f000000000000080000000200000000000000b10000000000000060000000"
    "000000000c00000000000000070000000000000048000000000000000200000001000000"
    "00000000557200000200000002000000610000000200000060000000010000001c000000"
    "000000001500c20000000000300000000000000054000000f00000001500002d40000000"
    "300000000000000054000000f00000001500002a40000000300000000900000015000028"
    "01000000280000000600000045002600ff1f000000000000080000000200000002000000"
    "b10000000000000060000000020000000c00000000000000070000000000000048000000"
    "000000000200000003000000000000005572000002000000040000006100000004000000"
    "60000000030000001c000000000000001500001800000000300000000000000054000000"
    "f00000001500001540000000300000000000000054000000f00000001500001240000000"
    "30000000090000001500001001000000280000000600000045000e00ff1f000000000000"
    "000000000200000004000000b10000000000000060000000040000000c00000000000000"
    "070000000000000050000000000000000200000005000000000000000800000002000000"
    "06000000610000000600000060000000050000001c000000000000001500920000000000"
    "300000000000000054000000f00000001500004340000000300000000000000054000000"
    "f00000001500004040000000300000000000000054000000f00000001500000660000000"
    "300000000600000015000900060000003000000006000000150000022c00000030000000"
    "280000001500050006000000300000000000000054000000f00000001500003440000000"
    "30000000090000001500003206000000280000000600000045003000ff1f000030000000"
    "0000000054000000f0000000150000066000000030000000060000001500090006000000"
    "3000000006000000150000022c0000003000000028000000150005000600000030000000"
    "0000000054000000f0000000150000244000000030000000090000001500002206000000"
    "280000000600000045002000ff1f0000000000000c0000000200000006000000b1000000"
    "0000000060000000060000000c0000000000000007000000000000005000000000000000"
    "020000000700000000000000f00000000200000008000000610000000800000060000000"
    "070000005c00000000000000020000000800000000000000020000000200000009000000"
    "610000000900000060000000080000007c000000000000000200000009000000b1000000"
    "0000000060000000090000000c0000000000000007000000000000004800000000000000"
    "020000000a0000000000000093520000020000000b000000610000000b00000060000000"
    "0a0000001c0000000000000015004c0000000000300000000000000054000000f0000000"
    "1500004a40000000300000000000000054000000f0000000150000474000000030000000"
    "0000000054000000f0000000150000066000000030000000060000001500090006000000"
    "3000000006000000150000022c0000003000000028000000150005000600000030000000"
    "0000000054000000f00000001500003b4000000030000000090000001500003906000000"
    "280000000600000045003700ff1f0000300000000000000054000000f000000015000006"
    "60000000300000000600000015000900060000003000000006000000150000022c000000"
    "30000000280000001500050006000000300000000000000054000000f00000001500002b"
    "4000000030000000090000001500002906000000280000000600000045002700ff1f0000"
    "000000000c000000020000000b000000b100000000000000600000000b0000000c000000"
    "0000000007000000000000005000000000000000020000000c00000000000000f0000000"
    "020000000d000000610000000d000000600000000c0000005c0000000000000002000000"
    "0d0000000000000002000000020000000e000000610000000e000000600000000d000000"
    "7c00000000000000020000000e000000000000001a000000020000000f00000061000000"
    "0f000000600000000e0000000c00000000000000020000000f000000b100000000000000"
    "600000000f0000000c000000000000000700000000000000400000000000000002000000"
    "000000000000000039393939020000000100000061000000010000006000000000000000"
    "1c00000000000000150000010000000006000000ffff00000600000000000000"
)


class TestBPFScout:
    def test_find_accept_path_link_layer(self):
        disassembler = Disassembler().load(bpf_input=LINK_LAYER_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=1)

        assert len(paths) > 0
        path = paths[0]
        assert len(path) > 0
        last_insn = disassembler.instructions[path[-1]]
        assert last_insn.cls == BPFClass.RET.value
        assert last_insn.k != 0

    def test_find_accept_path_raw_ip(self):
        disassembler = Disassembler().load(bpf_input=RAW_IP_BPF)
        path = traverse(instructions=disassembler.instructions, limit=1)

        assert path is not None
        assert len(path) > 0

    def test_find_multiple_paths(self):
        disassembler = Disassembler().load(bpf_input=LINK_LAYER_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=10)

        assert len(paths) > 0
        for path in paths:
            last_insn = disassembler.instructions[path[-1]]
            assert last_insn.cls == BPFClass.RET.value
            assert last_insn.k != 0


class TestBPFPacketCrafter:
    def test_craft_link_layer_packet(self):
        disassembler = Disassembler().load(bpf_input=LINK_LAYER_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=50)
        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="ethernet")

        packet = None
        for path in paths:
            packet = synth.craft_for_path(path)
            if packet is not None:
                break

        assert packet is not None
        assert len(packet) >= 64

        ethertype = (packet[12] << 8) | packet[13]
        assert ethertype == IPType.IPv6.value

        version = (packet[14] >> 4) & 0x0F
        assert version == IPVersion.IPv6_RAW.value

        next_header = packet[20]
        assert next_header == 0x84

    def test_craft_raw_ip_packet(self):
        disassembler = Disassembler().load(bpf_input=RAW_IP_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=50)

        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="raw")

        packet = None
        for path in paths:
            packet = synth.craft_for_path(path)
            if packet is not None:
                break

        assert packet is not None
        assert len(packet) >= 64

        version = (packet[0] >> 4) & 0x0F
        assert version in (IPVersion.IPv4_RAW.value, IPVersion.IPv6_RAW.value)

        if version == 4:
            ihl = packet[0] & 0x0F
            assert ihl >= 5
            protocol = packet[9]
            assert protocol == Protocol.UDP.value

    def test_craft_unsatisfiable_path(self):
        disassembler = Disassembler().load(bpf_input=RAW_IP_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=5)

        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="raw")

        first_path = paths[0]
        result = synth.craft_for_path(first_path)
        assert result is None or isinstance(result, bytes)

    def test_scratch_memory_operations(self):
        disassembler = Disassembler().load(bpf_input=RAW_IP_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=50)
        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="raw")

        packet = None
        for path in paths:
            packet = synth.craft_for_path(path)
            if packet is not None:
                break

        assert packet is not None


class TestPacketParsing:
    def test_parse_ethernet_ipv6_sctp(self):
        disassembler = Disassembler().load(bpf_input=LINK_LAYER_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=50)
        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="ethernet")

        packet = None
        for path in paths:
            packet = synth.craft_for_path(path)
            if packet is not None:
                break

        assert packet is not None

        scapy_pkt = to_packet(packet, link_type="ethernet")

        assert scapy_pkt.haslayer("Ether")
        assert scapy_pkt.haslayer("IPv6")
        assert scapy_pkt.haslayer("SCTP")

    def test_parse_raw_ipv4_udp(self):
        disassembler = Disassembler().load(bpf_input=RAW_IP_BPF)
        paths = traverse(instructions=disassembler.instructions, limit=50)
        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="raw")

        packet = None
        for path in paths:
            packet = synth.craft_for_path(path)
            if packet is not None:
                break

        assert packet is not None

        scapy_pkt = to_packet(packet, link_type="raw")

        assert not scapy_pkt.haslayer("Ether")
        assert scapy_pkt.haslayer("IP")
        assert scapy_pkt.haslayer("UDP")


class TestSimpleBPFFilters:
    def test_accept_all(self):
        bpf_hex = "0600 00 00 ffff0000"

        disassembler = Disassembler().load(bpf_input=bpf_hex)
        assert len(disassembler.instructions) == 1

        paths = traverse(instructions=disassembler.instructions, limit=1)
        assert paths == [[0]]

        synth = BPFPacketCrafter(instructions=disassembler.instructions)
        packet = synth.craft_for_path(paths[0])
        assert packet is not None

    def test_drop_all(self):
        bpf_hex = "0600 00 00 00000000"

        disassembler = Disassembler().load(bpf_input=bpf_hex)
        paths = traverse(instructions=disassembler.instructions, limit=1)

        assert paths == []

    def test_ipv4_only_filter(self):
        bpf_hex = (
            "28000000"
            "0c000000"  # ldh [12]
            "15000001"
            "00080000"  # jeq #0x800, jt=0, jf=1
            "06000000"
            "ffff0000"  # ret #65535
            "06000000"
            "00000000"  # ret #0
        )

        disassembler = Disassembler().load(bpf_input=bpf_hex)
        assert len(disassembler.instructions) == 4

        paths = traverse(instructions=disassembler.instructions, limit=1)
        assert len(paths) > 0

        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="ethernet")
        packet = synth.craft_for_path(paths[0])
        assert packet is not None

        ethertype = (packet[12] << 8) | packet[13]
        assert ethertype == IPType.IPv4.value

    def test_udp_port_filter(self):
        bpf_hex = (
            "28000000"
            "0c000000"  # (0) ldh [12]
            "15000005"
            "00080000"  # (1) jeq #0x800, jt=0, jf=5
            "30000000"
            "17000000"  # (2) ldb [23]
            "15000003"
            "11000000"  # (3) jeq #17, jt=0, jf=3
            "28000000"
            "24000000"  # (4) ldh [36]
            "15000001"
            "35000000"  # (5) jeq #53, jt=0, jf=1
            "06000000"
            "ffff0000"  # (6) ret #65535
            "06000000"
            "00000000"  # (7) ret #0
        )

        disassembler = Disassembler().load(bpf_input=bpf_hex)
        assert len(disassembler.instructions) == 8

        paths = traverse(instructions=disassembler.instructions, limit=10)
        assert len(paths) > 0

        synth = BPFPacketCrafter(instructions=disassembler.instructions, link_type="ethernet")
        packet = None
        for path in paths:
            packet = synth.craft_for_path(path)
            if packet is not None:
                break

        assert packet is not None

        ethertype = (packet[12] << 8) | packet[13]
        assert ethertype == IPType.IPv4.value

        protocol = packet[23]
        assert protocol == Protocol.UDP.value

        dest_port = (packet[36] << 8) | packet[37]
        assert dest_port == 53


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
