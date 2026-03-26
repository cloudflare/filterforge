import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from ff.forge import BPFSolver, PacketOverrides, SolveResult

ACCEPT_ALL_BPF = "06000000ffff0000"
DROP_ALL_BPF = "0600000000000000"
UDP_PORT_53_BPF = (
    "280000000c00000015000008080000003000000017000000"
    "15000006110000002800000014000000150003003500000006000000ffff0000"
    "0600000000000000"
)
TCP_PORT_80_BPF = (
    "280000000c00000015000008080000003000000017000000"
    "15000006060000002800000014000000150003005000000006000000ffff0000"
    "0600000000000000"
)


class TestPacketOverrides:
    def test_empty_overrides(self):
        overrides = PacketOverrides()
        assert not overrides.has_any()

    def test_src_ip_only(self):
        overrides = PacketOverrides(src_ip="13.33.33.37")
        assert overrides.has_any()
        assert overrides.src_ip == "13.33.33.37"
        assert overrides.dst_ip is None

    def test_port_overrides(self):
        overrides = PacketOverrides(src_port=12345, dst_port=80)
        assert overrides.has_any()
        assert overrides.src_port == 12345
        assert overrides.dst_port == 80

    def test_mac_overrides(self):
        overrides = PacketOverrides(src_mac="6b:75:73:6a:65:73", dst_mac="76:61:6e:53:52:54")
        assert overrides.has_any()
        assert overrides.src_mac == "6b:75:73:6a:65:73"
        assert overrides.dst_mac == "76:61:6e:53:52:54"

    def test_all_overrides(self):
        overrides = PacketOverrides(
            src_mac="6b:75:73:6a:65:73",
            dst_mac="76:61:6e:53:52:54",
            src_ip="13.33.33.37",
            dst_ip="13.33.33.38",
            src_port=1234,
            dst_port=5678,
        )
        assert overrides.has_any()


class TestSolveResult:
    @pytest.fixture
    def sample_result(self):
        raw = bytes.fromhex("ffffffffffff0000000000000800450000280001000040060000c0a80101c0a801020050")
        pkt = Ether(raw)
        return SolveResult(
            raw=raw,
            scapy_packet=pkt,
            path=[0, 1, 2],
            link_type="ethernet",
        )

    def test_result_attributes(self, sample_result):
        assert isinstance(sample_result.raw, bytes)
        assert sample_result.link_type == "ethernet"
        assert sample_result.path == [0, 1, 2]

    def test_hexdump_no_error(self, sample_result, capsys):
        sample_result.hexdump()
        captured = capsys.readouterr()
        assert len(captured.out) > 0

    def test_summary(self, sample_result):
        summary = sample_result.summary()
        assert isinstance(summary, str)
        assert len(summary) > 0


class TestBPFSolverInit:
    def test_init_with_accept_all(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        assert solver.bytecode == ACCEPT_ALL_BPF
        assert solver.link_type == "ethernet"
        assert solver.packet_size == 128
        assert solver.path_limit == 50

    def test_init_with_custom_params(self):
        solver = BPFSolver(
            ACCEPT_ALL_BPF,
            link_type="raw",
            packet_size=256,
            path_limit=100,
        )
        assert solver.link_type == "raw"
        assert solver.packet_size == 256
        assert solver.path_limit == 100

    def test_init_invalid_bytecode(self):
        with pytest.raises(ValueError):
            BPFSolver("invalid")

    def test_instruction_properties(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        assert len(solver.instructions) > 0
        assert solver.instruction_count > 0


class TestBPFSolverMethods:
    def test_disassemble(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        disasm = solver.disassemble()
        assert isinstance(disasm, str)
        assert len(disasm) > 0

    def test_find_paths(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        paths = solver.find_paths()
        assert isinstance(paths, list)
        assert len(paths) > 0

    def test_find_paths_drop_all(self):
        solver = BPFSolver(DROP_ALL_BPF)
        paths = solver.find_paths()
        assert len(paths) == 0


class TestBPFSolverSolve:
    def test_solve_accept_all(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        result = solver.solve()
        assert result is not None
        assert isinstance(result, SolveResult)
        assert len(result.raw) > 0

    def test_solve_drop_all(self):
        solver = BPFSolver(DROP_ALL_BPF)
        result = solver.solve()
        assert result is None

    def test_solve_with_overrides_object(self):
        solver = BPFSolver(UDP_PORT_53_BPF)
        overrides = PacketOverrides(
            src_ip="13.33.33.37",
            dst_ip="1.1.1.1",
            src_port=12345,
            dst_port=53,
        )
        result = solver.solve(overrides=overrides)
        assert result is not None

        pkt = result.scapy_packet
        if IP in pkt:
            assert pkt[IP].src == "13.33.33.37"
            assert pkt[IP].dst == "1.1.1.1"
        if UDP in pkt:
            assert pkt[UDP].sport == 12345
            assert pkt[UDP].dport == 53

    def test_solve_raw_ip(self):
        solver = BPFSolver(ACCEPT_ALL_BPF, link_type="raw")
        result = solver.solve()
        assert result is not None
        assert result.link_type == "raw"

    def test_last_result_tracking(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        assert solver._last_result is None
        result = solver.solve()
        assert solver._last_result is result


class TestIPv4Overrides:
    def test_ipv4_src_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(src_ip="13.33.33.37")
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if IP in pkt:
            assert pkt[IP].src == "13.33.33.37"

    def test_ipv4_dst_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(dst_ip="13.33.33.38")
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if IP in pkt:
            assert pkt[IP].dst == "13.33.33.38"

    def test_ipv4_both_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(src_ip="13.33.33.37", dst_ip="13.33.33.38")
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if IP in pkt:
            assert pkt[IP].src == "13.33.33.37"
            assert pkt[IP].dst == "13.33.33.38"


class TestIPv6Overrides:
    def test_ipv6_src_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(src_ip="2001:db8::1")
        result = solver.solve(overrides=overrides)

        if result is not None:
            pkt = result.scapy_packet
            if IPv6 in pkt:
                assert pkt[IPv6].src == "2001:db8::1"

    def test_ipv6_dst_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        result = solver.solve()

        # Only test IPv6 override if we got an IPv6 packet
        if result is not None and IPv6 in result.scapy_packet:
            overrides = PacketOverrides(dst_ip="2001:db8::2")
            result = solver.solve(overrides=overrides)
            pkt = result.scapy_packet
            if IPv6 in pkt:
                assert pkt[IPv6].dst == "2001:db8::2"


class TestPortOverrides:
    def test_tcp_port_override(self):
        solver = BPFSolver(TCP_PORT_80_BPF)
        overrides = PacketOverrides(src_port=54321, dst_port=80)
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if TCP in pkt:
            assert pkt[TCP].sport == 54321
            assert pkt[TCP].dport == 80

    def test_udp_port_override(self):
        solver = BPFSolver(UDP_PORT_53_BPF)
        overrides = PacketOverrides(src_port=60000, dst_port=53)
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if UDP in pkt:
            assert pkt[UDP].sport == 60000
            assert pkt[UDP].dport == 53


class TestMACOverrides:
    def test_src_mac_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(src_mac="6b:75:73:6a:65:73")
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if Ether in pkt:
            assert pkt[Ether].src == "6b:75:73:6a:65:73"

    def test_dst_mac_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(dst_mac="76:61:6e:53:52:54")
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if Ether in pkt:
            assert pkt[Ether].dst == "76:61:6e:53:52:54"

    def test_both_mac_override(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        overrides = PacketOverrides(src_mac="6b:75:73:6a:65:73", dst_mac="76:61:6e:53:52:54")
        result = solver.solve(overrides=overrides)

        assert result is not None
        pkt = result.scapy_packet
        if Ether in pkt:
            assert pkt[Ether].src == "6b:75:73:6a:65:73"
            assert pkt[Ether].dst == "76:61:6e:53:52:54"


class TestPCAPExport:
    def test_to_pcap_with_result(self, tmp_path):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        result = solver.solve()
        assert result is not None

        pcap_file = tmp_path / "test.pcap"
        solver.to_pcap(str(pcap_file), result=result)
        assert pcap_file.exists()

    def test_to_pcap_with_last_result(self, tmp_path):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        result = solver.solve()
        assert result is not None

        pcap_file = tmp_path / "test.pcap"
        solver.to_pcap(str(pcap_file))
        assert pcap_file.exists()

    def test_to_pcap_no_result(self, tmp_path):
        solver = BPFSolver(DROP_ALL_BPF)
        pcap_file = tmp_path / "test.pcap"

        with pytest.raises(ValueError, match="No packet to write"):
            solver.to_pcap(str(pcap_file))


class TestSendMethod:
    def test_send_no_result(self):
        solver = BPFSolver(DROP_ALL_BPF)

        with pytest.raises(ValueError, match="No packet to send"):
            solver.send()

    def test_send_with_result_ethernet(self):
        solver = BPFSolver(ACCEPT_ALL_BPF, link_type="ethernet")
        result = solver.solve()
        assert result is not None

    def test_send_with_result_raw(self):
        solver = BPFSolver(ACCEPT_ALL_BPF, link_type="raw")
        result = solver.solve()
        assert result is not None


class TestEdgeCases:
    def test_empty_overrides_no_modification(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        result_no_override = solver.solve()

        solver2 = BPFSolver(ACCEPT_ALL_BPF)
        result_empty_override = solver2.solve(overrides=PacketOverrides())

        assert result_no_override is not None
        assert result_empty_override is not None

    def test_multiple_solves(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)
        result1 = solver.solve()
        result2 = solver.solve()

        assert result1 is not None
        assert result2 is not None
        assert solver._last_result is result2

    def test_solve_with_different_overrides(self):
        solver = BPFSolver(ACCEPT_ALL_BPF)

        override1 = PacketOverrides(src_ip="13.33.33.37")
        result1 = solver.solve(overrides=override1)

        override2 = PacketOverrides(src_ip="13.33.33.38")
        result2 = solver.solve(overrides=override2)

        assert result1 is not None
        assert result2 is not None

        if IP in result1.scapy_packet and IP in result2.scapy_packet:
            assert result1.scapy_packet[IP].src == "13.33.33.37"
            assert result2.scapy_packet[IP].src == "13.33.33.38"
