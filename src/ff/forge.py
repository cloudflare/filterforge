from __future__ import annotations

import logging
import socket
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from scapy.all import hexdump, send, sendp, wrpcap

from ff.constants.bpf import BPFInsn
from ff.constants.pkt import LINK_ETHERNET, HeaderLength, IPType, IPVersion, pkt_cstruct
from ff.utils.crafter import BPFPacketCrafter
from ff.utils.packet import to_packet
from ff.utils.parser import Disassembler
from ff.utils.scout import traverse

if TYPE_CHECKING:
    from scapy.packet import Packet


logger = logging.getLogger(__name__)


@dataclass
class PacketOverrides:
    """Optional field overrides for packet synthesis.

    Attributes:
        src_mac: The MAC address of the source.
        dst_mac: The MAC address of the destination.
        src_ip: The IP-address of the source.
        dst_ip: The IP-address of the destination.
        src_port: The port number used by the source.
        dst_port: The port number used by the destination.
    """

    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None

    def has_any(self) -> bool:
        """Check if any override is set.

        Returns:
            bool: `True` if any override is set, `False` otherwise.
        """
        return any(
            (
                self.src_mac,
                self.dst_mac,
                self.src_ip,
                self.dst_ip,
                self.src_port is not None,
                self.dst_port is not None,
            )
        )


@dataclass
class SolveResult:
    """Result of a BPF solve operation.

    Attributes:
        raw: The raw packet bytes.
        scapy_packet: Representation of the crafted packet as a `scapy` packet.
        path: The `list` containing the satisfiable paths with which the packet was crafted.
        link_type: The link-type used to craft the packet.
    """

    raw: bytes
    scapy_packet: Packet
    path: list[int]
    link_type: str = LINK_ETHERNET

    def hexdump(self) -> None:
        """Print a hexdump of the packet."""
        hexdump(self.raw)

    def show(self) -> None:
        """Show packet details using Scapy."""
        self.scapy_packet.show()

    def summary(self) -> str:
        """Return a one-line summary of the packet.

        Returns:
            str: A one-line summary of the packet.
        """
        return self.scapy_packet.summary()


@dataclass
class BPFSolver:
    """High-level interface for BPF packet crafting.

    Attributes:
        bytecode: The BPF bytecode (hex string or array format).
        link_type: Link layer type ("ethernet" or "raw").
        packet_size: Size of the packet buffer for Z3.
        path_limit: Maximum number of paths to explore.
    """

    bytecode: str
    link_type: str = LINK_ETHERNET
    packet_size: int = 128
    path_limit: int = 50

    _disassembler: Disassembler = field(init=False, repr=False)
    _last_result: SolveResult | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self._disassembler = Disassembler().load(self.bytecode)
        if not self._disassembler.instructions:
            raise ValueError("Failed to parse BPF bytecode")

    @property
    def instructions(self) -> list[BPFInsn]:
        """The parsed BPF instructions.

        Returns:
            list[BPFInsn]: The parsed BPF instructions.
        """
        return self._disassembler.instructions

    @property
    def instruction_count(self) -> int:
        """Number of BPF instructions.

        Returns:
            int: Number of BPF instructions.
        """
        return self._disassembler.instruction_count

    def disassemble(self) -> str:
        """Return human-readable disassembly of the BPF program.

        Returns:
            str: Human-readable disassembly of the BPF program.
        """
        return self._disassembler.disassemble()

    def find_paths(self) -> list[list[int]]:
        """Find all accepting paths through the BPF program.

        Returns:
            list[list[int]]: List of paths, where each path is a list of instruction indices.
        """
        return traverse(instructions=self.instructions, limit=self.path_limit)

    def to_pcap(self, filename: str, result: SolveResult | None = None) -> None:
        """Write the packet to a PCAP file.

        Args:
            filename: Output PCAP filename.
            result: SolveResult to write. Uses last solve result if not provided.

        Raises:
            ValueError: If no packet has been solved yet.
        """
        result = result or self._last_result
        if result is None:
            raise ValueError("No packet to write. Call solve() first.")

        wrpcap(filename, result.scapy_packet)
        logger.info("Wrote packet to %s", filename)

    def send(self, result: SolveResult | None = None, iface: str | None = None, **kwargs) -> None:
        """Send the packet on the network.

        Args:
            result: SolveResult to send. Uses last solve result if not provided.
            iface: Network interface to send on.
            **kwargs: Additional arguments passed to scapy's sendp/send.

        Raises:
            ValueError: If no packet has been solved yet.
        """
        result = result or self._last_result
        if result is None:
            raise ValueError("No packet to send. Call solve() first.")

        if result.link_type == LINK_ETHERNET:
            sendp(result.scapy_packet, iface=iface, **kwargs)
        else:
            send(result.scapy_packet, iface=iface, **kwargs)

    def solve(self, *, overrides: PacketOverrides | None = None) -> SolveResult | None:
        """Synthesize a packet that passes the BPF filter.

        Args:
            overrides: Optional PacketOverrides to customize packet fields.

        Returns:
            SolveResult: Contains the crafted packet, or None if unsatisfiable.
        """
        if overrides is None:
            overrides = PacketOverrides()
        paths = self.find_paths()
        if not paths:
            logger.warning("No accepting paths found in BPF program")
            return None

        logger.debug("Found %d accepting path(s)", len(paths))

        crafter = BPFPacketCrafter(
            self.instructions,
            packet_size=self.packet_size,
            link_type=self.link_type,
        )

        for i, path in enumerate(paths):
            raw_packet = crafter.craft_for_path(path=path)
            if raw_packet is not None:
                logger.debug("Path %d is satisfiable", i + 1)

                raw_packet = self._apply_overrides(raw_packet=raw_packet, overrides=overrides)
                scapy_pkt = to_packet(raw_bytes=raw_packet, link_type=self.link_type)

                self._last_result = SolveResult(
                    raw=raw_packet,
                    scapy_packet=scapy_pkt,
                    path=path,
                    link_type=self.link_type,
                )
                return self._last_result

            logger.debug("Path %d unsatisfiable", i + 1)

        logger.warning("All %d paths unsatisfiable", len(paths))
        return None

    def _apply_overrides(self, raw_packet: bytes, overrides: PacketOverrides) -> bytes:
        """Apply field overrides to the raw packet.

        Args:
            raw_packet: The raw packet bytes.
            overrides: Optional PacketOverrides to customize packet fields.

        Returns:
            bytes: The raw packet as `bytes`.
        """
        if not overrides.has_any():
            return raw_packet

        packet = bytearray(raw_packet)

        if self.link_type == LINK_ETHERNET:
            self._ethernet_overrides(packet=packet, overrides=overrides)
        else:
            self._raw_overrides(packet=packet, overrides=overrides)

        return bytes(packet)

    def _ethernet_overrides(self, packet: bytearray, overrides: PacketOverrides) -> None:
        """Apply overrides for Ethernet-encapsulated packets.

        Args:
            packet: The raw packet as a `bytearray`.
            overrides: Optional PacketOverrides to customize packet fields.
        """
        if len(packet) < HeaderLength.ETHERNET.value:
            return

        eth = pkt_cstruct.ethernet(packet[: HeaderLength.ETHERNET.value])

        if overrides.dst_mac:
            eth.dst = bytes.fromhex(overrides.dst_mac.replace(":", ""))
        if overrides.src_mac:
            eth.src = bytes.fromhex(overrides.src_mac.replace(":", ""))

        if overrides.dst_mac or overrides.src_mac:
            packet[: HeaderLength.ETHERNET.value] = eth.dumps()

        match eth.type:
            case IPType.IPv4.value:
                self._ipv4_overrides(packet=packet, ip_offset=HeaderLength.ETHERNET.value, overrides=overrides)
            case IPType.IPv6.value:
                self._ipv6_overrides(packet=packet, ip_offset=HeaderLength.ETHERNET.value, overrides=overrides)

    def _raw_overrides(self, packet: bytearray, overrides: PacketOverrides) -> None:
        """Apply overrides for raw IP packets.

        Args:
            packet: The raw packet as a `bytearray`.
            overrides: Optional PacketOverrides to customize packet fields.
        """
        if len(packet) < HeaderLength.IPv4_MIN.value:
            return

        version = (packet[0] >> 4) & 0x0F

        match version:
            case IPVersion.IPv4_RAW.value:
                self._ipv4_overrides(packet=packet, ip_offset=0, overrides=overrides)
            case IPVersion.IPv6_RAW.value:
                self._ipv6_overrides(packet=packet, ip_offset=0, overrides=overrides)

    def _ipv4_overrides(self, packet: bytearray, ip_offset: int, overrides: PacketOverrides) -> None:
        """Apply IPv4 address and port overrides.

        Args:
            packet: The raw packet as a `bytearray`.
            ip_offset: Offset of the IP header in the packet.
            overrides: Optional PacketOverrides to customize packet fields.
        """
        if len(packet) < ip_offset + HeaderLength.IPv4_MIN.value:
            return

        ipv4_data = packet[ip_offset : ip_offset + HeaderLength.IPv4_MIN.value]
        ipv4 = pkt_cstruct.ipv4(ipv4_data)

        if overrides.src_ip:
            ipv4.src = bytes(int(x) for x in overrides.src_ip.split("."))
        if overrides.dst_ip:
            ipv4.dst = bytes(int(x) for x in overrides.dst_ip.split("."))

        if overrides.src_ip or overrides.dst_ip:
            packet[ip_offset : ip_offset + HeaderLength.IPv4_MIN.value] = ipv4.dumps()

        ihl = (ipv4.version_ihl & 0x0F) * 4
        transport_offset = ip_offset + ihl

        if overrides.src_port is not None or overrides.dst_port is not None:
            self._port_overrides(packet=packet, offset=transport_offset, overrides=overrides)

    def _ipv6_overrides(self, packet: bytearray, ip_offset: int, overrides: PacketOverrides) -> None:
        """Apply IPv6 address and port overrides.

        Args:
            packet: The raw packet as a `bytearray`.
            ip_offset: Offset of the IP header in the packet.
            overrides: Optional PacketOverrides to customize packet fields.
        """
        if len(packet) < ip_offset + HeaderLength.IPv6.value:
            return

        ipv6_data = packet[ip_offset : ip_offset + HeaderLength.IPv6.value]
        ipv6 = pkt_cstruct.ipv6(ipv6_data)

        if overrides.src_ip:
            ipv6.src = socket.inet_pton(socket.AF_INET6, overrides.src_ip)
        if overrides.dst_ip:
            ipv6.dst = socket.inet_pton(socket.AF_INET6, overrides.dst_ip)

        if overrides.src_ip or overrides.dst_ip:
            packet[ip_offset : ip_offset + HeaderLength.IPv6.value] = ipv6.dumps()

        transport_offset = ip_offset + HeaderLength.IPv6.value

        if overrides.src_port is not None or overrides.dst_port is not None:
            self._port_overrides(packet=packet, offset=transport_offset, overrides=overrides)

    def _port_overrides(self, packet: bytearray, offset: int, overrides: PacketOverrides) -> None:
        """Apply transport layer port overrides.

        Args:
            packet: The raw packet as a `bytearray`.
            offset: Offset of the transport header in the packet.
            overrides: Optional PacketOverrides to customize packet fields.
        """
        if len(packet) < offset + 4:
            return

        if overrides.src_port is not None:
            sport_bytes = overrides.src_port.to_bytes(2, byteorder="big")
            packet[offset : offset + 2] = sport_bytes
        if overrides.dst_port is not None:
            dport_bytes = overrides.dst_port.to_bytes(2, byteorder="big")
            packet[offset + 2 : offset + 4] = dport_bytes
