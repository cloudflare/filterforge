from __future__ import annotations

from typing import Any

from z3 import (
    ULT,
    BitVec,
    BitVecVal,
    Concat,
    If,
    LShR,
    Not,
    Or,
    Solver,
    URem,
    ZeroExt,
    sat,
)

from ff.constants.bpf import (
    BPFClass,
    BPFInsn,
    BPFJmp,
    BPFMiscOp,
    BPFMode,
    BPFOp,
    BPFSize,
    BPFSrc,
)
from ff.constants.pkt import LINK_ETHERNET, LINK_RAW, IPType, IPVersion


class BPFPacketCrafter:
    """Craft packets using Z3 constraint solving."""

    # Minimum packet size (Ethernet + IP + UDP headers)
    MIN_PACKET_SIZE = 64

    # Number of scratch memory slots (M[0] to M[15])
    MEM_SLOTS = 16

    # Header length preference
    IHL_PREF = 5

    def __init__(self, instructions: list[BPFInsn], packet_size: int = 128, link_type: str = LINK_ETHERNET):
        self.instructions = instructions
        self.packet_size = max(self.MIN_PACKET_SIZE, packet_size)
        self.link_type = link_type
        self.solver = Solver()

        # Symbolic packet bytes
        self.packet = [BitVec(f"pkt_{i}", 8) for i in range(self.packet_size)]

        # Symbolic registers for accumulator and index
        self.A: Any = BitVecVal(0, 32)
        self.X: Any = BitVecVal(0, 32)

        # Scratch memory M[0-15]
        self.M: list[Any] = [BitVecVal(0, 32) for _ in range(self.MEM_SLOTS)]

        self.size_type = {
            BPFSize.B.value: self._load_byte,
            BPFSize.H.value: self._load_half,
            BPFSize.W.value: self._load_word,
        }

    def craft_for_path(self, path: list[int]) -> bytes | None:
        """Craft the packet bytes for the given execution path.

        Args:
            path: A `list` containing the instructions to execute and craft the constraints with.

        Returns:
            bytes | None: The raw packet as `bytes` if we successfully executed every instruction.
        """
        # Start with a clean state
        self.solver = Solver()
        self.A = BitVecVal(0, 32)
        self.X = BitVecVal(0, 32)
        self.M = [BitVecVal(0, 32) for _ in range(self.MEM_SLOTS)]

        # Add a set of sanity constraints to avoid having invalid IP headers
        # Technically Z3 is correct, but we're adhering to the RFC and want working packets
        self._protocol_constraints()

        self._symbolic_exec(path=path)

        return self._check_sat()

    def _protocol_constraints(self) -> None:
        """Add constraints for valid protocol headers.

        These ensure the crafted packet has sensible default values for common fields that Z3 might otherwise set to
         arbitrary values.
        """
        if self.link_type == LINK_RAW:
            self._link_raw_constraints()
        else:
            self._link_ethernet_constraints()

    def _link_raw_constraints(self) -> None:
        """Add constraints for raw IP packets (no Ethernet header).

        Byte 0 contains version in upper nibble:
            - 0x4X = IPv4
            - 0x6X = IPv6
        """
        version_byte = self.packet[0]
        version_nibble = version_byte & 0xF0

        # IPv4: version=4, IHL >= 5
        self.solver.add(If(version_nibble == IPVersion.IPv4.value, (version_byte & 0x0F) >= self.IHL_PREF, True))
        # Soft preference: IHL = 5 for IPv4
        self.solver.add(If(version_nibble == IPVersion.IPv4.value, (version_byte & 0x0F) == self.IHL_PREF, True))

        # Only allow valid IP versions (IPv4 or IPv6)
        self.solver.add(Or(version_nibble == IPVersion.IPv4.value, version_nibble == IPVersion.IPv6.value))

    def _link_ethernet_constraints(self) -> None:
        """Add constraints for Ethernet-encapsulated packets.

        IPv4 header (if EtherType is 0x0800):
            - Byte 14: Version (4 bits) + IHL (4 bits)
            - For standard 20-byte header: version=4, IHL=5 -> 0x45
            - We add a soft preference for IHL=5 (standard header, no options) by constraining the lower nibble of byte
               14
        """
        # Constraint: If this looks like IPv4 (ethertype 0x0800), prefer IHL=5
        ethertype = Concat(self.packet[12], self.packet[13])
        ipv4_version_ihl = self.packet[14]

        # Hard constraint: if IPv4, version must be 4 and IHL >= 5
        self.solver.add(
            If(
                ethertype == IPType.IPv4.value,
                (ipv4_version_ihl & 0xF0) == IPVersion.IPv4.value,
                True,
            )
        )
        self.solver.add(
            If(
                ethertype == IPType.IPv4.value,
                (ipv4_version_ihl & 0x0F) >= self.IHL_PREF,  # IHL >= 5 (minimum valid)
                True,
            )
        )
        # Soft preference: IHL = 5 (standard 20-byte header, no options)
        self.solver.add(If(ethertype == IPType.IPv4.value, (ipv4_version_ihl & 0x0F) == self.IHL_PREF, True))

        # IPv6 header (if EtherType is 0x86DD):
        # Byte 14: Version (4 bits) + Traffic Class (4 bits)
        self.solver.add(
            If(
                ethertype == IPType.IPv6.value,
                (self.packet[14] & 0xF0) == IPVersion.IPv6.value,
                True,
            )
        )

    def _symbolic_exec(self, path: list[int]) -> None:
        """Execute the instructions for the given path.

        Args:
            path: A `list` containing the instructions to execute and craft the constraints with.

        """
        for i, pc in enumerate(path):
            insn = self.instructions[pc]

            # Execute non-jump instructions
            if insn.cls not in (BPFClass.JMP, BPFClass.RET):
                self._execute_insn(insn=insn)
                continue

            if insn.cls == BPFClass.JMP and insn.op != BPFJmp.JA:
                # Determine which branch was taken
                next_pc = path[i + 1] if i + 1 < len(path) else None
                if next_pc is not None:
                    true_target = pc + 1 + insn.jt
                    take_true = next_pc == true_target
                    self._jump_constraint(insn=insn, jt=take_true)

    def _execute_insn(self, insn: BPFInsn) -> None:
        """Execute single BPF instruction and update our symbolic state.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        match insn.cls:
            case BPFClass.LD:
                self._ld(insn=insn)
            case BPFClass.LDX:
                self._ldx(insn=insn)
            case BPFClass.ST:
                self._st(insn=insn)
            case BPFClass.STX:
                self._stx(insn=insn)
            case BPFClass.ALU:
                self._alu(insn=insn)
            case BPFClass.MISC:
                self._misc(insn=insn)

    def _ld(self, insn: BPFInsn) -> None:
        """Handle the BPF non-standard load operations.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        match insn.mode:
            case BPFMode.ABS:
                self.A = self.size_type[insn.size](offset=insn.k)
            case BPFMode.IND:
                # Indirect: X + k
                offset = self.X + BitVecVal(insn.k, 32)
                self.A = self.size_type[insn.size](offset=offset)
            case BPFMode.IMM:
                # Immediate
                self.A = BitVecVal(insn.k, 32)
            case BPFMode.MEM:
                # Load from scratch memory M[k]
                if insn.k < self.MEM_SLOTS:
                    self.A = self.M[insn.k]
            case BPFMode.LEN:
                # Packet length
                self.A = BitVecVal(self.packet_size, 32)

    def _ldx(self, insn: BPFInsn) -> None:
        """Handle the load into register operations.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        match insn.mode:
            case BPFMode.MSH:
                # X = 4 * (packet[k] & 0xf), computes IP header length
                byte_val = self._load_byte(insn.k)
                self.X = (byte_val & BitVecVal(0xF, 32)) * 4
            case BPFMode.IMM:
                self.X = BitVecVal(insn.k, 32)
            case BPFMode.MEM:
                # Load X from scratch memory M[k]
                if insn.k < self.MEM_SLOTS:
                    self.X = self.M[insn.k]

    def _st(self, insn: BPFInsn) -> None:
        """Handle the store from immediate operations.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        if insn.k < self.MEM_SLOTS:
            self.M[insn.k] = self.A

    def _stx(self, insn: BPFInsn) -> None:
        """Handle the store from register operations.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        if insn.k < self.MEM_SLOTS:
            self.M[insn.k] = self.X

    def _alu(self, insn: BPFInsn) -> None:  # noqa: C901
        """Handle the ALU instructions for basic arithmetic operations.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        src_val = BitVecVal(insn.k, 32) if insn.src == BPFSrc.K else self.X

        match insn.op:
            case BPFOp.ADD:
                self.A = self.A + src_val
            case BPFOp.SUB:
                self.A = self.A - src_val
            case BPFOp.MUL:
                self.A = self.A * src_val
            case BPFOp.DIV:
                self.A = If(src_val == 0, BitVecVal(0, 32), self.A / src_val)
            case BPFOp.AND:
                self.A = self.A & src_val
            case BPFOp.OR:
                self.A = self.A | src_val
            case BPFOp.XOR:
                self.A = self.A ^ src_val
            case BPFOp.LSH:
                self.A = self.A << src_val
            case BPFOp.RSH:
                self.A = LShR(self.A, src_val)
            case BPFOp.MOD:
                self.A = If(src_val == 0, BitVecVal(0, 32), URem(self.A, src_val))
            case BPFOp.NEG:
                self.A = -self.A

    def _misc(self, insn: BPFInsn) -> None:
        """Handle the MISC instructions, these might get more instructions added over time.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
        """
        match insn.misc_op:
            case BPFMiscOp.TAX:
                self.X = self.A
            case BPFMiscOp.TXA:
                self.A = self.X

    def _load_byte(self, offset: Any) -> Any:
        """Load single byte from packet at offset.

        If the offset is not an integer we're building a conditional expression for this offset.

        Args:
            offset: Offset within the packet.

        Returns:
            Any: The Z3 object for building the solution.
        """
        if isinstance(offset, int):
            if offset < self.packet_size:
                return ZeroExt(24, self.packet[offset])
            return BitVecVal(0, 32)

        result = BitVecVal(0, 32)
        for i in range(self.packet_size):
            result = If(offset == i, ZeroExt(24, self.packet[i]), result)
        return result

    def _load_half(self, offset: Any) -> Any:
        """Load 16-bit half-word from packet.

        If the offset is not an integer we're building a conditional expression for this offset.

        Args:
            offset: Offset within the packet.

        Returns:
            Any: The Z3 object for building the solution.
        """
        if isinstance(offset, int):
            if offset + 1 < self.packet_size:
                return ZeroExt(16, Concat(self.packet[offset], self.packet[offset + 1]))
            return BitVecVal(0, 32)

        result = BitVecVal(0, 32)
        for i in range(self.packet_size - 1):
            half = ZeroExt(16, Concat(self.packet[i], self.packet[i + 1]))
            result = If(offset == i, half, result)
        return result

    def _load_word(self, offset: Any) -> Any:
        """Load 32-bit word from packet.

        If the offset is not an integer we're building a conditional expression for this offset.

        Args:
            offset: Offset within the packet.

        Returns:
            Any: The Z3 object for building the solution.
        """
        if isinstance(offset, int):
            if offset + 3 < self.packet_size:
                return Concat(
                    self.packet[offset],
                    self.packet[offset + 1],
                    self.packet[offset + 2],
                    self.packet[offset + 3],
                )
            return BitVecVal(0, 32)

        result = BitVecVal(0, 32)
        for i in range(self.packet_size - 3):
            word = Concat(
                self.packet[i],
                self.packet[i + 1],
                self.packet[i + 2],
                self.packet[i + 3],
            )
            result = If(offset == i, word, result)
        return result

    def _jump_constraint(self, insn: BPFInsn, jt: bool) -> None:
        """Add constraint for conditional jump.

        Args:
            insn: The current BPF instruction as `BPFInsn`.
            jt: `bool` indicating if the jump condition is set to `True`
        """
        k = BitVecVal(insn.k, 32)
        match insn.op:
            case BPFJmp.JEQ:
                self.solver.add(self.A == k) if jt else self.solver.add(self.A != k)
            case BPFJmp.JGT:
                # A > k (unsigned)
                self.solver.add(ULT(k, self.A)) if jt else self.solver.add(Not(ULT(k, self.A)))
            case BPFJmp.JGE:
                # A >= k (unsigned)
                self.solver.add(Not(ULT(self.A, k))) if jt else self.solver.add(ULT(self.A, k))
            case BPFJmp.JSET:
                self.solver.add((self.A & k) != 0) if jt else self.solver.add((self.A & k) == 0)

    def _check_sat(self) -> bytes | None:
        """Check if we have a satisfiable condition with Z3 `Solver`.

        Returns:
            bytes | None: The raw crafted packet as `bytes` if we had a satisfiable condition.
        """
        if self.solver.check() == sat:
            model = self.solver.model()
            result = bytearray(self.packet_size)

            for i, byte_var in enumerate(self.packet):
                val = model.eval(byte_var, model_completion=True)
                result[i] = val.as_long() if val is not None else 0  # type: ignore[union-attr]

            return bytes(result)

        return None
