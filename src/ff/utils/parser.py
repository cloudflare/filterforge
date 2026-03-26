from __future__ import annotations

import re
import struct

from ff.constants.bpf import (
    JMP_STR,
    OP_STR,
    SIZE_TYPE,
    BPFClass,
    BPFInsn,
    BPFJmp,
    BPFMiscOp,
    BPFMode,
    BPFOp,
    BPFSrc,
)


class Disassembler:
    """BPF bytecode disassembler.

    Supports both chained API usage and direct access:

        # Chained (fluent) API
        output = Disassembler().load("280000000c000000...").disassemble()

        # Step-by-step
        dis = Disassembler()
        dis.load("280000000c000000...")
        print(dis.disassemble())
        print(f"Loaded {dis.instruction_count} instructions")
    """

    def __init__(self) -> None:
        self._instructions: list[BPFInsn] = []

    def load(self, bpf_input: str) -> Disassembler:
        """Auto-detect input format and load BPF instructions.

        Supports:
            - Array format: [0x28, 0x0, 0x0, 0xc, ...]
            - Raw hex: 280000000c000000...

        Args:
            bpf_input: BPF instructions in any supported format.

        Returns:
            Disassembler: Self for method chaining.
        """
        bpf_input = bpf_input.strip()
        if "[" in bpf_input or ("0x" in bpf_input and "," in bpf_input):
            return self._load_array(bpf=bpf_input)
        return self._load_hex(bpf=bpf_input)

    @property
    def instructions(self) -> list[BPFInsn]:
        """The loaded BPF instructions.

        Returns:
            list[BPFInsn]: The loaded BPF instructions.
        """
        return self._instructions

    @property
    def instruction_count(self) -> int:
        """Number of loaded instructions."""
        return len(self._instructions)

    def disassemble(self) -> str:  # noqa: C901
        """Disassemble loaded instructions to human-readable format.

        Returns:
            str: The disassembled BPF program as a string.

        Raises:
            ValueError: If no instructions have been loaded.
        """
        if not self._instructions:
            raise ValueError("No instructions loaded. Call load() first.")

        lines = []
        for i, insn in enumerate(self._instructions):
            cls = insn.cls
            match cls:
                case BPFClass.LD:
                    lines.append(self._ld(step=i, insn=insn))
                case BPFClass.LDX:
                    lines.append(self._ldx(step=i, insn=insn))
                case BPFClass.ST:
                    lines.append(self._st(step=i, insn=insn))
                case BPFClass.STX:
                    lines.append(self._stx(step=i, insn=insn))
                case BPFClass.ALU:
                    lines.append(self._alu(step=i, insn=insn))
                case BPFClass.JMP:
                    lines.append(self._jmp(step=i, insn=insn))
                case BPFClass.RET:
                    lines.append(self._ret(step=i, insn=insn))
                case BPFClass.MISC:
                    lines.append(self._misc(step=i, insn=insn))
                case _:
                    lines.append(f"({i:03d}) ??? code={insn.code:#x} k={insn.k:#x}")
        return "\n".join(lines)

    def _ld(self, step: int, insn: BPFInsn) -> str:
        """Parse the LD BPF instructions.

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        size_type = SIZE_TYPE.get(insn.size, "")
        match insn.mode:
            case BPFMode.ABS:
                return f"({step:03d}) ld{size_type} [{insn.k}]"
            case BPFMode.IND:
                return f"({step:03d}) ld{size_type} [x + {insn.k}]"
            case BPFMode.IMM:
                return f"({step:03d}) ld #{insn.k:#x}"
            case BPFMode.LEN:
                return f"({step:03d}) ld #pktlen"
            case _:
                return f"({step:03d}) ld? mode={insn.mode:#x} k={insn.k:#x}"

    def _ldx(self, step: int, insn: BPFInsn) -> str:
        """Parse the BPF LDX instructions.

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        match insn.mode:
            case BPFMode.MSH:
                return f"({step:03d}) ldxb 4*([{insn.k}]&0xf)"
            case BPFMode.IMM:
                return f"({step:03d}) ldx #{insn.k:#x}"
            case _:
                return f"({step:03d}) ldx? mode={insn.mode:#x} k={insn.k:#x}"

    def _st(self, step: int, insn: BPFInsn) -> str:
        """Parse the BPF ST instruction (store accumulator to scratch memory).

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        return f"({step:03d}) st M[{insn.k}]"

    def _stx(self, step: int, insn: BPFInsn) -> str:
        """Parse the BPF STX instruction (store index register to scratch memory).

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        return f"({step:03d}) stx M[{insn.k}]"

    def _alu(self, step: int, insn: BPFInsn) -> str:
        """Parse the generic BPF ALU instructions.

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        if insn.op == BPFOp.NEG:
            return f"({step:03d}) neg"

        op_str = OP_STR.get(insn.op, f"alu_{insn.op:#x}")
        src = "x" if insn.src == BPFSrc.X else f"#{insn.k:#x}"
        return f"({step:03d}) {op_str} {src}"

    def _jmp(self, step: int, insn: BPFInsn) -> str:
        """Parse the BPF JMP instructions.

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        if insn.op == BPFJmp.JA:
            return f"({step:03d}) ja {step + 1 + insn.k}"

        op_str = JMP_STR.get(insn.op, f"jmp_{insn.op:#x}")
        return f"({step:03d}) {op_str} #{insn.k:#x}, jt {step + 1 + insn.jt}, jf {step + 1 + insn.jf}"

    def _ret(self, step: int, insn: BPFInsn) -> str:
        """Parse the BPF RET instructions, this defines our DROP/ACCEPT line.

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        if insn.k == 0:
            return f"({step:03d}) ret #0 (DROP)"

        return f"({step:03d}) ret #{insn.k:#x} (ACCEPT)"

    def _misc(self, step: int, insn: BPFInsn) -> str:
        """Parse the BPF MISC instructions.

        Generally these are just instructions that don't fall into the other BPF classes.
        The MISC allows extension of the original classes, we might need to add more over time.

        Args:
            step: The index of the steps we're into the BPF program.
            insn: Instance of `BPFInsn` representing a BPF instruction.

        Returns:
            str: The parsed line of the BPF instruction in disassembled form.
        """
        match insn.misc_op:
            case BPFMiscOp.TAX:
                return f"({step:03d}) tax"
            case BPFMiscOp.TXA:
                return f"({step:03d}) txa"
            case _:
                return f"({step:03d}) misc? code={insn.code:#x}"

    def _load_hex(self, bpf: str) -> Disassembler:
        """Load BPF bytecode from a hex string.

        Args:
            bpf: BPF bytecode as a hex string.

        Returns:
            Disassembler: Self for method chaining.
        """
        self._instructions = self._parse_hex(bpf=bpf)
        return self

    def _parse_hex(self, bpf: str) -> list[BPFInsn]:
        """Parse raw BPF bytecode from hex string and return the instructions.

        Args:
            bpf: The BPF instructions as a hex string.

        Returns:
            list[BPFInsn]: A `list` of BPF instructions as `BPFInsn` objects.
        """
        hex_str = bpf.strip().replace(" ", "").replace("\n", "")
        bytecode = bytes.fromhex(hex_str)

        if len(bytecode) % 8 != 0:
            raise ValueError(f"Hex bytecode length {len(bytecode)} is not a multiple of 8")

        insns = []
        for i in range(0, len(bytecode), 8):
            code, jt, jf, k = struct.unpack("<HBBi", bytecode[i : i + 8])
            insns.append(BPFInsn(code, jt, jf, k))

        return insns

    def _load_array(self, bpf: str) -> Disassembler:
        """Load BPF from array format: [0x28, 0x0, 0x0, 0xc, ...]

        Args:
            bpf: BPF instructions in array format.

        Returns:
            Disassembler: Self for method chaining.
        """
        self._instructions = self._parse_array(bpf=bpf)
        return self

    def _parse_array(self, bpf: str) -> list[BPFInsn]:
        """Parse BPF from array format.

        Args:
            bpf: BPF instructions in array format.

        Returns:
            list[BPFInsn]: A `list` of BPF instructions as `BPFInsn` objects.
        """
        numbers = re.findall(r"0x[0-9a-fA-F]+|\d+", bpf)
        values = [int(x, 16) if x.startswith("0x") else int(x) for x in numbers]

        if len(values) % 4 != 0:
            raise ValueError(f"Array length {len(values)} is not a multiple of 4")

        insns = []
        for i in range(0, len(values), 4):
            code, jt, jf, k = values[i : i + 4]
            insns.append(BPFInsn(code, jt, jf, k))
        return insns
