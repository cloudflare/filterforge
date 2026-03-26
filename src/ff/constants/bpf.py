from dataclasses import dataclass
from enum import IntEnum


class BPFClass(IntEnum):
    """Definition for the different BPF instruction classes."""

    LD = 0x00
    LDX = 0x01
    ST = 0x02
    STX = 0x03
    ALU = 0x04
    JMP = 0x05
    RET = 0x06
    MISC = 0x07


class BPFSize(IntEnum):
    """Definition for the BPF sizes.

    - W: Word size
    - H: Halfword size
    - B: Byte size
    """

    W = 0x00
    H = 0x08
    B = 0x10


class BPFMode(IntEnum):
    """Definition for BPF instruction mode."""

    IMM = 0x00
    ABS = 0x20
    IND = 0x40
    MEM = 0x60
    LEN = 0x80
    MSH = 0xA0


class BPFOp(IntEnum):
    """BPF operation definitions."""

    ADD = 0x00
    SUB = 0x10
    MUL = 0x20
    DIV = 0x30
    OR = 0x40
    AND = 0x50
    LSH = 0x60
    RSH = 0x70
    NEG = 0x80
    MOD = 0x90
    XOR = 0xA0


class BPFJmp(IntEnum):
    """BPF jump instructions."""

    JA = 0x00
    JEQ = 0x10
    JGT = 0x20
    JGE = 0x30
    JSET = 0x40


class BPFSrc(IntEnum):
    """BPF source operator definitions.

    - K: Defines the constant
    - X: The `X` register
    """

    K = 0x00
    X = 0x08


class BPFMiscOp(IntEnum):
    """Instructions that don't fall under the normal operations, these are essentially swap operations for the `A` and
    `X` registers.

    - TAX: Transfer `A` to `X`
    - TXA: Transfer `X` to `A`
    """

    TAX = 0x00
    TXA = 0x80


@dataclass
class BPFInsn:
    """Single BPF instruction.

    Class is used to quickly access different properties related to BPF instructions.
    """

    code: int
    jt: int
    jf: int
    k: int

    @property
    def cls(self) -> int:
        return self.code & 0x07

    @property
    def size(self) -> int:
        return self.code & 0x18

    @property
    def mode(self) -> int:
        return self.code & 0xE0

    @property
    def op(self) -> int:
        return self.code & 0xF0

    @property
    def misc_op(self) -> int:
        return self.code & 0xF8

    @property
    def src(self) -> int:
        return self.code & 0x08


SIZE_TYPE = {BPFSize.W.value: "", BPFSize.H.value: "h", BPFSize.B.value: "b"}

OP_STR = {
    BPFOp.ADD.value: "add",
    BPFOp.SUB.value: "sub",
    BPFOp.MUL.value: "mul",
    BPFOp.DIV.value: "div",
    BPFOp.AND.value: "and",
    BPFOp.OR.value: "or",
    BPFOp.XOR.value: "xor",
    BPFOp.LSH.value: "lsh",
    BPFOp.RSH.value: "rsh",
    BPFOp.NEG.value: "neg",
    BPFOp.MOD.value: "mod",
}

JMP_STR = {BPFJmp.JEQ.value: "jeq", BPFJmp.JGT.value: "jgt", BPFJmp.JGE.value: "jge", BPFJmp.JSET.value: "jset"}
