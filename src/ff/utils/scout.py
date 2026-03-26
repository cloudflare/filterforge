from collections import deque

from ff.constants.bpf import BPFClass, BPFInsn, BPFJmp


def traverse(instructions: list[BPFInsn], limit: int = 100) -> list[list[int]]:
    """Traverse all paths that lead to an `ACCEPT` condition with a set limit.

    This function will create a queue (pc, path) to emulate the program counter executing instructions and its
        branches. If we encounter the `DROP` condition we do not explore this path any further, only adding paths
        which validate the BPF `ACCEPT` condition. We will know it's an `ACCEPT` condition if we encounter a `RET`
        instruction with a non-zero `k` constant.

    Args:
        instructions: The parsed BPF instructions to traverse.
        limit: Maximum number of paths to return.

    Returns:
        list[list[int]]: A `list` of paths where each path is a list of the instructions executed by the PC.
    """
    paths = []
    queue: deque[tuple[int, list[int], set[int]]] = deque([(0, [0], {0})])

    def enqueue(target: int, path: list[int], visited: set[int]) -> None:
        if target not in visited:
            queue.append((target, path + [target], visited | {target}))

    while queue and len(paths) < limit:
        pc, path, visited = queue.popleft()

        if pc >= len(instructions):
            continue

        insn = instructions[pc]

        if insn.cls == BPFClass.RET:
            if insn.k != 0:
                paths.append(path)
            # Drop or accept, don't explore further
            continue

        if insn.cls == BPFClass.JMP:
            if insn.op == BPFJmp.JA:
                enqueue(pc + 1 + insn.k, path, visited)
            else:
                # Conditional jump, explore both branches
                true_pc = pc + 1 + insn.jt
                false_pc = pc + 1 + insn.jf
                # Prefer the branch that jumps less
                first, second = (true_pc, false_pc) if insn.jt <= insn.jf else (false_pc, true_pc)
                enqueue(first, path, visited)
                enqueue(second, path, visited)
        else:
            enqueue(pc + 1, path, visited)

    return paths
