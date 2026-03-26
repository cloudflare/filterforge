import argparse
import logging
import sys

from ff import BPFSolver

ARGPARSE_EPILOG = """
Examples:
  # Disassemble BPF bytecode:
  %(prog)s -d -b "280000000c00000015001b00..."

  # Craft a packet that passes the filter:
  %(prog)s -c -b "280000000c00000015001b00..."

  # Craft and save to PCAP:
  %(prog)s -c -b "280000000c00000015001b00..." -o output.pcap

  # List format:
  %(prog)s -c -b "[0x28,0x0,0x0,0xc,0x15,0x0,0x4,0x86dd,...]"

  # From file:
  %(prog)s -c -b "$(cat filter.hex)"
"""

LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"


def main() -> None:
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=ARGPARSE_EPILOG,
    )
    parser.add_argument(
        "-b", "--bpf", required=True, help="BPF bytecode as raw hex or list in the form of [0x28,0x0,...]"
    )
    parser.add_argument("-d", "--disassemble", action="store_true", help="Disassemble given bytecode")
    parser.add_argument("-c", "--craft", action="store_true", help="Craft packet from BPF filter")
    parser.add_argument("-o", "--output", help="Output file for PCAP")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress verbose output")
    parser.add_argument(
        "-l",
        "--link-type",
        choices=["ethernet", "raw"],
        default="ethernet",
        help="Link layer type: 'ethernet' (DLT_EN10MB, default) or 'raw' (DLT_RAW, no Ethernet header)",
    )

    args = parser.parse_args()

    log_level = logging.WARNING if args.quiet else logging.DEBUG
    logging.basicConfig(format=LOG_FORMAT, level=log_level)

    try:
        solver = BPFSolver(bytecode=args.bpf, link_type=args.link_type)
    except ValueError as e:
        logging.error("Failed to parse BPF bytecode: %s", e)
        sys.exit(1)

    logging.info("Loaded %d instructions", solver.instruction_count)

    if args.disassemble:
        print(solver.disassemble())

    elif args.craft:
        result = solver.solve()
        if result is None:
            logging.error("No satisfiable paths found, failed to craft packet")
            sys.exit(1)

        logging.info("Hexdump:")
        result.hexdump()

        logging.info("Packet summary:")
        result.show()

        if args.output:
            solver.to_pcap(filename=args.output, result=result)
            logging.info("Saved packet to %s", args.output)

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
