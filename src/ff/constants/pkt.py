from enum import IntEnum

from dissect.cstruct import cstruct

pkt_cstruct = cstruct(endian=">")
pkt_def = """
struct ethernet {
    uint8   dst[6];
    uint8   src[6];
    uint16  type;
};

struct ipv4 {
    uint8   version_ihl;
    uint8   tos;
    uint16  len;
    uint16  id;
    uint16  flags_frag;
    uint8   ttl;
    uint8   proto;
    uint16  chksum;
    uint8   src[4];
    uint8   dst[4];
};

struct ipv6 {
    uint32  version_tc_fl;
    uint16  plen;
    uint8   nh;
    uint8   hlim;
    uint8   src[16];
    uint8   dst[16];
};

struct tcp {
    uint16  sport;
    uint16  dport;
    uint32  seq;
    uint32  ack;
    uint8   dataofs_reserved;
    uint8   flags;
    uint16  window;
    uint16  chksum;
    uint16  urgptr;
};

struct udp {
    uint16  sport;
    uint16  dport;
    uint16  len;
    uint16  chksum;
};

struct sctp {
    uint16  sport;
    uint16  dport;
    uint32  tag;
    uint32  chksum;
};
"""

pkt_cstruct.load(pkt_def)


class Protocol(IntEnum):
    """Constants for protocols."""

    ICMP = 0x1
    TCP = 0x6
    UDP = 0x11
    SCTP = 0x84


class IPType(IntEnum):
    """Definition for the IP-types."""

    IPv4 = 0x0800
    IPv6 = 0x86DD


class IPVersion(IntEnum):
    """Definition for IP-version."""

    IPv4 = 0x40
    IPv6 = 0x60
    IPv4_RAW = 0x4
    IPv6_RAW = 0x6


class HeaderLength(IntEnum):
    """Definition for header lengths of different protocols."""

    ETHERNET = 14
    TCP_MIN = 20
    TCP_MAX = 60
    IPv4_MIN = 20
    IPv4_MAX = 60
    IPv6 = 40
    UDP = 8
    SCTP = 12


LINK_ETHERNET = "ethernet"
LINK_RAW = "raw"
