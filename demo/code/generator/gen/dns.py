"""DNS A-record query/response pairs over UDP. Answers sit in 198.51.100.0/24 (TEST-NET-2, not private), so
policy/protocols/dns/detect-external-names never fires a notice."""
import struct

QUERY_FLAGS = 0x0100        # RD
RESPONSE_FLAGS = 0x8180     # QR | RD | RA, NOERROR
TYPE_A, CLASS_IN, TTL = 1, 1, 300
NAME_POINTER = 0xC00C       # compression pointer to the question name at offset 12


def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def query(ident, name):
    return struct.pack("!6H", ident, QUERY_FLAGS, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", TYPE_A, CLASS_IN)


def response(ident, name, address):
    question = encode_name(name) + struct.pack("!HH", TYPE_A, CLASS_IN)
    answer = struct.pack("!HHHIH", NAME_POINTER, TYPE_A, CLASS_IN, TTL, 4) + bytes(address)
    return struct.pack("!6H", ident, RESPONSE_FLAGS, 1, 1, 0, 0) + question + answer


def exchanges(count, rng):
    """`count` query/response pairs with distinct transaction IDs (one dns.log line each)."""
    messages = []
    for index, ident in enumerate(rng.sample(range(1 << 16), count)):
        name = f"host{index}.example.com"
        messages += [(True, query(ident, name)), (False, response(ident, name, (198, 51, 100, 1 + rng.randrange(254))))]
    return messages
