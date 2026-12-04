"""TLS wire framing (RFC 5246 / RFC 8446): records, handshake messages, extensions and hello messages."""
import struct

CHANGE_CIPHER_SPEC, HANDSHAKE, APPLICATION_DATA = 20, 22, 23
CLIENT_HELLO, SERVER_HELLO, CERTIFICATE, SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE, CLIENT_KEY_EXCHANGE = 1, 2, 11, 12, 14, 16
EXT_SERVER_NAME, EXT_GROUPS, EXT_POINT_FORMATS, EXT_SIGNATURE_ALGORITHMS = 0, 10, 11, 13
EXT_SUPPORTED_VERSIONS, EXT_PSK_MODES, EXT_KEY_SHARE, EXT_RENEGOTIATION_INFO = 43, 45, 51, 0xFF01
TLS10, TLS12, TLS13 = 0x0301, 0x0303, 0x0304


def vector(body, length_bytes):
    return len(body).to_bytes(length_bytes, "big") + body


def u16s(values):
    return struct.pack(f"!{len(values)}H", *values)


def record(content_type, body, version=TLS12):
    return struct.pack("!BHH", content_type, version, len(body)) + body


def handshake(kind, body):
    return bytes([kind]) + vector(body, 3)


def extension(kind, body):
    return struct.pack("!HH", kind, len(body)) + body


def server_name(name):
    return extension(EXT_SERVER_NAME, vector(b"\0" + vector(name.encode(), 2), 2))


def client_hello(random_bytes, session_id, suites, extensions):
    """ClientHello in a record with the 0x0301 record version clients use for compatibility."""
    body = (struct.pack("!H", TLS12) + random_bytes + vector(session_id, 1) + vector(u16s(suites), 2) + b"\x01\x00"
            + vector(b"".join(extensions), 2))
    return record(HANDSHAKE, handshake(CLIENT_HELLO, body), TLS10)


def server_hello(random_bytes, session_id, suite, extensions):
    body = (struct.pack("!H", TLS12) + random_bytes + vector(session_id, 1) + struct.pack("!HB", suite, 0)
            + vector(b"".join(extensions), 2))
    return record(HANDSHAKE, handshake(SERVER_HELLO, body))


CCS_RECORD = record(CHANGE_CIPHER_SPEC, b"\x01")
