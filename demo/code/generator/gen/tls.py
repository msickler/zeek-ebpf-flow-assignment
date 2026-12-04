"""TLS 1.2 (ECDHE-RSA, full handshake with certificates in clear) and TLS 1.3 (certificates encrypted) conversations.

Ciphertext is random filler; nothing is decryptable. Zeek marks TLS 1.2 established on the first encrypted record after
both CCS messages, and TLS 1.3 established once both sides have sent application-data records.
"""
import struct

from gen import tls_wire as wire
from gen.x509 import INTERMEDIATE, LEAF

SERVER_NAME = "www.example.com"
REQUEST_LEN, RESPONSE_LEN, BULK_LEN = 300, 1300, 1400      # app-data record bodies: request, response, bulk download
X25519, SECP256R1 = 0x001D, 0x0017
RSA_PKCS1_SHA256 = 0x0401
ECDHE_RSA_AES128_GCM, TLS_AES_128_GCM = 0xC02F, 0x1301
TLS12_SUITES = (0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0x009C)
TLS13_SUITES = (0x1301, 0x1302, 0x1303) + TLS12_SUITES
SIGNATURE_ALGORITHMS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501)
FINISHED12_LEN = 40     # 8 explicit nonce + 16 verify_data + 16 GCM tag
FINISHED13_LEN = 53     # 4 header + 32 verify_data + 1 inner content type + 16 tag
# EncryptedExtensions + Certificate (leaf, intermediate) + CertificateVerify + Finished + inner type + tag.
TLS13_SERVER_ENCRYPTED_LEN = 6 + (8 + 5 + len(LEAF) + 5 + len(INTERMEDIATE)) + 264 + 36 + 1 + 16


def common_extensions():
    return [wire.server_name(SERVER_NAME), wire.extension(wire.EXT_GROUPS, wire.vector(wire.u16s((X25519, SECP256R1)), 2)),
            wire.extension(wire.EXT_POINT_FORMATS, b"\x01\x00"),
            wire.extension(wire.EXT_SIGNATURE_ALGORITHMS, wire.vector(wire.u16s(SIGNATURE_ALGORITHMS), 2))]


def app_record(rng, length):
    return wire.record(wire.APPLICATION_DATA, rng.randbytes(length))


def server_response(rng, bulk_records):
    return app_record(rng, RESPONSE_LEN) + b"".join(app_record(rng, BULK_LEN) for _ in range(bulk_records))


def ec_point(rng):
    return wire.vector(b"\x04" + rng.randbytes(64), 1)


def tls12_messages(rng, leaf, bulk_records=0):
    """Full TLS 1.2 handshake presenting `leaf` + the intermediate, then one request and a response."""
    hello = wire.client_hello(rng.randbytes(32), b"", TLS12_SUITES, common_extensions())
    certificate = wire.handshake(wire.CERTIFICATE, wire.vector(wire.vector(leaf, 3) + wire.vector(INTERMEDIATE, 3), 3))
    key_exchange = wire.handshake(wire.SERVER_KEY_EXCHANGE, struct.pack("!BH", 3, SECP256R1) + ec_point(rng)
                                  + struct.pack("!H", RSA_PKCS1_SHA256) + wire.vector(rng.randbytes(256), 2))
    server_hello = wire.server_hello(rng.randbytes(32), rng.randbytes(32), ECDHE_RSA_AES128_GCM,
                                     [wire.extension(wire.EXT_RENEGOTIATION_INFO, b"\0"),
                                      wire.extension(wire.EXT_POINT_FORMATS, b"\x01\x00")])
    server_flight = (server_hello + wire.record(wire.HANDSHAKE, certificate) + wire.record(wire.HANDSHAKE, key_exchange)
                     + wire.record(wire.HANDSHAKE, wire.handshake(wire.SERVER_HELLO_DONE, b"")))
    client_finish = (wire.record(wire.HANDSHAKE, wire.handshake(wire.CLIENT_KEY_EXCHANGE, ec_point(rng))) + wire.CCS_RECORD
                     + wire.record(wire.HANDSHAKE, rng.randbytes(FINISHED12_LEN)))
    server_finish = wire.CCS_RECORD + wire.record(wire.HANDSHAKE, rng.randbytes(FINISHED12_LEN))
    return [(True, hello), (False, server_flight), (True, client_finish), (False, server_finish),
            (True, app_record(rng, REQUEST_LEN)), (False, server_response(rng, bulk_records))]


def key_share(rng):
    return struct.pack("!H", X25519) + wire.vector(rng.randbytes(32), 2)


def tls13_messages(rng, bulk_records=0):
    """TLS 1.3 handshake in middlebox-compatibility form (session ID echo, dummy CCS), then a request and a response."""
    session_id = rng.randbytes(32)
    extensions = common_extensions() + [
        wire.extension(wire.EXT_SUPPORTED_VERSIONS, wire.vector(wire.u16s((wire.TLS13, wire.TLS12)), 1)),
        wire.extension(wire.EXT_PSK_MODES, b"\x01\x01"),
        wire.extension(wire.EXT_KEY_SHARE, wire.vector(key_share(rng), 2))]
    hello = wire.client_hello(rng.randbytes(32), session_id, TLS13_SUITES, extensions)
    server_hello = wire.server_hello(rng.randbytes(32), session_id, TLS_AES_128_GCM,
                                     [wire.extension(wire.EXT_SUPPORTED_VERSIONS, wire.u16s((wire.TLS13,))),
                                      wire.extension(wire.EXT_KEY_SHARE, key_share(rng))])
    server_flight = server_hello + wire.CCS_RECORD + app_record(rng, TLS13_SERVER_ENCRYPTED_LEN)
    client_finish = wire.CCS_RECORD + app_record(rng, FINISHED13_LEN) + app_record(rng, REQUEST_LEN)
    return [(True, hello), (False, server_flight), (True, client_finish), (False, server_response(rng, bulk_records))]
