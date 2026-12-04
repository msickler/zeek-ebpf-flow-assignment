"""Template TLS certificate chain (gen/certs, made by make_certs.sh) and per-flow leaf serial patching.

Zeek's x509 cache and known-certs key on the certificate's hash, so a different serial per flow makes every leaf a
fresh parse and validation. The patched leaf keeps its length; its signature no longer verifies, which validate-certs
reports like any other untrusted chain.
"""
import os

CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")


def read_der(name):
    with open(os.path.join(CERT_DIR, name), "rb") as fh:
        return fh.read()


def tlv_header(der, offset):
    """(tag, header length, value length) of the DER element at `offset`."""
    tag, first = der[offset], der[offset + 1]
    if first < 0x80:
        return tag, 2, first
    count = first & 0x7F
    return tag, 2 + count, int.from_bytes(der[offset + 2:offset + 2 + count], "big")


def serial_span(der):
    """(offset, length) of the serial INTEGER's value inside Certificate.tbsCertificate."""
    _, cert_header, _ = tlv_header(der, 0)
    _, tbs_header, _ = tlv_header(der, cert_header)
    offset = cert_header + tbs_header
    tag, header, length = tlv_header(der, offset)
    if tag == 0xA0:                       # explicit [0] version
        offset += header + length
        tag, header, length = tlv_header(der, offset)
    if tag != 0x02:
        raise ValueError(f"expected serial INTEGER at offset {offset}, found tag {tag:#x}")
    return offset + header, length


LEAF = read_der("leaf.der")
INTERMEDIATE = read_der("intermediate.der")
LEAF_SERIAL_OFFSET, LEAF_SERIAL_LENGTH = serial_span(LEAF)


def unique_leaf(flow_number):
    """The template leaf with serial 0x40 || flow_number (first byte stays 0x40: positive, minimal DER)."""
    tail_bits = 8 * (LEAF_SERIAL_LENGTH - 1)
    if flow_number >= 1 << tail_bits:
        raise ValueError(f"flow number {flow_number} does not fit a {LEAF_SERIAL_LENGTH}-byte serial")
    serial = ((0x40 << tail_bits) | flow_number).to_bytes(LEAF_SERIAL_LENGTH, "big")
    return LEAF[:LEAF_SERIAL_OFFSET] + serial + LEAF[LEAF_SERIAL_OFFSET + LEAF_SERIAL_LENGTH:]
