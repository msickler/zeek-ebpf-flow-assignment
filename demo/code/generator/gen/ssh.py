"""SSH-2 brute-force login: banners, curve25519 key exchange in clear, then encrypted auth that always fails.

Zeek infers auth outcomes from encrypted server segment sizes (SSH.cc): the first one after client ciphertext is the
SERVICE_ACCEPT size A, the next distinct size is USERAUTH_FAILURE F, and each later F-sized segment is one failed
attempt. A size of A - 16 would read as success, which makes policy/protocols/ssh/interesting-hostnames call
lookup_addr, so it never appears. Each encrypted message is one write below the MSS, so one segment.
"""
import hashlib
import struct

CLIENT_BANNER = b"SSH-2.0-OpenSSH_9.6"
SERVER_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"
KEXINIT, NEWKEYS, ECDH_INIT, ECDH_REPLY = 20, 21, 30, 31
HOST_KEY = hashlib.sha256(b"zeek-performance ssh host key").digest()     # one server, one Ed25519 host key
SERVICE_REQUEST_LEN, SERVICE_ACCEPT_LEN = 44, 44
AUTH_NONE_LEN, AUTH_FAILURE_LEN, PASSWORD_ATTEMPT_LEN = 76, 60, 92
BULK_LEN = 1448

KEX_ALGORITHMS = ("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
                  "ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,"
                  "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256")
HOST_KEY_ALGORITHMS = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"
CIPHERS = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
MACS = ("umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
        "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1")
COMPRESSION = "none,zlib@openssh.com"


def string(data):
    return struct.pack("!I", len(data)) + data


def packet(msg_type, payload):
    """RFC 4253 binary packet before encryption: total length a multiple of 8, at least 4 bytes of padding."""
    padding = 8 - (4 + 2 + len(payload)) % 8
    padding += 8 if padding < 4 else 0
    return struct.pack("!IBB", 2 + len(payload) + padding, padding, msg_type) + payload + bytes(padding)


def kexinit(rng, kex_algorithms):
    lists = (kex_algorithms, HOST_KEY_ALGORITHMS, CIPHERS, CIPHERS, MACS, MACS, COMPRESSION, COMPRESSION, "", "")
    return packet(KEXINIT, rng.randbytes(16) + b"".join(string(name_list.encode()) for name_list in lists) + bytes(5))


def ecdh_reply(rng):
    host_key = string(b"ssh-ed25519") + string(HOST_KEY)
    signature = string(b"ssh-ed25519") + string(rng.randbytes(64))
    return packet(ECDH_REPLY, string(host_key) + string(rng.randbytes(32)) + string(signature))


def messages(rng, attempts=3, bulk_segments=0):
    """Full login with `attempts` failed passwords after the initial "none" query, then client bulk ciphertext."""
    auth = [(True, rng.randbytes(AUTH_NONE_LEN)), (False, rng.randbytes(AUTH_FAILURE_LEN))]
    for _ in range(attempts):
        auth += [(True, rng.randbytes(PASSWORD_ATTEMPT_LEN)), (False, rng.randbytes(AUTH_FAILURE_LEN))]
    return ([(False, SERVER_BANNER + b"\r\n"), (True, CLIENT_BANNER + b"\r\n"),
             (True, kexinit(rng, KEX_ALGORITHMS + ",ext-info-c")), (False, kexinit(rng, KEX_ALGORITHMS)),
             (True, packet(ECDH_INIT, string(rng.randbytes(32)))), (False, ecdh_reply(rng) + packet(NEWKEYS, b"")),
             (True, packet(NEWKEYS, b"")),
             (True, rng.randbytes(SERVICE_REQUEST_LEN)), (False, rng.randbytes(SERVICE_ACCEPT_LEN))]
            + auth + [(True, rng.randbytes(BULK_LEN)) for _ in range(bulk_segments)])
