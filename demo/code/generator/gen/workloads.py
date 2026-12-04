"""Workloads: factories of `next_plan(flow_number, rng) -> FlowPlan` for each protocol, shadows, raw flows and mixes.

Each plan states what one flow adds to Zeek's logs in a single pass under local.zeek: per-flow lines (`logs`), weird
names (`weirds`), and deduplicated lines (`once`): x509 (by cert hash), known_certs and SSL::Invalid_Server_Cert (by
server and cert), and SSH::Password_Guessing (by client IP after GUESSING_THRESHOLD failed connections).
"""
from collections import Counter

from gen import conversation as conv
from gen import dns as dns_wire
from gen import http as http_wire
from gen import ssh as ssh_wire
from gen import tls as tls_wire
from gen import x509
from gen.flows import client_endpoint
from gen.scheduler import FlowPlan

SERVERS = {"raw": 0x0AC80001, "http": 0x0AC80101, "dns": 0x0AC80201, "tls": 0x0AC80301, "ssh": 0x0AC80401}
SERVICE_BY_SERVER = {SERVERS["raw"]: "-", SERVERS["http"]: "http", SERVERS["dns"]: "dns", SERVERS["tls"]: "ssl",
                     SERVERS["ssh"]: "ssh"}
RAW_PORT = 9000
GUESSING_THRESHOLD = 30         # SSH::password_guesses_limit; one ssh_auth_failed per connection
SSH_ATTEMPTS = 3                # failed passwords per SSH flow, after the initial "none" query
RAW_PAYLOAD = bytes(6)          # gen_pcap.py's data packets: 6 B of zeros in a 60 B frame
HANDSHAKE_AND_TEARDOWN = len(conv.HANDSHAKE) + len(conv.TEARDOWN)


def fixed(value):
    return lambda rng: value


def endpoint(server, port, dpd):
    return SERVERS[server], RAW_PORT if dpd else port


def raw(packets_per_flow):
    """gen_pcap.py's churn flow: handshake, packets_per_flow - 6 alternating 6 B PSH|ACK writes, FIN teardown."""
    def next_plan(flow_number, rng):
        writes = packets_per_flow(rng) - HANDSHAKE_AND_TEARDOWN
        messages = [(index % 2 == 0, RAW_PAYLOAD) for index in range(writes)]
        return FlowPlan("raw", "tcp", SERVERS["raw"], RAW_PORT, conv.tcp_conversation(messages), Counter(conn=1),
                        Counter())
    return next_plan


def http(body_len, transactions=1, method="GET", dpd=False):
    server_ip, port = endpoint("http", 80, dpd)
    weirds = Counter() if method == "GET" else Counter(unknown_HTTP_method=1)

    def next_plan(flow_number, rng):
        segments = conv.tcp_conversation(http_wire.transactions(transactions, body_len(rng), method))
        return FlowPlan("http", "tcp", server_ip, port, segments,
                        Counter(conn=1, http=transactions, files=transactions), weirds)
    return next_plan


def dns(pairs):
    def next_plan(flow_number, rng):
        return FlowPlan("dns", "udp", SERVERS["dns"], 53, conv.udp_conversation(dns_wire.exchanges(pairs, rng)),
                        Counter(conn=1, dns=pairs), Counter())
    return next_plan


def tls12(bulk_records=0, unique_certs=True, dpd=False):
    server_ip, port = endpoint("tls", 443, dpd)

    def next_plan(flow_number, rng):
        leaf, cert_id = (x509.unique_leaf(flow_number), flow_number) if unique_certs else (x509.LEAF, "template")
        once = tuple((log, (server_ip, port, cert_id), 1) for log in ("x509", "known_certs", "notice"))
        segments = conv.tcp_conversation(tls_wire.tls12_messages(rng, leaf, bulk_records))
        return FlowPlan("tls12", "tcp", server_ip, port, segments, Counter(conn=1, ssl=1), Counter(), once)
    return next_plan


def tls13(bulk_records=0):
    def next_plan(flow_number, rng):
        segments = conv.tcp_conversation(tls_wire.tls13_messages(rng, bulk_records))
        return FlowPlan("tls13", "tcp", SERVERS["tls"], 443, segments, Counter(conn=1, ssl=1), Counter())
    return next_plan


def ssh(bulk_segments=0):
    def next_plan(flow_number, rng):
        client_ip = client_endpoint(flow_number, "tcp")[0]
        segments = conv.tcp_conversation(ssh_wire.messages(rng, SSH_ATTEMPTS, bulk_segments))
        return FlowPlan("ssh", "tcp", SERVERS["ssh"], 22, segments, Counter(conn=1, ssh=1), Counter(),
                        (("notice", ("SSH::Password_Guessing", client_ip), GUESSING_THRESHOLD),))
    return next_plan


def shadow(workload):
    """Same flows with zeroed payloads on the raw server's port 9000: equal packet and byte load, no analyzer."""
    def next_plan(flow_number, rng):
        plan = workload(flow_number, rng)
        return FlowPlan(plan.kind + "_shadow", plan.transport, SERVERS["raw"], RAW_PORT, conv.shadow(plan.segments),
                        Counter(conn=1), Counter())
    return next_plan


def mix(weighted):
    """Each new flow's workload is drawn from [(weight, workload)] with the scheduler's seeded rng."""
    weights, choices = [weight for weight, _ in weighted], [workload for _, workload in weighted]
    if sum(weights) <= 0:
        raise ValueError(f"mix weights must sum to a positive number, got {weights}")

    def next_plan(flow_number, rng):
        return rng.choices(choices, weights)[0](flow_number, rng)
    return next_plan
