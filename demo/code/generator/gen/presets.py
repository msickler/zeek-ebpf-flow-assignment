"""The workload table: per-protocol short/long shapes and their shadows, hard tests, mixes and
flow-size skew. Every preset runs at concurrency 100 and about 1M packets; `params` go into the sidecar."""
from collections import namedtuple

from gen import sizes
from gen import workloads as w
from gen.http import BAD_METHOD

Preset = namedtuple("Preset", "workload packets params")
CONCURRENCY = 100
PACKETS = 1_000_000
MIX_WEB = {"dns": 40, "tls13": 35, "tls12": 10, "http": 10, "ssh": 1, "raw": 4}     # flow shares, percent
TLS12_PERCENTS = (0, 25, 50, 75, 100)
RAW_PACKETS = 20
SKEW_SIGMAS, SKEW_MEAN, SKEW_RANGE = (0.0, 0.5, 1.0, 1.5, 2.0), 20, (6, 500)                 # packets per flow
HTTP_SKEW_SIGMAS, HTTP_SKEW_MEAN, HTTP_SKEW_RANGE = (0.0, 1.0, 2.0), 16384, (256, 512 * 1024)   # body bytes


def protocol_workloads():
    return {"http_short": w.http(w.fixed(1024)), "http_long": w.http(w.fixed(256 * 1024)),
            "dns_short": w.dns(1), "dns_long": w.dns(20),
            "tls12_short": w.tls12(), "tls12_long": w.tls12(bulk_records=100),
            "tls13_short": w.tls13(), "tls13_long": w.tls13(bulk_records=100),
            "ssh_short": w.ssh(), "ssh_long": w.ssh(bulk_segments=200)}


def hard_workloads():
    return {"tls12_certpool1": w.tls12(unique_certs=False), "http_dpd": w.http(w.fixed(1024), dpd=True),
            "tls12_dpd": w.tls12(dpd=True), "http_keepalive": w.http(w.fixed(1024), transactions=20),
            "http_badmethod": w.http(w.fixed(1024), method=BAD_METHOD)}


def mix_workloads(protocols):
    short = {"dns": protocols["dns_short"], "tls13": protocols["tls13_short"], "tls12": protocols["tls12_short"],
             "http": protocols["http_short"], "ssh": protocols["ssh_short"], "raw": w.raw(w.fixed(RAW_PACKETS))}
    mixes = {"mix_web": (w.mix([(share, short[kind]) for kind, share in MIX_WEB.items()]), {})}
    mixes.update({f"mix_tls12_f{percent}": (w.mix([(percent, short["tls12"]), (100 - percent, short["tls13"])]),
                                            {"tls12_percent": percent}) for percent in TLS12_PERCENTS})
    return mixes


def skew_workloads():
    packets = {f"skew_s{index}": (w.raw(sizes.sampler(sigma, SKEW_MEAN, *SKEW_RANGE)), {"sigma": sigma, "mean": SKEW_MEAN})
               for index, sigma in enumerate(SKEW_SIGMAS)}
    bodies = {f"skew_http_s{index}": (w.http(sizes.sampler(sigma, HTTP_SKEW_MEAN, *HTTP_SKEW_RANGE)),
                                      {"sigma": sigma, "mean": HTTP_SKEW_MEAN})
              for index, sigma in enumerate(HTTP_SKEW_SIGMAS)}
    return {**packets, **bodies}


def presets(scale=1.0):
    """{name: Preset}; `scale` shrinks packet counts for local validation runs."""
    if scale <= 0:
        raise ValueError(f"scale must be positive, got {scale}")
    packets = max(1, int(PACKETS * scale))
    protocols = protocol_workloads()
    table = {name: (workload, {}) for name, workload in protocols.items()}
    table.update({name + "_shadow": (w.shadow(workload), {"shadow_of": name}) for name, workload in protocols.items()})
    table.update({name: (workload, {}) for name, workload in hard_workloads().items()})
    table.update(mix_workloads(protocols))
    table.update(skew_workloads())
    return {name: Preset(workload, packets, params) for name, (workload, params) in table.items()}
