"""Heavy-tailed flow sizes: a lognormal clamped to [low, high] whose clamped mean is fixed, and size summaries.

mu is solved by bisection on the closed-form clamped expectation
    E[clamp(X)] = low * P(X < low) + e^(mu + sigma^2/2) * [Phi(b - sigma) - Phi(a - sigma)] + high * P(X > high),
with a, b = (ln low - mu) / sigma, (ln high - mu) / sigma, so every sigma has the same mean without sampling noise.
"""
import math


def normal_cdf(x):
    return 0.5 * math.erfc(-x / math.sqrt(2))


def clamped_mean(mu, sigma, low, high):
    if sigma == 0:
        return min(max(math.exp(mu), low), high)
    a, b = (math.log(low) - mu) / sigma, (math.log(high) - mu) / sigma
    middle = math.exp(mu + sigma * sigma / 2) * (normal_cdf(b - sigma) - normal_cdf(a - sigma))
    return low * normal_cdf(a) + middle + high * normal_cdf(-b)


def solve_mu(sigma, mean, low, high):
    if not low < mean < high:
        raise ValueError(f"mean {mean} must lie strictly inside the clamp range [{low}, {high}]")
    if sigma == 0:
        return math.log(mean)
    below, above = math.log(low) - 10 * sigma, math.log(high) + 10 * sigma      # clamped means ~low and ~high
    for _ in range(200):
        middle = (below + above) / 2
        below, above = (middle, above) if clamped_mean(middle, sigma, low, high) < mean else (below, middle)
    return (below + above) / 2


def sampler(sigma, mean, low, high):
    """draw(rng) -> integer size from the clamped lognormal with the given clamped mean."""
    mu = solve_mu(sigma, mean, low, high)
    return lambda rng: round(min(max(rng.lognormvariate(mu, sigma), low), high))


def summarize(values):
    """Mean, nearest-rank p50/p90/p99, and the share of the total held by the largest 1 % and 10 % of values."""
    if not values:
        raise ValueError("cannot summarize an empty size list")
    ordered, total = sorted(values), sum(values)
    count = len(ordered)

    def percentile(p):
        return ordered[max(1, math.ceil(p / 100 * count)) - 1]

    def top_share(fraction):
        return sum(ordered[-max(1, math.ceil(fraction * count)):]) / total

    return {"mean": total / count, "p50": percentile(50), "p90": percentile(90), "p99": percentile(99),
            "top1_share": top_share(0.01), "top10_share": top_share(0.10)}
