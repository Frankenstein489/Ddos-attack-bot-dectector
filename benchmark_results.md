# Benchmark results (synthetic traffic only)

Environment: Python 3.9.25, Linux x86_64. Timings depend on the machine.

## Latency per 1,000 flows

| stage | median_ms | p95_ms | packets |
|---|---|---|---|
| feature extraction | 194.506 | 212.185 | 124103 |
| inference | 21.325 | 27.597 | 124103 |

## Evasion (attack flows modified, model unchanged)

| scenario | supervised_recall | anomaly_recall | hybrid_recall | hybrid_false_positive |
|---|---|---|---|---|
| unmodified | 1.000 | 0.547 | 1.000 | 0.015 |
| jitter up to 0.1 s | 0.397 | 0.625 | 0.702 | 0.017 |
| jitter up to 2 s | 0.624 | 0.540 | 0.641 | 0.019 |
| rate cut to 25% | 0.636 | 0.262 | 0.648 | 0.014 |
| rate cut to 5% | 0.306 | 0.313 | 0.460 | 0.011 |
| random padding | 0.474 | 0.487 | 0.663 | 0.015 |
| 5% rate + jitter + padding | 0.001 | 0.384 | 0.385 | 0.014 |

## Unseen attack (class removed from training)

| unseen_attack | supervised_recall | anomaly_recall | hybrid_recall | hybrid_false_positive |
|---|---|---|---|---|
| syn_flood | 0.000 | 1.000 | 1.000 | 0.015 |
| udp_flood | 0.000 | 0.713 | 0.713 | 0.015 |
| http_flood | 0.000 | 0.000 | 0.000 | 0.015 |
