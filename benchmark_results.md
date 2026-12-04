# Benchmark results (synthetic traffic only)

Environment: Python 3.9.6, Darwin arm64. Timings depend on the machine.

## Latency per 1,000 flows

| stage              | median_ms | p95_ms  | packets |
| ------------------ | --------- | ------- | ------- |
| feature extraction | 125.134   | 149.376 | 124103  |
| inference          | 14.941    | 15.670  | 124103  |

## Evasion (attack flows modified, model unchanged)

| scenario                   | supervised_recall | anomaly_recall | hybrid_recall | hybrid_false_positive |
| -------------------------- | ----------------- | -------------- | ------------- | --------------------- |
| unmodified                 | 1.000             | 0.547          | 1.000         | 0.015                 |
| jitter up to 0.1 s         | 0.399             | 0.624          | 0.703         | 0.017                 |
| jitter up to 2 s           | 0.624             | 0.540          | 0.641         | 0.019                 |
| rate cut to 25%            | 0.636             | 0.260          | 0.646         | 0.014                 |
| rate cut to 5%             | 0.304             | 0.316          | 0.462         | 0.011                 |
| random padding             | 0.474             | 0.486          | 0.663         | 0.015                 |
| 5% rate + jitter + padding | 0.001             | 0.385          | 0.386         | 0.014                 |

## Unseen attack (class removed from training)

| unseen_attack | supervised_recall | anomaly_recall | hybrid_recall | hybrid_false_positive |
| ------------- | ----------------- | -------------- | ------------- | --------------------- |
| syn_flood     | 0.000             | 1.000          | 1.000         | 0.015                 |
| udp_flood     | 0.000             | 0.713          | 0.713         | 0.015                 |
| http_flood    | 0.000             | 0.000          | 0.000         | 0.015                 |
