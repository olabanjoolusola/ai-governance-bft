| Scenario | Failed | Commit rate | Throughput, mean ± SD (req/s) | Mean latency, mean ± SD (ms) | P95 (ms) |
|---|---:|---:|---:|---:|---:|
| Proxy baseline | 0 | 1.000 | 113.32 ± 1.60 | 8.54 ± 0.12 | 9.24 |
| National latency | 0 | 1.000 | 12.04 ± 0.05 | 82.69 ± 0.34 | 87.97 |
| International latency | 0 | 1.000 | 3.75 ± 0.01 | 266.18 ± 0.42 | 277.54 |
| International plus one failure | 1 | 1.000 | 3.79 ± 0.01 | 263.24 ± 0.58 | 277.97 |
