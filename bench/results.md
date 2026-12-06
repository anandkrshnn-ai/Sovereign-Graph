# Benchmark results

```
corpus: 2100 strings (200 per type x 7 types + 700 negatives)

| Type | Naive P | Naive R | Validated P | Validated R |
|---|---|---|---|---|
| aadhaar | 0.409 | 1.000 | 0.909 | 1.000 |
| pan | 0.775 | 1.000 | 1.000 | 1.000 |
| gstin | 0.717 | 1.000 | 1.000 | 1.000 |
| ifsc | 1.000 | 1.000 | 1.000 | 1.000 |
| upi | 0.781 | 1.000 | 0.781 | 1.000 |
| in_phone | 1.000 | 1.000 | 0.995 | 1.000 |
| email | 1.000 | 1.000 | 1.000 | 1.000 |
| **all** | **0.744** | **1.000** | **0.948** | **1.000** |

false positives: naive 482 -> validated 77 (84% fewer)
false positives by type (validated): aadhaar=20, in_phone=1, upi=56
missed identifiers: naive 0 -> validated 0

policy: p50 0.066 ms, p99 4.741 ms over 3000 evaluations
audit: 5000 entries, append 206/s, verify 0.52 s (9567 entries/s)
```
