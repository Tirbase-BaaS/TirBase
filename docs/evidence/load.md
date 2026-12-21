# Load measurement

Machine: see below (measured on this host).

- OS/arch: macos / x86_64
- Host: JPro-MacBook.local
- Logical CPUs: 12
- CPU: Intel(R) Core(TM) i9-8950HK CPU @ 2.90GHz
- RAM: 16 GiB
- Ops per device: 100 (10 for the 10,000-device case)

| devices | admissions | wall (s) | throughput (admits/s) | avg latency (us) | p99 latency (us) | peak RSS (MiB) | RSS delta (MiB) | CPU (s) | event-log size (KiB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 10000 | 37.743 | 265 | 494 | 917 | 10.9 | 6.6 | 31.897 | 1128.0 |
| 1000 | 100000 | 356.070 | 281 | 465 | 1106 | 18.3 | 7.3 | 298.123 | 11156.0 |
| 10000 | 100000 | 335.583 | 298 | 432 | 1118 | 26.2 | 7.1 | 279.362 | 11184.0 |
