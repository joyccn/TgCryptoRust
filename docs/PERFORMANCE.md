# Performance measurements

CTR and CBC decryption can process independent AES blocks in batches. The
batch width depends on the RustCrypto backend and the input length. Short
Python calls avoid releasing and reacquiring the GIL below 16 KiB. Safety
checks, output initialization, and key zeroization remain enabled.

## Reproduce

Build the release native extension, then run from the repository root:

```sh
.venv/bin/maturin develop --release --locked
RAYON_NUM_THREADS=4 .venv/bin/python benchmarks/benchmark_python.py --output /tmp/tgcryptors-timings.json
```

The script reports median microseconds per call over three timing batches. Each
operation warms up four times; each batch performs
`max(16, min(10000, 16 * 1024 * 1024 // size))` calls. Both versions used this same
workload. Output allocation and the Python/native call are included; the
`*_stream` cases retain the expanded key and cipher state between calls.

To measure Rust without the Python boundary:

```sh
cargo bench -p tgcryptors-core --bench benchmark --locked
```

The `preexpanded` group reuses a key and output buffer. Other groups include key
expansion and allocation. Sizes include small messages and bulk transfers rather
than only very large buffers.

## Backend-width batching after 2.0.1

CBC encryption selects the backend once and carries the chaining block through
the loop. CBC decryption uses the backend's bulk API to decrypt directly into
the output, then XORs each block with its preceding ciphertext. CTR selects
the backend once per sequential slice and generates counters for its parallel
lanes. Short CTR slices skip wide-key setup on VAES. The 256 KiB Rayon
thresholds and 64 KiB chunk sizes are unchanged.

Criterion compared `323f1e3` with this change on Linux x86_64, AMD EPYC 9V74
with VAES512, Rust 1.100.1, RustCrypto AES 0.9.4, and four Rayon threads. These
are point estimates in microseconds per call with an expanded key and a reused
output buffer. Each case used 30 samples, 0.5 seconds of warm-up and at least
0.75 seconds of measurement.

| Operation | Input | 2.0.1 (µs) | Updated (µs) |
| --- | ---: | ---: | ---: |
| CBC encrypt | 64 B | 0.0578 | 0.0302 |
| CBC encrypt | 1 KiB | 1.517 | 1.038 |
| CBC encrypt | 16 KiB | 25.35 | 18.92 |
| CBC encrypt | 256 KiB | 465.0 | 284.2 |
| CBC encrypt | 1 MiB | 1,874 | 1,096 |
| CBC decrypt | 64 B | 0.0634 | 0.0163 |
| CBC decrypt | 1 KiB | 0.467 | 0.102 |
| CBC decrypt | 16 KiB | 6.639 | 1.618 |
| CBC decrypt | 256 KiB | 107.5 | 59.20 |
| CBC decrypt | 1 MiB | 258.4 | 82.71 |
| CTR | 64 B | 0.0465 | 0.0186 |
| CTR | 1 KiB | 0.401 | 0.167 |
| CTR | 16 KiB | 5.870 | 2.426 |
| CTR | 256 KiB | 97.69 | 61.35 |
| CTR | 1 MiB | 201.5 | 98.86 |

With `RUSTFLAGS='--cfg aes_backend="soft"'` on the same host, CBC decryption
improved from 7.04 to 5.55 µs at 1 KiB and from 118.1 to 84.3 µs at 16 KiB.
CTR at 64 B took 0.567 µs before and 0.592 µs after. Criterion detected a
roughly 5% regression in that case. The 1 and 16 KiB CTR results and the CBC
encryption comparisons showed no material change at this run's 5% noise
threshold.

Run the command on the baseline and updated sources with the same Criterion
output directory and hardware settings. For the baseline, use
`--save-baseline release-2.0.1` in place of `--baseline release-2.0.1`.

```sh
RAYON_NUM_THREADS=4 cargo bench -p tgcryptors-core --bench benchmark --locked -- \
  'preexpanded/(ctr|cbc_encrypt|cbc_decrypt)/(64|1024|16384|262144|1048576)$' \
  --sample-size 30 --warm-up-time 0.5 --measurement-time 0.75 --baseline release-2.0.1
```

The Python benchmark used CPython 3.15.2, both editable native builds and the
same CPU and Rayon settings. The script ran twice per build in baseline,
updated, updated, baseline order with five timing batches per run. The table
uses the median of each pair of runs and includes Python calls and output
allocation.

| Python operation | Input | 2.0.1 (µs) | Updated (µs) |
| --- | ---: | ---: | ---: |
| CTR one-shot | 64 B | 0.279 | 0.284 |
| CTR streaming | 64 B | 0.155 | 0.094 |
| CTR streaming | 16 KiB | 7.361 | 2.537 |
| CBC encrypt | 1 MiB | 1,633 | 1,095 |
| CBC decrypt | 1 KiB | 0.645 | 0.348 |
| CBC decrypt | 1 MiB | 249.0 | 104.0 |

The broad run initially showed a slower 16 KiB IGE one-shot sample
(34.71 to 40.01 µs). A targeted repeat on one pinned CPU produced median
times of 33.55 µs before and 33.88 µs after, so the initial difference did
not recur.

The results cover synthetic calls on one shared cloud host. Application I/O,
ARM performance, and Telegram network latency require separate measurements.

## Observed comparison

These measurements used the same managed Linux x86_64 environment on an AMD EPYC
9V74 CPU, CPython 3.14.8, Rust 1.99.1, the repository's release profile, hardware
AES, and four Rayon threads. The 1.3.1 baseline was captured before the changes;
2.0.0 was measured after rebuilding the final native extension with eight-block
batching. No compiler process was active when the final sample began.

Times are microseconds per call; smaller is better. Changes below a few percent
should be treated as noise.

| Operation | Input | 1.3.1 | 2.0.0 | Time change |
| --- | ---: | ---: | ---: | ---: |
| CTR | 64 B | 0.491 | 0.365 | -26% |
| IGE encrypt | 64 B | 0.532 | 0.373 | -30% |
| CTR | 1 KiB | 1.242 | 0.946 | -24% |
| CBC encrypt | 1 KiB | 2.680 | 1.883 | -30% |
| CBC decrypt | 1 KiB | 1.232 | 0.689 | -44% |
| IGE encrypt | 1 KiB | 2.363 | 1.953 | -17% |
| CTR | 16 KiB | 12.306 | 10.071 | -18% |
| CBC decrypt | 16 KiB | 10.993 | 7.897 | -28% |
| IGE encrypt | 16 KiB | 26.314 | 26.412 | +0.4% |
| CTR | 1 MiB | 333.799 | 307.271 | -8% |
| CBC encrypt | 1 MiB | 2601.927 | 1608.517 | -38% |
| CBC decrypt | 1 MiB | 301.427 | 246.803 | -18% |
| IGE encrypt | 1 MiB | 2085.782 | 1816.696 | -13% |
| CTR streaming | 1 MiB | 377.354 | 250.445 | -34% |

All recorded operations and sizes are available in
[the 1.3.1 baseline](../benchmarks/results/1.3.1.json) and
[the 2.0.0 report](../benchmarks/results/2.0.0.json).

These are short synthetic microbenchmarks on a shared cloud CPU, without CPU
pinning, frequency control, or statistical confidence intervals. Scheduling,
CPU quotas, caches, and Rayon wakeups can affect results, especially the larger
parallel cases. They do not establish a universal speedup, software-backend or
ARM performance, network throughput, or TDLib application performance. Compare
on your deployment hardware with a representative workload before selecting
thread counts or making latency guarantees.

## Python input and object overhead

A follow-up review of `python/` and its binding retained direct native exports,
removed three small CTR `Vec` snapshots in favor of fixed-size arrays, and
removed the duplicate IGE expanded key. IV/state buffer leases and mutable data
snapshots remain in place. The Python guide explains when to choose immutable
inputs or reusable stream objects.

Reproduce this workload with:

```sh
RAYON_NUM_THREADS=4 .venv/bin/python benchmarks/benchmark_python_inputs.py --output /tmp/tgcryptors-input-timings.json
```

Both samples use CPython 3.14.8 and four Rayon threads on the same machine. The
baseline precedes these binding changes, after the original 2.0.0 AES changes;
both were development builds reporting version 2.0.0 before publication.
The JSON phase and source revision distinguish them; the version string alone
does not.

| Operation | Before (µs) | After (µs) | Time change |
| --- | ---: | ---: | ---: |
| IGE object construction | 0.636 | 0.375 | -41% |
| CTR 16 B, mutable key | 0.363 | 0.300 | -17% |
| CTR 16 B, mutable IV/state | 0.415 | 0.370 | -11% |
| CTR 1 KiB, mutable IV/state | 1.208 | 0.987 | -18% |
| CTR 1 KiB, all mutable inputs | 1.428 | 1.225 | -14% |
| CTR 1 KiB, immutable inputs | 0.902 | 0.956 | +6% |

The immutable 1 KiB sample was slower by 0.054 µs; other immutable sizes varied
in both directions. These short shared-CPU measurements do not establish a
speedup for every input. Large mutable inputs still pay the necessary snapshot
cost, and the large parallel samples are particularly sensitive to scheduling.

On this build, `Ige256.__basicsize__` fell from 1,984 to 1,024 bytes, a 48.4%
reduction in fixed instance size. This excludes allocator overhead and any
caller-owned buffers, and sizes may differ across builds and platforms.

Full samples: [before](../benchmarks/results/python-inputs-before.json) and
[after](../benchmarks/results/python-inputs-after.json).

## Telegram handling in 2.0.1

CTR now generates each four/eight-block counter batch using full-width wrapping
arithmetic instead of repeated bytewise carry loops. IGE selects RustCrypto's
backend once per complete call using safe backend closures. Counter order,
opaque zeroized schedules and hardware/software compatibility are retained.

These historical comparisons used Rust 1.89.0 and hardware AES on the same
Linux x86_64 AMD EPYC 9V74 machine. Each Criterion comparison kept the AES
dependency fixed: 0.9.3 for CTR and 0.9.4 for IGE. Both retain output and an
expanded key and reset their counter/IV per iteration. Samples used 30
measurements, two seconds measurement time and one second warm-up.

| Encryption workload | Bytes | Before (ns) | After (ns) | Time reduction |
| --- | ---: | ---: | ---: | ---: |
| CTR | 64 | 52.22 | 37.70 | 27.8% |
| CTR | 1,024 | 551.79 | 355.23 | 35.6% |
| CTR | 16,384 | 8,721.93 | 5,504.48 | 36.9% |
| IGE | 64 | 160.13 | 114.44 | 28.5% |
| IGE | 1,024 | 2,299.24 | 2,080.79 | 9.5% |
| IGE | 16,384 | 35,813.25 | 32,907.46 | 8.1% |

Recorded estimates and commands:
[CTR counter batching](../benchmarks/results/ctr-counter-comparison.json) and
[IGE dispatch](../benchmarks/results/ige-dispatch-comparison.json).

The final Python extension was also rebuilt and measured against baseline
commit `74b216b` on CPython 3.14.10 with four Rayon threads and five timing
batches. Both extensions report 2.0.0. Labels, source revision/dirty state and
AES version identify the development build measured before the 2.0.1 version
bump. These end-to-end samples include the dependency refresh, output
allocation and Python/native call overhead.

| Python operation | Input | Before (µs) | After (µs) | Time change |
| --- | ---: | ---: | ---: | ---: |
| CTR | 64 B | 0.363 | 0.308 | -15.2% |
| CTR | 1 KiB | 0.915 | 0.654 | -28.5% |
| CTR | 16 KiB | 9.450 | 6.021 | -36.3% |
| IGE encrypt | 64 B | 0.412 | 0.315 | -23.5% |
| IGE encrypt | 1 KiB | 2.641 | 2.272 | -14.0% |
| IGE encrypt | 16 KiB | 38.239 | 33.429 | -12.6% |
| CBC decrypt | 256 KiB | 90.478 | 103.383 | +14.3% |
| CBC decrypt | 1 MiB | 198.103 | 243.460 | +22.9% |

Large parallel CBC-decryption samples were slower and remain in the report.
Scheduling affects these cases; the data does not establish an improvement in
every mode or size. On the final build, reusable 64-byte CBC encryption took
0.206 µs per call versus 0.329 µs one-shot, and decryption 0.132 versus 0.244 µs.
Streaming advances state across calls; one-shot samples restart it. Choose
message boundaries correctly rather than selecting an API solely by timing.

```sh
RAYON_NUM_THREADS=4 .venv/bin/python benchmarks/benchmark_python.py \
  --repeats 5 --label my-built-revision --output /tmp/telegram-refresh.json
```

The Rust compiler must be on PATH to record its version. Source metadata
identifies the checkout, not an independently verified binary; rebuild first.
Python reports: [before](../benchmarks/results/telegram-refresh-before.json)
and [after](../benchmarks/results/telegram-refresh-after.json).

An executor reset removed the original local benchmark files before commit.
The follow-up JSON reports were recovered from the recorded tool output:
point estimates and Python timings are exact; Criterion confidence intervals
are explicitly marked as console-rounded. Original raw samples and
full-precision interval metadata are unavailable. These are historical results,
not a new measurement on the recovered executor.

The synthetic shared-CPU results do not measure Telegram network latency,
authentication, ARM, software-backend performance or Python 3.15 performance.
Benchmark representative workloads on deployment hardware before changing
Rayon thread counts or promising latency/throughput guarantees.
