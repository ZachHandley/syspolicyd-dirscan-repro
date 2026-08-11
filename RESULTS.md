# Measured results

Host: MacBook Pro, Apple **M5**, **macOS 26.5.1 (25F80)**, arm64e. Run 2026-08-11 via [`repro.sh`](repro.sh).

`spctl --assess --type execute --ignore-cache -v` timed against a **constant** binary placed inside a directory of **N** neutral sibling files. The binary's bytes never change, the cache is bypassed, and only **N** varies — so any change in time is the cost of the assessment enumerating the enclosing directory. `spctlB_ms` is the median of 3 runs; `sp_dCPU_s` is the CPU seconds `syspolicyd` accumulated across the step.

```
N       mkfiles_s  firstA_ms  cachedA_ms  assessA_ms  spctlB_ms  sp_dCPU_s
0       0.03       2.131      2.329       -0.198      133.417    0.09
100     0.04       2.196      2.451       -0.255       99.252    0.06
1000    0.07       2.334      2.241        0.093      100.688    0.08
10000   0.43       3.183      2.224        0.959      113.509    0.09
50000   2.71       2.863      2.489        0.374      205.211    0.23
100000  6.45       2.923      2.724        0.199      441.841    0.54
200000  15.03      2.634      2.502        0.132      847.339    1.16
```

## Reading the numbers

- **`spctlB_ms` (the assessment) scales ~linearly with N.** There is a fixed floor of ~100–130 ms (process spawn + XPC + constant assessment work). Above ~50k the directory-enumeration term dominates and is linear: **205 → 442 → 847 ms** as N goes **50k → 100k → 200k** — each doubling of directory size roughly doubles the assessment time.
- **`sp_dCPU_s` rises in lockstep** (0.09 → 0.23 → 0.54 → 1.16 s), confirming the time is CPU spent walking the directory, not I/O wait.
- At **N = 200,000** (≈ a real bloated `target/debug/deps`), a *single* assessment costs **~0.85 s** wall and **>1 s** of `syspolicyd` CPU. A build that re-execs thousands of freshly-linked binaries out of such a directory multiplies that into minutes of pegged CPU — the wedge.

## About `firstA` / `cachedA` (plain exec)

`firstA_ms` (first exec of a fresh-cdhash binary) and `cachedA_ms` (second exec) are both flat at ~2.5 ms, so `assessA_ms` is noise. **A plain `exec` of a freshly-compiled, non-quarantined local binary did not trigger a measurable synchronous first-exec assessment on this system.** The O(N) cost lives in the *assessment*, which `spctl --assess` triggers deterministically; in production the trigger is the kernel's first-exec provenance check for binaries carrying `com.apple.provenance` (which cargo artifacts do). See the README's "trigger" note.
