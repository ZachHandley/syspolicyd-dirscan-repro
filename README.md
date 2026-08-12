# syspolicyd-dirscan-repro

**macOS Gatekeeper / `syspolicyd` code assessment is O(N) in the number of files in the executable's *enclosing directory*.**

On macOS 26 (Apple Silicon), assessing a single Mach-O for code signing / Gatekeeper enumerates the **entire enclosing directory** to decide whether the binary is the main executable of a bundle. When that directory is large — e.g. a Rust `target/debug/deps` holding hundreds of thousands of build artifacts — **every** assessment does a full directory walk. A build that triggers thousands of assessments then pegs a `syspolicyd` core, freezes app launches system-wide, and can stall shutdown.

This repo reproduces and measures the O(N) cost, and includes the exact call stack from a production `syspolicyd` CPU-budget blowout.

> **Not the FD-exhaustion bug.** This is distinct from the known `syspolicyd` file-descriptor exhaustion ([openai/codex#25882](https://github.com/openai/codex/issues/25882)), where syspolicyd leaks FDs under a flood of denied `posix_spawn`s until it hits `EMFILE`. Here **open file descriptors stay at 0** — the cost is pure CPU spent walking the directory, and a *single* assessment is expensive when the directory is large.

## Mechanism

`SecStaticCodeCreateWithPath` → `Security::CodeSigning::DiskRep::bestGuess` classifies a path by asking CoreFoundation whether it "might be a bundle":

```
SecStaticCodeCreateWithPath
  └─ DiskRep::bestGuess
       └─ _CFBundleCreate ( _CFBundleCreateWithExecutableURLIfMightBeBundle )
            └─ _CFBundleGetBundleVersionForURL
                 └─ _CFIterateDirectory
                      └─ readdir
                           └─ getdirentries64          ← walks EVERY sibling
```

`bestGuess` lives in Apple's open-source `Security` framework (`OSX/libsecurity_codesigning/lib/diskrep.cpp`). For a loose executable that is **not** inside a bundle, CoreFoundation still enumerates every sibling in the directory before concluding "not a bundle." That enumeration is **O(number of entries in the directory)** — and it runs on every assessment.

## It doesn't just slow `spctl` — it gates every process launch (kernel-confirmed)

A system-wide kernel stackshot taken during a build storm shows the kernel's `AppleSystemPolicy` MACF exec hook holding **every** launch in `waitForEvaluation(syspolicyd_evaluation)` until syspolicyd replies — and syspolicyd's reply *is* the O(N) `bestGuess → readdir` walk, descending into an APFS directory read-write lock:

```
kernel:     AppleSystemPolicy::procNotifyExecComplete
              → waitForEvaluation(syspolicyd_evaluation)      <- every exec blocks here
syspolicyd: SecStaticCodeCreateWithPath → bestGuess → _CFIterateDirectory
              → readdir → getdirentries64 → apfs_vnop_readdir → IORWLockWrite
```

So a burst of launches out of one large directory **serializes process creation system-wide** — **20 execs were blocked in a single 5-second sample**. This is why freshly-linked binaries hang in `_dyld_start` pre-main, app launches freeze machine-wide, and shutdown can stall. Full stackshot: [`evidence/launch-gate-stackshot.txt`](evidence/launch-gate-stackshot.txt).

## Production evidence

From `syspolicyd`'s own `cpu_resource.diag` (macOS 26.5.1) captured during a large Rust build — full trace in [`evidence/syspolicyd-bestGuess-stack.txt`](evidence/syspolicyd-bestGuess-stack.txt):

- The build's `target/debug/deps` held **224,460** files.
- `syspolicyd` burned **90 s of CPU over 144 s (62%)**, exceeding its **50% / 180 s** budget — entirely in the `bestGuess → CFBundle → readdir` stack above.
- Open file descriptors: **0**. Everything waiting on a code assessment stalled; app launches froze machine-wide.

## Reproduce

```sh
./repro.sh
```

For each `N ∈ {0, 100, 1k, 10k, 50k, 100k, 200k}`, the script times a Gatekeeper assessment (`spctl --assess --type execute --ignore-cache`) of a **constant** binary placed inside a directory of **N** neutral sibling files. The binary's bytes never change and the cache is bypassed, so the only variable is the directory size. It also records `syspolicyd`'s CPU delta, and aborts itself if `syspolicyd` shows signs of running away. Safe by construction: ~30 assessments total, not the thousands/second that cause FD exhaustion.

### Measured — Apple M5, macOS 26.5.1 (full data in [RESULTS.md](RESULTS.md))

| N (sibling files) | assessment (ms) | syspolicyd CPU (s) |
| --: | --: | --: |
| 0 | 133 | 0.09 |
| 10,000 | 114 | 0.09 |
| 50,000 | 205 | 0.23 |
| 100,000 | 442 | 0.54 |
| 200,000 | **847** | 1.16 |

Above a ~100 ms fixed floor, the cost is linear in N: each doubling of the directory size doubles the assessment time. At **200,000** entries (≈ a real bloated `deps/`) a single assessment costs **~0.85 s** wall and **>1 s** of `syspolicyd` CPU.

### A note on the trigger

Plain `exec` of a freshly-compiled, **non-quarantined** local binary did *not* trigger a synchronous first-exec assessment in testing (exec time stayed ~2.5 ms regardless of N). The O(N) cost is in the **assessment itself**; `repro.sh` uses `spctl --assess` as a deterministic trigger. In production the trigger is the kernel's first-exec provenance check (`AppleSystemPolicy`) for binaries carrying `com.apple.provenance` — which every cargo build artifact does — so a build re-execs thousands of freshly-linked binaries out of a giant `deps/`, each paying the O(N) walk.

## Impact — how a per-call cost becomes a system-wide wedge

A single slow assessment is merely annoying. The failure mode is what happens **at volume**: every first-exec of a freshly-linked binary out of the directory pays the full O(N) walk, and a real build first-execs *thousands* of them.

- At **N ≈ 224,000** (a real bloated `target/debug/deps`) a single assessment costs **~0.85 s** and **>1 s of `syspolicyd` CPU** (see [RESULTS.md](RESULTS.md)).
- A build firing thousands of those keeps `syspolicyd` pegged for **minutes**. In the captured production incident it burned **90 s of CPU over 144 s**, exceeding its **50% / 180 s** budget ([evidence/](evidence/syspolicyd-bestGuess-stack.txt)).
- While `syspolicyd` is saturated, **every** code assessment on the machine queues behind it: **app launches freeze system-wide**, and shutdown can stall (macOS execs binaries during shutdown, which then block on the wedged daemon — a hang at the gray screen).

Affected workflows: Rust `target/**/deps`, monorepo build-output trees, large `node_modules/.bin` — anything that assembles many executables in one flat directory and execs out of it. **Open file descriptors stay at 0 throughout** — this is a CPU/algorithmic cost, not the FD-exhaustion mode.

## Suggested fix

`DiskRep::bestGuess` should decide bundle-ness in ~O(1) — probe directly for the known bundle layout (`Contents/Info.plist`, versioned bundle dirs) rather than enumerating every sibling of a loose Mach-O — and/or memoize a directory's bundle-ness across assessments.

## Environment

- macOS 26.5.1 (25F80), Apple M5, arm64e
- `spctl` 726.121.1, reproduced 2026-08-11

## License

[MIT](LICENSE) © Zachary Handley
