# Preimage NG

Hash lookup tables for password cracking. Given a wordlist, `preimage` builds a
sorted index that maps hash prefixes back to positions in that wordlist, so
recovering the plaintext behind a hash is a binary search and a seek instead of a
scan.

This repository holds two crates:

| Crate | What it is |
| --- | --- |
| `preimage` | Index building, sorting, and lookup, plus the `preimage` CLI |
| `allthehashes` | 58 hash algorithms behind one `HashAlgorithm` trait |

Original Preimage, by Taylor Hornby and upstream contributors, is a Rust port of [crackstation-hashdb](https://github.com/defuse/crackstation-hashdb),
the PHP/C code behind [crackstation.net](https://crackstation.net/). The legacy V1
format is supported by Preimage NG.

## This fork

Preimage NG is an independently maintained distribution based on [defuse/preimage](https://github.com/defuse/preimage).
It retains support for the original on-disk index format and adds faster parallel
indexing, external-merge sorting, folder ingest, CloudAP/33700 cache generation,
and opt-in IDX2 and compact NTLM CIDX3/ZDIC3 storage formats. See [compact NTLM documentation](https://github.com/sn0ba11/preimage-ng/blob/main/docs/COMPACT_NTLM.md) for CIDX3/ZDIC3 layout and migration.

## Features at a glance

| Capability | Description |
| --- | --- |
| Parallel indexing | Deterministic, multi-threaded index creation |
| Memory-bounded sorting | External merge sort for indexes larger than available sort memory |
| Folder ingest | Combined dictionaries or separate indexes with generated configuration |
| Storage formats | 38.54% measured total NTLM database savings; legacy V1 compatibility, optional IDX2 and [compact NTLM formats](https://github.com/sn0ba11/preimage-ng/blob/main/docs/COMPACT_NTLM.md) |
| CloudAP | Resumable, incremental cache generation with optional NVIDIA CUDA acceleration |
| Rust library and CLI | 58 hash and checksum algorithms, with extensible library interfaces |

## Contents

- [This fork](#this-fork)
- [Features at a glance](#features-at-a-glance)
- [Quick start](#quick-start)
- [Measured performance](#measured-performance)
- [Storage savings](#storage-savings)
- [Platform validation](#platform-validation)
- [How it works](#how-it-works)
- [Build and install](#build-and-install)
- [Command line](#command-line)
  - [Default search config](#default-search-config)
  - [Indexing a folder](#indexing-a-folder)
- [CloudAP / Hashcat mode 33700 acceleration](#cloudap--hashcat-mode-33700-acceleration)
  - [Build one dictionary](#build-one-dictionary)
  - [Build a folder incrementally](#build-a-folder-incrementally)
  - [Search a CloudAP / Hashcat 33700 target](#search-a-cloudap--hashcat-33700-target)
- [Library](#library)
- [Input and storage requirements](#input-and-storage-requirements)
- [Compatibility](#compatibility)
- [Development](#development)
- [License](#license)

## Quick start

Download a package for your operating system from the
[releases page](https://github.com/sn0ba11/preimage-ng/releases), when available,
or follow [Build and install](#build-and-install) to build from source.
Extract the executable into a working directory and open a terminal there.
The commands below assume `preimage` is on your PATH. Otherwise use
`./preimage` on Linux or `.\preimage.exe` in Windows PowerShell.

### 1. Prepare your dictionary

Create a folder named `wordlists` and put your `dictionary.txt` inside it.
Use one candidate per line. For this demonstration, include the word
`password` on its own line.

Your directory should look like this:

```text
preimage-ng/
  preimage          (preimage.exe on Windows)
  wordlists/
    dictionary.txt
```

### 2. Create and sort an index

This example uses NTLM. Run these commands from the working directory:

```sh
preimage create -a ntlm -w wordlists/dictionary.txt -o ntlm.idx
preimage sort ntlm.idx
preimage check ntlm.idx
```

The index is now ready to search. Index creation and sorting only need to be
done once for an unchanged dictionary. Keep the original dictionary: the
index contains offsets into its exact contents. Do not edit, reorder or
change its line endings after indexing. Do not interrupt sorting.

### 3. Look up a hash

```sh
preimage search -a ntlm -c ntlm.idx -d wordlists/dictionary.txt 8846f7eaee8fb117ad06bdd830b7586c
```

The example NTLM hash corresponds to `password`. If that candidate is in the
dictionary, the lookup returns it. Replace the example hash with your own
authorised target. A hash that has no matching candidate cannot be recovered
from this index.

### 4. Search again without rebuilding

Reuse the same index and dictionary for subsequent NTLM hashes. For other
algorithms, run `preimage list` and build an index with the corresponding
algorithm name. See [Default search config](#default-search-config) for
shorter search commands, [Indexing a folder](#indexing-a-folder) for multiple
wordlists, and [compact NTLM storage](https://github.com/sn0ba11/preimage-ng/blob/main/docs/COMPACT_NTLM.md)
for a compressed database.

## Measured performance

**Historical benchmark highlights:** 4.46× faster MD5 index creation, 5.13× faster
NTLM index creation and 46.2× faster sorting at a 64 MiB memory budget.
In-memory sorting and lookup performance were effectively unchanged.
These measurements are from an earlier development build, not a fresh benchmark
of the published snapshot.

The figures below are from release builds of upstream commit `066dce2` and
an earlier development build of Preimage NG, run on the same Intel Core i5-14600T system
(20 logical CPUs, 32 GiB RAM, NVMe storage).

The larger benchmark corpus is 13 FrequencyWords 2018 language files concatenated
in a fixed order (`en,de,fr,es,it,pt,nl,pl,sv,no,da,cs,fi`): 15,386,951 lines /
206,759,414 bytes (about 197 MiB), SHA-256
`bc217863338a6f4bd033292a286a4eddf2e54378923c446d4b16334982947038`.
The resulting index is 215,417,314 bytes (about 205 MiB).

| workload | upstream | this fork | result |
| --- | ---: | ---: | ---: |
| `create` MD5 | 2.663 s | **0.598 s** | **4.46× faster** |
| `create` NTLM | 2.522 s | **0.492 s** | **5.13× faster** |
| sort, 2 GiB budget | 1.202 s | 1.240 s | effectively unchanged |
| sort, 128 MiB budget | 66.212 s | **2.074 s** | **31.9× faster** |
| sort, 64 MiB budget | 83.599 s | **1.808 s** | **46.2× faster** |
| 4-hash lookup batch | 3.459 ms | 3.499 ms | effectively unchanged |

`create` results are medians of five alternating runs per algorithm. The 2 GiB sort
result is the median of five alternating runs; the 128 MiB result is the median of
two alternating runs; the 64 MiB result is the median of three runs. Lookup is the
median of 20 alternating runs using three known hits (from the beginning, middle,
and end of the corpus) plus one guaranteed miss.

The sort numbers need context: when the whole index fits the configured memory
budget, both versions sort in memory and performance is essentially the same. The
large improvement appears when the index exceeds that budget. Upstream then performs
file-based quicksort with per-entry seeks; this fork generates sorted runs and k-way
merges them using sequential I/O. The external merge needs scratch space roughly the
size of the index beside the index file.

For this corpus, MD5 and NTLM indexes produced by both versions were byte-for-byte
identical before sorting, the sorted MD5 indexes were also byte-for-byte identical,
and the tested lookups returned identical results.

- **Parallel indexing.** `create` memory-maps the wordlist and parses and hashes
  line-aligned windows across the available CPUs while preserving deterministic
  output order.
- **External-merge sort.** Oversized indexes are sorted as bounded in-memory runs
  and merged with sequential I/O rather than seek-heavy file quicksort.
- **Folder ingest.** `create --dir <folder>` supports `--mode combined` (one
  concatenated dictionary/index) and `--mode separate` (one index per file plus a
  generated `tables.toml`). Separate mode validates all intended outputs before
  writing so an index or config cannot overwrite another input/output.
- **CloudAP/33700 KDF cache.** `preimage cloudap` can precompute the unsalted
  PBKDF2-HMAC-SHA256 work used by Windows CloudAP / Hashcat mode 33700 once per
  dictionary candidate, then reuse those derived keys against future CacheData
  targets. Folder builds are per-wordlist, resumable, and incremental; completed
  caches are skipped on restart.

## Storage savings

**38.54% less total NTLM database storage** in the measured 10-million-candidate
SecLists comparison using CIDX3 + ZDIC3 instead of a legacy V1 index and plaintext
dictionary.

| Component | Legacy V1 | CIDX3 + ZDIC3 | Storage reduction |
| --- | ---: | ---: | ---: |
| Index | 140.00 MB | 80.68 MB | **42.37%** |
| Dictionary | 94.46 MB | 63.42 MB | **32.86%** |
| Total | 234.46 MB | 144.10 MB | **38.54%** |

Sizes use decimal MB and are rounded. The measured configuration used 256 KiB
chunks, Zstandard level 9 and stride 16. Compression savings depend on dictionary
content and settings. In that comparison, compact construction took 4.417 s
versus 1.088 s for legacy creation and sorting; first-lookup latency was higher.
See the [compact NTLM benchmark and format details](https://github.com/sn0ba11/preimage-ng/blob/main/docs/COMPACT_NTLM.md) for methodology,
lookup timings and migration instructions.

Other opt-in formats reduce storage independently:

| Format | Legacy record | Compact record | Record-size reduction |
| --- | ---: | ---: | ---: |
| IDX2 | 14 bytes | 13 bytes | 7.14% |
| CloudAP PIM v2 | 38 bytes | 32 bytes | 15.79% |

These are per-record reductions, excluding headers and metadata. PIM v2 also
requires an ordinal sidecar and the original dictionary; IDX2 retains the
original dictionary and limits byte offsets to 40 bits.

## Platform validation

Native runtime validation on 27 November 2026 (source commit `48c2a50`):

| Platform | Validation |
| --- | --- |
| Windows x86-64 MSVC, Rust 1.99.1 | 424 tests passed; release build and executable launch passed |
| Linux x86-64, Rust 1.99.0, RTX 3070, CUDA 13.0 | 426 tests passed; CUDA-required release build and GPU/CPU cache byte equivalence passed |

The distributed v0.1.0 Windows CUDA package was additionally validated offline
on 27 November 2026 using an NVIDIA GeForce RTX 4070 (12 GB), driver 591.74,
and its bundled CUDA 13 runtime. All 18 validation checks passed on a synthetic
10,007-candidate dictionary, including GPU execution and CPU fallback for NTLM
and CloudAP, byte-identical unsorted and sorted NTLM indexes, successful known-answer
NTLM lookup, byte-identical CloudAP v1/v2 caches and v2 ordinal sidecars, and
CloudAP dictionary-binding verification.

All four release packages passed GitHub Actions build and packaging checks.
Multi-GPU runtime operation and complete CloudAP target recovery were not covered
by this Windows validation.
The GitHub Actions workflow targets Ubuntu 24.04 and Windows Server 2025.
Historical performance measurements below refer to earlier development builds.

Use trusted, immutable input files and keep backups before sorting or replacing
datasets.

## How it works

A wordlist is arbitrary bytes separated by `\n`. For each word, `preimage` records a
14-byte index entry:

```text
+---------------------------+-------------------+
| first 8 bytes of the hash | 6-byte position   |
+---------------------------+-------------------+
```

The index is then sorted by hash prefix. To look a hash up, binary search the index
for its first 8 bytes, seek to each matching position in the wordlist, and read the
word. Because only a prefix is stored, a hit is a *candidate*: the word is re-hashed
to confirm it. That re-hash is also what distinguishes a full match from a prefix
match when you only have a truncated hash.

Storing a prefix rather than the whole digest is what keeps the index small and the
format algorithm-independent — a 14-byte entry costs the same whether it indexes MD5
or SHA-512.

The cost is one binary search over an mmap'd file. CrackStation's real wordlist is
about 1.2 billion words, which is roughly a 17 GB index and about 31 seeks per
lookup.

## Build and install

From this source tree, use a current stable Rust toolchain with Cargo, a native
C compiler and a linker. The CPU build was checked with Rust 1.99.0. Use a
64-bit target for large tables. The native compiler builds the bundled
Zstandard implementation.

```sh
cargo build --workspace --release --locked
cargo install --path . --locked
```

The default `cli` feature builds the `preimage` executable. The optional `bench`
feature builds the `benchmark` executable. For a library-only build, use
`cargo check -p preimage --no-default-features --locked`. For a local library
dependency, use the path to the `preimage` crate and disable default features
if the CLI dependencies are unnecessary.

## Command line

```bash
# 1. Create an unsorted legacy-v1 index from a wordlist
preimage create -a md5 -w wordlist.txt -o md5.idx

# Or create compact IDX2: 24-byte versioned header + 13-byte entries
# (8-byte hash prefix + 5-byte dictionary offset)
preimage create -a md5 -w wordlist.txt -o md5.idx2 --compact-index

# 2. Sort it in place — DO NOT INTERRUPT, a partial sort corrupts the file
preimage sort md5.idx                 # 2 GiB buffer by default
preimage sort --memory 4G md5.idx     # bigger buffer, fewer passes
preimage sort --ram md5.idx           # all in RAM, errors if it doesn't fit

# 3. Confirm it is sorted
preimage check md5.idx

# 4. Search the precomputed index
preimage search -a md5 -c md5.idx -d wordlist.txt 5f4dcc3b5aa765d61d8327deb882cf99

# 5. See the supported algorithms
preimage list
```

Sorting is deterministic: the same wordlist always produces a byte-identical index.
Legacy v1 remains the default for compatibility. `--compact-index` writes IDX2, which
supports the same sort/check/search workflow while reducing each entry from 14 to 13
bytes. IDX2 dictionary byte offsets are limited to 40 bits (1 TiB address space).

Sorting an index larger than the memory budget needs free disk space for a scratch
file about the size of the index, alongside it, which is renamed over the original
when the sort finishes. An index that fits in the budget is sorted in place with no
scratch file. As the warning says, do not interrupt a sort: the run-generation pass
rewrites the file in place, so an interrupted or failed sort (out of disk, for
instance) can leave it partially sorted and in need of a rebuild.

### Default search config

For a frequently used cache/index, put the algorithm, cache and dictionary in the
user config once and then search with only the target:

```toml
algorithm = "ntlm"
cache = "./ntlm.idx"
dictionary = "./words.txt"
```

```bash
preimage search <hash>
```

For a CloudAP cache use `algorithm = "cloudap"`; the target itself is still
auto-detected from `$MSONLINEACCOUNT$0$...`. Relative cache/dictionary paths are
resolved relative to the config file. CLI `-a`, `-c` and `-d` values override
matching defaults. Paths in an explicitly supplied `--config` table file
are relative to the working directory.

The default config location is `$XDG_CONFIG_HOME/preimage/config.toml` or
`~/.config/preimage/config.toml` on Linux and `%APPDATA%\\preimage\\config.toml`
on Windows. Set `PREIMAGE_CONFIG` to use a different path.

### Indexing a folder

`create --dir <folder>` indexes every file in a folder (sorted by name, for a
reproducible result) in one command. Two modes, because a lookup is a binary
search over one index — searching *N* separate indexes costs *N* of them:

```bash
# Combined: concatenate the folder into one dictionary and build one index over
# it. One binary search per lookup; rebuild the whole thing to add a file.
preimage create -a md5 --dir words/ --mode combined -o all.idx --dict all.txt
preimage sort all.idx
preimage search -a md5 -c all.idx -d all.txt <hash>

# Separate: one index per file, plus a generated config. Lookups search every
# table; add a file later without rebuilding the others.
preimage create -a md5 --dir words/ --mode separate --out-dir idx/ --config tables.toml
# sort each idx/*.idx, then:
preimage search --config tables.toml <hash>
```

Prefer `combined` unless the set of wordlists changes often: one index is the
fastest to search and matches the single-dictionary format. `combined` writes a
concatenated dictionary (with a newline inserted between files so words never
merge) that becomes the dictionary the positions point into, so keep it.

To search several tables at once, describe them in a config file and use
`preimage search --config tables.toml <hash>...` — this is also what
`--mode separate` writes for you:

```toml
[[table]]
label = "md5-small"
algorithm = "md5"
index = "./md5-small.idx"
dictionary = "./small.txt"

[[table]]
label = "sha1-small"
algorithm = "sha1"
index = "./sha1-small.idx"
dictionary = "./small.txt"
```

## CloudAP / Hashcat mode 33700 acceleration

Windows CloudAP CacheData mode 33700 is different from an ordinary hash lookup.
Current targets derive a 32-byte AES key as:

```text
PBKDF2-HMAC-SHA256(UTF-16LE(password), salt="", iterations=10000, dkLen=32)
```

There is no per-target salt, so the expensive PBKDF2 result for a candidate is
reusable across CloudAP targets. The target does **not** expose that derived key,
so it cannot use Preimage's normal sorted/binary-search index. By default,
`preimage cloudap` writes legacy v1 fixed 38-byte records containing the 32-byte
derived key plus a 48-bit byte offset into the original dictionary. With
`--compact-cache`, it writes **PIM v2**: fixed 32-byte derived-key records and a
tiny sibling `<cache>.ord` accepted-candidate ordinal sidecar. The sidecar uses
checkpoints every 65,536 valid-UTF8 candidates, so target scans still stream only
the compact PIM; dictionary/sidecar lookup happens only after a key matches.

Each completed cache is strongly bound to the exact dictionary by size and full
SHA-256. The build writes `<cache>.part` and flushes progress in bounded windows;
if interrupted, rerunning the same command repairs any incomplete final record and
resumes from the last completed candidate. No sort step is required.

### Build one dictionary

```bash
preimage cloudap build \
  --wordlist words.txt \
  --output words.cloudap33700.pim

# Compact PIM v2: 32-byte records + words.cloudap33700.pim.ord sidecar
preimage cloudap build \
  --wordlist words.txt \
  --output words.cloudap33700.pim \
  --compact-cache
```

`--threads 0` (the default) uses every available logical CPU. `--fresh` discards
both an existing completed cache and any resumable partial build.

On native x86-64 Linux GNU and Windows MSVC builds, the build script detects
`nvcc` on `PATH` or uses the executable specified by `NVCC`. Set
`PREIMAGE_REQUIRE_CUDA=1` to fail the build if the CUDA backend is unavailable.
CUDA builds require the CUDA Toolkit, a compatible host C++ compiler, and the
CUDA runtime and driver for execution. At runtime Preimage automatically uses all visible NVIDIA GPUs
and falls back to the parallel CPU implementation when CUDA is not compiled in or no
CUDA device is present. There is no backend flag to select. Multi-GPU builds split
each KDF batch into contiguous shards, one per visible CUDA device, and reassemble
results in dictionary order:

```bash
cargo build --release --locked
./target/release/preimage cloudap build \
  --wordlist words.txt \
  --output words.cloudap33700.pim
```

The CPU and CUDA builders share the same record-ordering logic. Legacy builds write
version-1 records; `--compact-cache` writes version-2 32-byte records plus the ordinal
sidecar. Partial v2 builds resume from accepted-candidate ordinal checkpoints rather
than embedded offsets. Cross-backend byte-identity tests cover both cache versions;
the CUDA-specific test runs when a CUDA-capable build/host is available.
CUDA accelerates
the 10,000-round PBKDF2 build; it does not materially help the later cache scan,
which streams already-derived keys and is normally limited by memory/storage I/O.

In an earlier benchmark on an RTX 3070, a sustained 262,144-candidate CUDA validation batch measured
133.5 k candidates/s. Hashcat 7.1.2 mode 33700 measured 134.5 kH/s on the same host
(`Accel:2 Loops:500 Thr:512 Vec:1`). The GPU-produced cache was byte-identical to
the CPU-produced cache, including Unicode and long-password test cases. At that
rate, the 15.4-million-line benchmark corpus described above spends roughly two
minutes in the KDF; actual ingest also includes dictionary hashing and cache I/O.


### Build a folder incrementally

For an example wordlist directory layout:

```bash
preimage cloudap build \
  --dir wordlists \
  --out-dir cache/cloudap33700 \
  --config cache/cloudap33700.toml
```

Each regular file directly inside `wordlists` receives its own cache.
If the command is restarted, valid completed caches are checked and skipped and the
current `.part` cache resumes. Keeping the caches separate avoids duplicating the
wordlists into another giant combined dictionary and makes adding a new wordlist
incremental.

The legacy cache uses 38 bytes per valid UTF-8 candidate plus a 64-byte header. For
example, one billion candidates require about 38 GB (35.4 GiB) of cache data.
Lines that are not valid UTF-8 are skipped and counted because the CloudAP KDF is
defined here over the Unicode password encoded as UTF-16LE.

### Search a CloudAP / Hashcat 33700 target

The same `preimage search` command is used for ordinary indexes and CloudAP caches.
CloudAP targets are detected automatically from the `$MSONLINEACCOUNT$0$...` prefix.

Single cache:

```bash
preimage search -c words.cloudap33700.pim -d words.txt \
  '$MSONLINEACCOUNT$0$10000$...'
```

Folder config, using a Hashcat-format `.hash` file directly:

```bash
preimage search \
  --config cache/cloudap33700.toml \
  --target-file cloudap-33700.hash
```

`--target-file` requires exactly one non-empty 33700 target. You can alternatively
pass the `$MSONLINEACCOUNT$0$...` target as a single-quoted positional argument.
The scan stops at the first match by default; add `--all` to report duplicates
across all configured dictionaries. Scans use every available logical CPU by
default because the target-specific AES checks parallelize independently; use
`--threads 1` when the cache is on rotational storage or to reproduce the former
sequential access pattern. Validate a cache/dictionary pair without
scanning a target with:

```bash
preimage cloudap check -c words.cloudap33700.pim -d words.txt
```

On the same 20-thread Core i5-14600T used for the index benchmarks, an earlier release build
scanned a warm 10-million-record / 362 MiB cache with no matching target in 0.16s
using the default 20 threads versus 0.97s with `--threads 1`, a 6.1x reduction in
wall time. Both measurements include validation of the paired 153 MiB dictionary.

The cache does not contain plaintext passwords, but it contains reusable derived
key material that substantially reduces the work required to test its dictionary
against compatible CloudAP targets. Treat it as sensitive cracking material and
keep it with the protected wordlist/index store.

## Library

The library examples also work with default features disabled. See
[build and install](#build-and-install) and the
[input and storage requirements](#input-and-storage-requirements).

`PreimageOracle` is the multi-table entry point. Registration order is match order.

```rust,no_run
use preimage::{HashResult, PreimageOracle, MD5, SHA1};
use std::path::Path;

# fn main() -> anyhow::Result<()> {
let mut oracle = PreimageOracle::new();
oracle.register("md5", MD5, Path::new("md5.idx"), Path::new("wordlist.txt"))?;
oracle.register("sha1", SHA1, Path::new("sha1.idx"), Path::new("wordlist.txt"))?;

for result in oracle.crack(&["5f4dcc3b5aa765d61d8327deb882cf99"], false)? {
    match result {
        HashResult::Lookup { queried_hash, matches, .. } => {
            for m in matches {
                println!(
                    "{} = {:?} via {} ({}, full match: {})",
                    queried_hash,
                    m.lookup_match.plaintext_lossy(),
                    m.table_label,
                    m.lookup_match.algorithm().name(),
                    m.lookup_match.is_full(),
                );
            }
        }
        HashResult::InvalidFormat { input } => {
            println!("{input} is not a valid hash");
        }
    }
}
# Ok(())
# }
```

Invalid input is a variant, not an error: `crack` returns `InvalidFormat` for
non-hex, odd-length, or too-short input, and reserves `Err` for genuine I/O
failures. A hash that is well-formed but absent comes back as `Lookup` with an
empty `matches`.

You can index and crack with your own algorithm by implementing one trait:

```rust,no_run
use preimage::{HashAlgorithm, IndexFile, PreimageOracle};
use std::path::Path;

/// A toy algorithm, to keep the example self-contained: a real one would call
/// into a hash crate here and return the digest bytes.
struct MyHash;

impl HashAlgorithm for MyHash {
    fn hash(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut digest = [0u8; 8];
        for (slot, byte) in digest.iter_mut().zip(input) {
            *slot = *byte;
        }
        Some(digest.to_vec())
    }

    fn name(&self) -> &str {
        "my-hash"
    }
}

# fn main() -> anyhow::Result<()> {
let wordlist = Path::new("wordlist.txt");
let index_path = Path::new("my-hash.idx");
let mut oracle = PreimageOracle::new();

// Building takes any reference...
IndexFile::build(&MyHash, wordlist, index_path, None)?;

// ...while looking up stores the algorithm, so it wants a 'static one.
static MY_HASH: &dyn HashAlgorithm = &MyHash;
oracle.register("my-hash", MY_HASH, index_path, wordlist)?;
# Ok(())
# }
```

A custom algorithm does not join any registry: `preimage list` and the `-a` flag
resolve names through `allthehashes::get_algorithm`, which knows the built-ins
only. Your type works through the library, not the CLI.

Returning `None` marks input this algorithm cannot represent, and such words are
absent from the index rather than silently indexed as something else. NTLM is the
only shipped algorithm that uses it: it returns `None` for input that is not valid
UTF-8, matching the reference implementation's `iconv` failing. Every other
algorithm here, LM included, accepts any byte string.

## Input and storage requirements

Use index, cache, and dictionary files from a trusted source. Keep the inputs
and their paths unchanged for the full build or lookup lifetime. Several code
paths use file-backed memory maps. Editing or truncating the backing files
while they are mapped can terminate the process. Use a dedicated output
directory and run one writer per dataset.

A corrupt, truncated, unsorted, or mismatched pair can give incorrect
results or exhaust memory. Run `preimage check` to verify legacy or IDX2
sortedness, and `preimage compact check` for compact index/dictionary pairs.
Keep the matching dictionary with every index. Large sorts need scratch
space on the index filesystem and may leave the index partially sorted if
interrupted.

## Compatibility

`preimage` reads indexes built by the original `createidx.php`. The test suite cracks
hashes against committed PHP-generated fixtures for md5, sha1 and NTLM, and checks a
PHP-sorted index with `preimage`'s own checker, rather than trusting the format
description.

The other direction — the original `checksort` accepting an index `preimage` wrote — is
not tested here, because that tool is not part of this repository.

## Development

```bash
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked
```

The default suite includes the CLI, and `--all-features` also tests the
benchmark target. CUDA detection is controlled by the build script and
depends on the toolchain available at build time.

Sorting is covered at the buffer-capacity boundaries — exactly at capacity, one
under, one over, and multiples of it — plus already-sorted, reverse-sorted and
all-identical inputs. Every case runs at three memory budgets, so each one is
sorted both entirely in memory and through the external merge sort, and the two
are required to produce byte-identical files.

The out-of-core path is an external merge sort: one pass writes budget-sized
sorted runs back over the file, then a k-way merge streams them into a scratch
file next to the index and renames it over the original (in more than one merge
pass only when there are more runs than the merge fan-in). Both phases are
sequential I/O, and the sort uses hash prefix and then the stored offset bytes for deterministic ordering. The trade for dropping the old in-place quicksort's per-entry
seeking is that scratch file: the merge needs free space about the size of the
index.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option. The CUDA source includes portions adapted from
[Hashcat](https://github.com/hashcat/hashcat), distributed under its
[MIT license](LICENSE-HASHCAT-MIT).

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
