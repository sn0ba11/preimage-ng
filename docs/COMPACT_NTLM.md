# Compact NTLM index and random access dictionary

## Status and limits

CIDX3/ZDIC3 is an opt-in NTLM-only database format, selected automatically by
the normal lookup path from the `CIDX3` index magic. Existing V1 and IDX2 files
remain supported. The producer and reader currently accept UTF-8 dictionary
lines up to 16 MiB; malformed UTF-8 lines are skipped, CR/LF terminators are
removed, and duplicate records are retained. Candidate ordinals and file sizes
are 64-bit. The bucket directory has 65,536 buckets and the index header and
chunk records have checksums. Zstandard is linked through the MIT-licensed `zstd` crate and the
BSD-3-Clause `zstd-safe` and `zstd-sys` crates.

## Layout

The CIDX3 index starts with a 128-byte versioned header, a 65,537-entry
little-endian `u64` bucket directory, then sorted 64-bit NTLM fingerprints.
Bucket selection uses the high 16 bits. Bucket offsets delimit the contiguous
sorted fingerprints. Candidate ordinal is implicit in the fingerprint's
global position, so there is no per-candidate pointer array. A SHA-256-derived
checksum covers the directory, and 16-byte checksums protect each block of
1,024 fingerprints. Header CRC32 detects damaged metadata. The NTLM
fingerprint is only a 64-bit filter: every possible hit is resolved to its
candidate and hashed with full NTLM before it is returned. Fingerprint
collisions are walked completely and duplicates remain addressable.

ZDIC3 starts with a 128-byte identity header containing candidate count,
uncompressed source length, and SHA-256 of the input bytes. Its compact chunk
directory stores each chunk's first ordinal, candidate count, compressed file
offset, compressed size and raw size. Chunks are independent Zstandard frames
with frame checksums. A candidate ordinal selects a chunk directly; a table of
word-data offsets every 16 records bounds the in-chunk scan. The reader checks
the index/dictionary identity and directory, decompresses only the addressed
chunk, verifies the frame, and holds a configurable number of decompressed
chunks in an LRU cache. Set `PREIMAGE_ZDICT_CACHE_CHUNKS` to a non-negative
integer; default is 4 and 0 disables caching. The cache also has a hard
64 MiB byte cap, so unusually large candidates do not expand it without bound.
Maximum chunk target is 1 MiB.

## Build and validate

```sh
preimage compact build --wordlist words.txt --index words.cidx \
  --dictionary words.zdict --chunk-size 256K --level 3
preimage compact check --index words.cidx --dictionary words.zdict
preimage search --algorithm NTLM --cache words.cidx \
  --dictionary words.zdict <32-hex-NTLM>
```

Build output is refused when either destination exists. Temporary run files
and `.partial` outputs are removed on ordinary errors; only a completed pair
is published. Rebuilding is deterministic for the same bytes and parameters.
Compact indexes are already sorted; `preimage sort` rejects them. A legacy
database remains usable as-is. To migrate, build a new pair beside the old
files, run `compact check`, then update the table configuration to point at
the new `.cidx` and `.zdict`; do not delete the old pair until deployment is
verified. CloudAP continues to require its plaintext dictionary and its
existing cache format.

## Initial measured comparison

The benchmark corpus is the SecLists top-10-million wordlist (10,000,000 candidates, 94,461,698-byte UTF-8 dictionary) and its existing
legacy NTLM index (140,000,000 bytes, 14 bytes per entry). The wordlist is available from the public [SecLists repository](https://github.com/danielmiessler/SecLists). Test environment: Debian, Linux 6.1,
Intel Core i5-14600T, 20 online logical CPUs, 31 GiB RAM, tmpfs `/tmp`.

| Measurement | Legacy V1 | CIDX3 + ZDIC3 | Difference |
|---|---:|---:|---:|
| Dictionary bytes | 94,461,698 | 63,423,727 | -32.86% |
| Index bytes | 140,000,000 | 80,680,680 | -42.37% |
| Total bytes | 234,461,698 | 144,104,407 | -38.54% |
| Index bytes/candidate | 14.000 | 8.068 | -42.37% |
| Total bytes/candidate | 23.446 | 14.410 | -38.54% |
| Database construction | 1.088 s (`create` + `sort`) | 4.417 s, level 9/256 KiB, stride 16 | 4.06x slower |
| Peak construction RAM, sampled | 227.1 MiB | 132.8 MiB | -41.5% |
| Process launch + first lookup, p50 / p95 | 2.562 / 2.756 ms | 4.863 / 7.102 ms | 89.8% higher p50 latency |
| Warm repeated lookup, p50 / p95 | 13.944 / 14.826 us | 9.292 / 11.990 us | 50.1% higher p50 throughput; 23.7% higher p95 throughput |
| Process peak RSS, sampled | 13.7 MiB | 17.6 MiB | +28.6% |
| Hit/miss validation | Known hit found; miss not found | Known hit found; miss not found | Equal for tested pair |

Construction alternatives on the same 10M input (index bytes are constant):

| Chunk target | Zstd level | Dictionary bytes | Total bytes | Build time |
|---:|---:|---:|---:|---:|
| 64 KiB | 3 | 64,014,942 | 144,695,622 | 3.23 s |
| 256 KiB | 3 | 63,181,027 | 143,861,707 | 3.26 s |
| 1 MiB | 3 | 62,481,909 | 143,162,589 | 3.31 s |
| 256 KiB | 9 | 61,771,318 | 142,451,998 | 4.02 s |
| 256 KiB | 19 | 60,256,134 | 140,936,814 | 25.77 s |

The chunk/level alternatives above used stride 128. The selected 256 KiB/level
9 run uses stride 16 and produced the compact bytes shown above. Stride 16
adds about 1.65 MB to dictionary bytes versus stride 128. Level 19 saves a
further 1.52 MB over level 9 at stride 128 on this 10M corpus but takes 6.4x
as long to build. The selected stride 16 result improved this repeated-hit
micro-workload by 1.50x; this does not establish a general performance win.
Timings are process-level measurements on a warm filesystem cache, one thread,
1,000 repeated copies of the same hit, with nine batches;
they are not cold physical-storage results or a broad random-target workload.
First-lookup latency includes process launch. Peak RSS was sampled in
each process. The workspace tests cover determinism, collisions, duplicates,
UTF-8 handling, caching, mismatched pairs, truncation and damaged frames.
These measurements describe one Linux system and the tested corpus.
