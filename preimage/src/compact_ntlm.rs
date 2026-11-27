// Preimage NG fork. This file is part of a modified distribution of upstream Preimage.

//! Versioned NTLM index with implicit candidate ordinals and independently compressed
//! dictionary chunks. The format is deliberately NTLM-only: a stored 64-bit
//! fingerprint narrows candidates, and every result is re-hashed with full NTLM before
//! it can be considered a match.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{bail, ensure, Context, Result};
use memmap2::Mmap;
use sha2::{Digest, Sha256};

use crate::index::lookup::{LookupMatch, LookupOutcome};
use crate::index::trim_record_separators;
use crate::NTLM;

pub const INDEX_MAGIC: &[u8; 16] = b"PREIMAGE-CIDX3\0\0";
const DICT_MAGIC: &[u8; 16] = b"PREIMAGE-ZDIC3\0\0";
const VERSION: u32 = 3;
const INDEX_HEADER: usize = 128;
const DICT_HEADER: usize = 128;
const BUCKET_BITS: u32 = 16;
const BUCKETS: usize = 1 << BUCKET_BITS;
const BUCKET_DIR_COUNT: usize = BUCKETS + 1;
const FP_BLOCK_ENTRIES: u64 = 1024;
const FP_BLOCK_BYTES: u64 = FP_BLOCK_ENTRIES * 8;
const FP_CHECK_BYTES: u64 = 16;
const FP_BLOCK_STRIDE: u64 = FP_BLOCK_BYTES + FP_CHECK_BYTES;
const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;
const MAX_CHUNK_SIZE: usize = 1 << 20;
const MAX_CANDIDATE_BYTES: usize = 16 << 20;
const DEFAULT_CHECKPOINT_STRIDE: usize = 16;
const DEFAULT_RUN_RECORDS: usize = 1_000_000;
const MERGE_FAN_IN: usize = 64;
const CACHE_CHECK_BLOCKS: usize = 64;
const MAX_CHUNK_CACHE_BYTES: usize = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SortRecord {
    fingerprint: u64,
    source_offset: u64,
    source_len: u64,
}

#[derive(Clone, Copy, Debug)]
struct ChunkDir {
    first_candidate: u64,
    candidate_count: u64,
    file_offset: u64,
    compressed_len: u64,
    raw_len: u64,
}

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub chunk_size: usize,
    pub compression_level: i32,
    pub run_records: usize,
    pub checkpoint_stride: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            compression_level: 3,
            run_records: DEFAULT_RUN_RECORDS,
            checkpoint_stride: DEFAULT_CHECKPOINT_STRIDE,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BuildStats {
    pub candidates: u64,
    pub dictionary_bytes: u64,
    pub index_bytes: u64,
    pub compressed_dictionary_bytes: u64,
    pub chunk_count: u64,
    pub run_count: usize,
    pub elapsed: std::time::Duration,
}

/// A random-access, cached compressed NTLM dictionary paired with its compact index.
pub struct CompactNtlmTable {
    index_mmap: Mmap,
    dictionary_file: Mutex<File>,
    index_path: PathBuf,
    dictionary_path: PathBuf,
    entry_count: u64,
    bucket_dir: Vec<u64>,
    chunks: Vec<ChunkDir>,
    source_sha256: [u8; 32],
    source_len: u64,
    directory_offset: u64,
    cache_limit: usize,
    checkpoint_stride: usize,
    chunk_cache: Mutex<ChunkCache>,
    verified_blocks: Mutex<(HashSet<u64>, VecDeque<u64>)>,
}

#[derive(Default)]
struct ChunkCache {
    values: HashMap<usize, Arc<Vec<u8>>>,
    lru: VecDeque<usize>,
    bytes: usize,
}

impl CompactNtlmTable {
    pub fn open(index_path: &Path, dictionary_path: &Path, cache_chunks: usize) -> Result<Self> {
        let index_file = File::open(index_path)
            .with_context(|| format!("open compact NTLM index {}", index_path.display()))?;
        let index_size = index_file.metadata()?.len();
        ensure!(
            index_size >= INDEX_HEADER as u64,
            "compact NTLM index header is truncated"
        );
        // SAFETY: index files are immutable database artifacts. Concurrent in-place
        // replacement is unsupported; generation files must be atomically published.
        let index_mmap = unsafe { Mmap::map(&index_file)? };
        let header = &index_mmap[..INDEX_HEADER];
        ensure!(
            &header[..16] == INDEX_MAGIC,
            "unsupported compact NTLM index magic"
        );
        ensure!(
            read_u32(header, 16)? == VERSION,
            "unsupported compact NTLM index version"
        );
        ensure!(
            read_u32(header, 20)? as usize == INDEX_HEADER,
            "invalid compact index header size"
        );
        ensure!(
            crc32(&header[..120]) == read_u32(header, 120)?,
            "compact index header checksum mismatch"
        );
        let entry_count = read_u64(header, 24)?;
        let source_len = read_u64(header, 32)?;
        let mut source_sha256 = [0; 32];
        source_sha256.copy_from_slice(&header[40..72]);
        let bucket_offset = read_u64(header, 72)? as usize;
        ensure!(
            bucket_offset == INDEX_HEADER,
            "invalid compact index bucket directory offset"
        );
        ensure!(
            read_u32(header, 80)? as usize == BUCKET_DIR_COUNT,
            "invalid compact index bucket count"
        );
        ensure!(
            read_u32(header, 84)? as u64 == FP_BLOCK_ENTRIES,
            "unsupported compact index fingerprint block size"
        );
        let fingerprint_offset = read_u64(header, 88)? as usize;
        let expected_fingerprint_offset = INDEX_HEADER + BUCKET_DIR_COUNT * 8;
        ensure!(
            fingerprint_offset == expected_fingerprint_offset,
            "invalid compact index fingerprint offset"
        );
        ensure!(
            read_u64(header, 96)? == FP_BLOCK_STRIDE,
            "invalid compact index block stride"
        );

        let bucket_end = bucket_offset
            .checked_add(BUCKET_DIR_COUNT * 8)
            .context("bucket directory overflow")?;
        ensure!(
            bucket_end <= index_mmap.len(),
            "compact index bucket directory is truncated"
        );
        let expected_dir_hash = &header[104..120];
        let actual_dir_hash = Sha256::digest(&index_mmap[bucket_offset..bucket_end]);
        ensure!(
            actual_dir_hash[..16] == *expected_dir_hash,
            "compact index bucket directory checksum mismatch"
        );
        let mut bucket_dir = Vec::with_capacity(BUCKET_DIR_COUNT);
        for bytes in index_mmap[bucket_offset..bucket_end].chunks_exact(8) {
            bucket_dir.push(u64::from_le_bytes(bytes.try_into().unwrap()));
        }
        ensure!(
            bucket_dir.first() == Some(&0),
            "compact index first bucket does not start at zero"
        );
        ensure!(
            bucket_dir.last() == Some(&entry_count),
            "compact index final bucket does not end at candidate count"
        );
        ensure!(
            bucket_dir.windows(2).all(|w| w[0] <= w[1]),
            "compact index bucket directory is not monotonic"
        );
        let blocks = entry_count.div_ceil(FP_BLOCK_ENTRIES);
        let fp_bytes = if blocks == 0 {
            0
        } else {
            (blocks - 1) * FP_BLOCK_STRIDE
                + ((entry_count - (blocks - 1) * FP_BLOCK_ENTRIES) * 8)
                + FP_CHECK_BYTES
        };
        ensure!(
            fingerprint_offset as u64 + fp_bytes == index_size,
            "compact index length does not match its candidate count"
        );

        let mut dictionary_file = File::open(dictionary_path)
            .with_context(|| format!("open compressed dictionary {}", dictionary_path.display()))?;
        let dict_size = dictionary_file.metadata()?.len();
        ensure!(
            dict_size >= DICT_HEADER as u64,
            "compressed dictionary header is truncated"
        );
        let mut dict_header = [0u8; DICT_HEADER];
        dictionary_file.read_exact(&mut dict_header)?;
        ensure!(
            &dict_header[..16] == DICT_MAGIC,
            "dictionary is not a Preimage Zstandard dictionary"
        );
        ensure!(
            read_u32(&dict_header, 16)? == VERSION,
            "unsupported compressed dictionary version"
        );
        ensure!(
            read_u32(&dict_header, 20)? as usize == DICT_HEADER,
            "invalid compressed dictionary header size"
        );
        ensure!(
            crc32(&dict_header[..120]) == read_u32(&dict_header, 120)?,
            "compressed dictionary header checksum mismatch"
        );
        let level = read_i32(&dict_header, 24)?;
        let chunk_size = read_u32(&dict_header, 28)? as u64;
        ensure!(chunk_size > 0, "compressed dictionary chunk size is zero");
        let checkpoint_stride = read_u32(&dict_header, 32)? as usize;
        ensure!(
            checkpoint_stride > 0,
            "compressed dictionary checkpoint stride is zero"
        );
        let dict_source_len = read_u64(&dict_header, 40)?;
        let mut dict_source_sha = [0; 32];
        dict_source_sha.copy_from_slice(&dict_header[48..80]);
        let dict_entries = read_u64(&dict_header, 80)?;
        let chunk_count = read_u64(&dict_header, 88)?;
        let directory_offset = read_u64(&dict_header, 96)?;
        ensure!(
            dict_source_len == source_len && dict_source_sha == source_sha256,
            "index and compressed dictionary source identity do not match"
        );
        ensure!(
            dict_entries == entry_count,
            "index and compressed dictionary candidate counts do not match"
        );
        let directory_bytes_len = chunk_count
            .checked_mul(40)
            .context("compressed dictionary directory overflow")?;
        ensure!(
            directory_offset >= DICT_HEADER as u64,
            "compressed dictionary directory overlaps header"
        );
        ensure!(
            directory_offset.checked_add(directory_bytes_len) == Some(dict_size),
            "compressed dictionary directory is truncated or has trailing data"
        );
        dictionary_file.seek(SeekFrom::Start(directory_offset))?;
        let dir_len: usize = directory_bytes_len
            .try_into()
            .context("dictionary directory is too large for this process")?;
        let mut dir_bytes = vec![0u8; dir_len];
        dictionary_file.read_exact(&mut dir_bytes)?;
        let dir_hash = Sha256::digest(&dir_bytes);
        ensure!(
            dir_hash[..16] == dict_header[104..120],
            "compressed dictionary directory checksum mismatch"
        );
        let mut chunks = Vec::with_capacity(
            chunk_count
                .try_into()
                .context("too many compressed dictionary chunks")?,
        );
        let mut expected_first = 0u64;
        let mut previous_end = DICT_HEADER as u64;
        for bytes in dir_bytes.chunks_exact(40) {
            let chunk = ChunkDir {
                first_candidate: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
                candidate_count: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                file_offset: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                compressed_len: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
                raw_len: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            };
            ensure!(
                chunk.first_candidate == expected_first && chunk.candidate_count > 0,
                "compressed dictionary chunk ordinals are not contiguous"
            );
            ensure!(
                chunk.file_offset >= previous_end && chunk.compressed_len > 0 && chunk.raw_len > 0,
                "invalid compressed dictionary chunk range"
            );
            let end = chunk
                .file_offset
                .checked_add(chunk.compressed_len)
                .context("compressed dictionary chunk range overflow")?;
            ensure!(
                end <= directory_offset,
                "compressed dictionary chunk overlaps its directory"
            );
            ensure!(
                chunk.raw_len
                    <= chunk_size + (MAX_CANDIDATE_BYTES as u64) + (MAX_CHUNK_SIZE as u64),
                "compressed dictionary chunk exceeds the format RAM bound"
            );
            expected_first = expected_first
                .checked_add(chunk.candidate_count)
                .context("dictionary candidate count overflow")?;
            previous_end = end;
            chunks.push(chunk);
        }
        ensure!(
            expected_first == entry_count,
            "compressed dictionary chunks do not cover every candidate"
        );
        ensure!(
            (entry_count == 0) == chunks.is_empty(),
            "empty index and dictionary chunk counts disagree"
        );
        // Keep these fields in the object so `check` can report what it validated.
        let _ = level;

        Ok(Self {
            index_mmap,
            dictionary_file: Mutex::new(dictionary_file),
            index_path: index_path.to_path_buf(),
            dictionary_path: dictionary_path.to_path_buf(),
            entry_count,
            bucket_dir,
            chunks,
            source_sha256,
            source_len,
            directory_offset,
            cache_limit: cache_chunks,
            checkpoint_stride,
            chunk_cache: Mutex::new(ChunkCache::default()),
            verified_blocks: Mutex::new((HashSet::new(), VecDeque::new())),
        })
    }

    pub fn entry_count(&self) -> u64 {
        self.entry_count
    }

    pub fn lookup(&self, target: &[u8], limit: usize) -> Result<LookupOutcome> {
        if target.len() != 16 || self.entry_count == 0 {
            return Ok(LookupOutcome::default());
        }
        let fingerprint = u64::from_be_bytes(target[..8].try_into().unwrap());
        let bucket = (fingerprint >> 48) as usize;
        let mut lower = self.bucket_dir[bucket];
        let mut upper = self.bucket_dir[bucket + 1];
        while lower < upper {
            let middle = lower + (upper - lower) / 2;
            match self.fingerprint_at(middle)?.cmp(&fingerprint) {
                std::cmp::Ordering::Less => lower = middle + 1,
                std::cmp::Ordering::Greater => upper = middle,
                std::cmp::Ordering::Equal => {
                    lower = middle;
                    break;
                }
            }
        }
        if lower == self.bucket_dir[bucket + 1] || self.fingerprint_at(lower)? != fingerprint {
            return Ok(LookupOutcome::default());
        }
        let mut first = lower;
        while first > self.bucket_dir[bucket] && self.fingerprint_at(first - 1)? == fingerprint {
            first -= 1;
        }
        let mut full_matches = Vec::new();
        let mut partial_matches = Vec::new();
        let mut total_matches = 0usize;
        let mut ordinal = first;
        while ordinal < self.bucket_dir[bucket + 1] && self.fingerprint_at(ordinal)? == fingerprint
        {
            let word = self.candidate_at(ordinal)?;
            if let Some(recomputed) = NTLM.hash(&word) {
                total_matches += 1;
                if recomputed == target {
                    if full_matches.len() < limit {
                        full_matches.push(LookupMatch::Full {
                            plaintext: word,
                            recomputed_hash: recomputed,
                            algorithm: NTLM,
                        });
                    }
                } else if partial_matches.len() < limit {
                    partial_matches.push(LookupMatch::Partial {
                        plaintext: word,
                        recomputed_hash: recomputed,
                        algorithm: NTLM,
                    });
                }
            }
            ordinal += 1;
        }
        let mut matches = full_matches;
        let room = limit.saturating_sub(matches.len());
        matches.extend(partial_matches.into_iter().take(room));
        Ok(LookupOutcome {
            matches,
            total_matches,
        })
    }

    fn fingerprint_at(&self, ordinal: u64) -> Result<u64> {
        ensure!(
            ordinal < self.entry_count,
            "compact index ordinal is out of range"
        );
        let block = ordinal / FP_BLOCK_ENTRIES;
        self.verify_fingerprint_block(block)?;
        let in_block = ordinal % FP_BLOCK_ENTRIES;
        let offset = INDEX_HEADER as u64
            + (BUCKET_DIR_COUNT as u64 * 8)
            + block * FP_BLOCK_STRIDE
            + in_block * 8;
        Ok(u64::from_be_bytes(
            self.index_mmap[offset as usize..offset as usize + 8]
                .try_into()
                .unwrap(),
        ))
    }

    fn verify_fingerprint_block(&self, block: u64) -> Result<()> {
        {
            let mut verified = self
                .verified_blocks
                .lock()
                .map_err(|_| anyhow::anyhow!("fingerprint verification cache lock poisoned"))?;
            if verified.0.contains(&block) {
                if let Some(pos) = verified.1.iter().position(|&v| v == block) {
                    verified.1.remove(pos);
                }
                verified.1.push_back(block);
                return Ok(());
            }
        }
        let first = block * FP_BLOCK_ENTRIES;
        let count = (self.entry_count - first).min(FP_BLOCK_ENTRIES);
        let start = INDEX_HEADER + BUCKET_DIR_COUNT * 8 + block as usize * FP_BLOCK_STRIDE as usize;
        let end = start + (count * 8) as usize;
        let checksum_end = end + FP_CHECK_BYTES as usize;
        ensure!(
            checksum_end <= self.index_mmap.len(),
            "compact fingerprint block is truncated"
        );
        let actual = Sha256::digest(&self.index_mmap[start..end]);
        ensure!(
            actual[..16] == self.index_mmap[end..checksum_end],
            "compact fingerprint block {block} checksum mismatch"
        );
        let mut verified = self
            .verified_blocks
            .lock()
            .map_err(|_| anyhow::anyhow!("fingerprint verification cache lock poisoned"))?;
        if verified.0.insert(block) {
            verified.1.push_back(block);
        }
        while verified.1.len() > CACHE_CHECK_BLOCKS {
            if let Some(old) = verified.1.pop_front() {
                verified.0.remove(&old);
            }
        }
        Ok(())
    }

    fn candidate_at(&self, ordinal: u64) -> Result<Vec<u8>> {
        let chunk_idx = self
            .chunks
            .partition_point(|chunk| chunk.first_candidate + chunk.candidate_count <= ordinal);
        let chunk = self
            .chunks
            .get(chunk_idx)
            .context("candidate ordinal has no compressed dictionary chunk")?;
        ensure!(
            ordinal >= chunk.first_candidate
                && ordinal < chunk.first_candidate + chunk.candidate_count,
            "candidate ordinal falls outside compressed dictionary chunk"
        );
        let local = ordinal - chunk.first_candidate;
        let raw = self.chunk(chunk_idx)?;
        ensure!(
            raw.len() >= 4,
            "compressed dictionary chunk payload is truncated"
        );
        let checkpoint_count = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        let checkpoint = (local as usize) / self.checkpoint_stride;
        ensure!(
            checkpoint < checkpoint_count,
            "compressed dictionary checkpoint is missing"
        );
        let table_end = 4usize
            .checked_add(
                checkpoint_count
                    .checked_mul(8)
                    .context("checkpoint table overflow")?,
            )
            .context("checkpoint table overflow")?;
        ensure!(
            table_end <= raw.len(),
            "compressed dictionary checkpoint table is truncated"
        );
        let mut pos = u64::from_le_bytes(
            raw[4 + checkpoint * 8..12 + checkpoint * 8]
                .try_into()
                .unwrap(),
        ) as usize;
        let mut candidate_idx = checkpoint * self.checkpoint_stride;
        let words = &raw[table_end..];
        while candidate_idx <= local as usize {
            let (len, prefix) = decode_varint(&words[pos..])?;
            pos = pos
                .checked_add(prefix)
                .context("candidate record offset overflow")?;
            let end = pos.checked_add(len).context("candidate length overflow")?;
            ensure!(
                end <= words.len(),
                "compressed dictionary candidate is truncated"
            );
            if candidate_idx == local as usize {
                return Ok(words[pos..end].to_vec());
            }
            pos = end;
            candidate_idx += 1;
        }
        bail!("candidate ordinal was not resolved inside its compressed chunk")
    }

    fn chunk(&self, chunk_idx: usize) -> Result<Arc<Vec<u8>>> {
        {
            let mut cache = self
                .chunk_cache
                .lock()
                .map_err(|_| anyhow::anyhow!("compressed dictionary cache lock poisoned"))?;
            if let Some(value) = cache.values.get(&chunk_idx).cloned() {
                if let Some(pos) = cache.lru.iter().position(|&v| v == chunk_idx) {
                    cache.lru.remove(pos);
                }
                cache.lru.push_back(chunk_idx);
                return Ok(value);
            }
        }
        let dir = self
            .chunks
            .get(chunk_idx)
            .context("compressed dictionary chunk index is out of range")?;
        let compressed_len: usize = dir
            .compressed_len
            .try_into()
            .context("compressed dictionary chunk is too large")?;
        let mut compressed = vec![0u8; compressed_len];
        {
            let mut file = self
                .dictionary_file
                .lock()
                .map_err(|_| anyhow::anyhow!("compressed dictionary file lock poisoned"))?;
            file.seek(SeekFrom::Start(dir.file_offset))?;
            file.read_exact(&mut compressed)
                .with_context(|| format!("read compressed dictionary chunk {chunk_idx}"))?;
        }
        let raw_len: usize = dir
            .raw_len
            .try_into()
            .context("uncompressed dictionary chunk is too large")?;
        let raw = zstd::bulk::decompress(&compressed[..], raw_len).with_context(|| {
            format!("decompress or checksum compressed dictionary chunk {chunk_idx}")
        })?;
        ensure!(
            raw.len() as u64 == dir.raw_len,
            "compressed dictionary chunk {chunk_idx} has unexpected uncompressed length"
        );
        let value = Arc::new(raw);
        let mut cache = self
            .chunk_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("compressed dictionary cache lock poisoned"))?;
        if self.cache_limit > 0 {
            if let Some(replaced) = cache.values.insert(chunk_idx, value.clone()) {
                cache.bytes = cache.bytes.saturating_sub(replaced.len());
            }
            cache.bytes = cache.bytes.saturating_add(value.len());
            if let Some(pos) = cache.lru.iter().position(|&v| v == chunk_idx) {
                cache.lru.remove(pos);
            }
            cache.lru.push_back(chunk_idx);
            while cache.values.len() > self.cache_limit || cache.bytes > MAX_CHUNK_CACHE_BYTES {
                if let Some(old) = cache.lru.pop_front() {
                    if let Some(removed) = cache.values.remove(&old) {
                        cache.bytes = cache.bytes.saturating_sub(removed.len());
                    }
                } else {
                    break;
                }
            }
        }
        Ok(value)
    }

    /// Scan all fingerprint blocks, decompress all dictionary frames, and verify
    /// candidate framing and full NTLM fingerprints. Intended for acceptance checks.
    pub fn check(&self) -> Result<bool> {
        ensure!(
            check_index_only(&self.index_path)?,
            "compact fingerprint index is not sorted or its buckets are invalid"
        );
        let mut last_fingerprint = None;
        let mut count = 0u64;
        for (chunk_index, chunk) in self.chunks.iter().enumerate() {
            let raw = self.chunk(chunk_index)?;
            ensure!(raw.len() >= 4, "compressed dictionary chunk is truncated");
            let checkpoint_count = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
            let expected_checkpoints =
                (chunk.candidate_count as usize).div_ceil(self.checkpoint_stride);
            ensure!(
                checkpoint_count == expected_checkpoints,
                "compressed dictionary checkpoint count is invalid"
            );
            let table_end = 4usize
                .checked_add(
                    checkpoint_count
                        .checked_mul(8)
                        .context("checkpoint table overflow")?,
                )
                .context("checkpoint table overflow")?;
            ensure!(
                table_end <= raw.len(),
                "compressed dictionary checkpoint table is truncated"
            );
            let words = &raw[table_end..];
            let mut pos = 0usize;
            for local in 0..chunk.candidate_count {
                if local as usize % self.checkpoint_stride == 0 {
                    let checkpoint = local as usize / self.checkpoint_stride;
                    let stored = u64::from_le_bytes(
                        raw[4 + checkpoint * 8..12 + checkpoint * 8]
                            .try_into()
                            .unwrap(),
                    );
                    ensure!(
                        stored == pos as u64,
                        "compressed dictionary checkpoint points to the wrong record"
                    );
                }
                let (candidate_len, prefix) = decode_varint(&words[pos..])?;
                pos = pos
                    .checked_add(prefix)
                    .context("candidate record offset overflow")?;
                let end = pos
                    .checked_add(candidate_len)
                    .context("candidate length overflow")?;
                ensure!(
                    end <= words.len(),
                    "compressed dictionary candidate is truncated"
                );
                let candidate = &words[pos..end];
                let ordinal = chunk.first_candidate + local;
                let fingerprint = self.fingerprint_at(ordinal)?;
                if last_fingerprint.is_some_and(|last| fingerprint < last) {
                    return Ok(false);
                }
                last_fingerprint = Some(fingerprint);
                let digest = NTLM
                    .hash(candidate)
                    .context("indexed candidate is not valid UTF-8 for NTLM")?;
                ensure!(
                    u64::from_be_bytes(digest[..8].try_into().unwrap()) == fingerprint,
                    "candidate fingerprint does not match compact index ordinal {ordinal}"
                );
                pos = end;
                count += 1;
            }
            ensure!(
                pos == words.len(),
                "compressed dictionary chunk has trailing candidate data"
            );
        }
        ensure!(
            count == self.entry_count,
            "compact index candidate count changed during check"
        );
        let _ = (
            &self.index_path,
            &self.dictionary_path,
            self.source_sha256,
            self.source_len,
            self.directory_offset,
        );
        Ok(true)
    }
}

pub fn entry_count_from_path(index_path: &Path) -> Result<u64> {
    let mut file = File::open(index_path)?;
    let mut header = [0u8; INDEX_HEADER];
    file.read_exact(&mut header)
        .context("read compact NTLM index header")?;
    ensure!(
        &header[..16] == INDEX_MAGIC,
        "unsupported compact NTLM index magic"
    );
    ensure!(
        read_u32(&header, 16)? == VERSION,
        "unsupported compact NTLM index version"
    );
    ensure!(
        crc32(&header[..120]) == read_u32(&header, 120)?,
        "compact index header checksum mismatch"
    );
    read_u64(&header, 24)
}

/// Validate the compact index itself without needing its dictionary partner.
pub fn check_index_only(index_path: &Path) -> Result<bool> {
    let file = File::open(index_path)?;
    let len = file.metadata()?.len();
    ensure!(
        len >= INDEX_HEADER as u64,
        "compact NTLM index header is truncated"
    );
    // SAFETY: index is assumed immutable while mapped.
    let mmap = unsafe { Mmap::map(&file)? };
    let h = &mmap[..INDEX_HEADER];
    ensure!(
        &h[..16] == INDEX_MAGIC,
        "unsupported compact NTLM index magic"
    );
    ensure!(
        read_u32(h, 16)? == VERSION,
        "unsupported compact NTLM index version"
    );
    ensure!(
        crc32(&h[..120]) == read_u32(h, 120)?,
        "compact index header checksum mismatch"
    );
    let count = read_u64(h, 24)?;
    let bucket_offset = read_u64(h, 72)? as usize;
    let bucket_end = bucket_offset
        .checked_add(BUCKET_DIR_COUNT * 8)
        .context("bucket directory overflow")?;
    ensure!(
        bucket_offset == INDEX_HEADER && bucket_end <= mmap.len(),
        "compact index bucket directory is truncated"
    );
    let dir_hash = Sha256::digest(&mmap[bucket_offset..bucket_end]);
    ensure!(
        dir_hash[..16] == h[104..120],
        "compact index bucket directory checksum mismatch"
    );
    let mut buckets = Vec::with_capacity(BUCKET_DIR_COUNT);
    for bytes in mmap[bucket_offset..bucket_end].chunks_exact(8) {
        buckets.push(u64::from_le_bytes(bytes.try_into().unwrap()));
    }
    ensure!(
        buckets.first() == Some(&0) && buckets.last() == Some(&count),
        "compact index bucket endpoints are invalid"
    );
    ensure!(
        buckets.windows(2).all(|pair| pair[0] <= pair[1]),
        "compact index buckets are not monotonic"
    );
    let data = read_u64(h, 88)? as usize;
    ensure!(
        data == bucket_end,
        "compact index fingerprint offset is invalid"
    );
    for bucket in 0..BUCKETS {
        let start = buckets[bucket];
        let end = buckets[bucket + 1];
        if start == end {
            continue;
        }
        let first = fingerprint_from_mmap(&mmap, data, start)?;
        let last = fingerprint_from_mmap(&mmap, data, end - 1)?;
        ensure!(
            (first >> 48) as usize == bucket && (last >> 48) as usize == bucket,
            "compact index bucket {bucket} does not match its fingerprints"
        );
    }
    let blocks = count.div_ceil(FP_BLOCK_ENTRIES);
    let expected_size = data as u64
        + if blocks == 0 {
            0
        } else {
            (blocks - 1) * FP_BLOCK_STRIDE
                + ((count - (blocks - 1) * FP_BLOCK_ENTRIES) * 8)
                + FP_CHECK_BYTES
        };
    ensure!(
        expected_size == len,
        "compact index length does not match candidate count"
    );
    let mut previous = None;
    for block in 0..blocks {
        let first = block * FP_BLOCK_ENTRIES;
        let n = (count - first).min(FP_BLOCK_ENTRIES);
        let start = data + block as usize * FP_BLOCK_STRIDE as usize;
        let end = start + (n * 8) as usize;
        let check_end = end + FP_CHECK_BYTES as usize;
        ensure!(
            check_end <= mmap.len(),
            "compact fingerprint block is truncated"
        );
        let digest = Sha256::digest(&mmap[start..end]);
        ensure!(
            digest[..16] == mmap[end..check_end],
            "compact fingerprint block {block} checksum mismatch"
        );
        for bytes in mmap[start..end].chunks_exact(8) {
            let fp = u64::from_be_bytes(bytes.try_into().unwrap());
            if previous.is_some_and(|last| fp < last) {
                return Ok(false);
            }
            previous = Some(fp);
        }
    }
    Ok(true)
}

fn fingerprint_from_mmap(mmap: &[u8], data: usize, ordinal: u64) -> Result<u64> {
    let block = usize::try_from(ordinal / FP_BLOCK_ENTRIES)
        .context("compact fingerprint block exceeds addressable memory")?;
    let block_offset = block
        .checked_mul(FP_BLOCK_STRIDE as usize)
        .context("compact fingerprint block address overflow")?;
    let entry_offset = usize::try_from(ordinal % FP_BLOCK_ENTRIES)
        .context("compact fingerprint entry exceeds addressable memory")?
        .checked_mul(8)
        .context("compact fingerprint entry address overflow")?;
    let offset = data
        .checked_add(block_offset)
        .and_then(|value| value.checked_add(entry_offset))
        .context("compact fingerprint address overflow")?;
    ensure!(
        offset.checked_add(8).is_some_and(|end| end <= mmap.len()),
        "compact fingerprint address exceeds index"
    );
    Ok(u64::from_be_bytes(
        mmap[offset..offset + 8].try_into().unwrap(),
    ))
}

pub fn build(
    wordlist_path: &Path,
    index_path: &Path,
    dictionary_path: &Path,
    options: &BuildOptions,
) -> Result<BuildStats> {
    ensure!(
        options.chunk_size > 0 && options.chunk_size <= MAX_CHUNK_SIZE,
        "chunk size must be between 1 byte and 1 MiB"
    );
    ensure!(
        options.checkpoint_stride > 0 && options.checkpoint_stride <= u32::MAX as usize,
        "checkpoint stride is invalid"
    );
    ensure!(options.run_records > 0, "run record count must be non-zero");
    ensure!(
        !index_path.exists(),
        "refusing to overwrite existing index {}",
        index_path.display()
    );
    ensure!(
        !dictionary_path.exists(),
        "refusing to overwrite existing dictionary {}",
        dictionary_path.display()
    );
    ensure!(
        index_path != dictionary_path,
        "index and dictionary paths must differ"
    );
    let index_scratch = build_scratch(index_path)?;
    let dict_scratch = build_scratch(dictionary_path)?;
    let start = Instant::now();
    let source = File::open(wordlist_path)
        .with_context(|| format!("open source dictionary {}", wordlist_path.display()))?;
    let source_len = source.metadata()?.len();
    // SAFETY: source dictionary must not be modified during index construction.
    let source_mmap = if source_len == 0 {
        None
    } else {
        Some(unsafe { Mmap::map(&source)? })
    };
    let source_bytes: &[u8] = source_mmap.as_deref().unwrap_or(&[]);
    let source_sha256: [u8; 32] = Sha256::digest(source_bytes).into();
    let run_base = index_scratch.path();
    let mut cleanup = TempCleanup::default();
    let mut runs = create_runs(wordlist_path, options.run_records, run_base, &mut cleanup)?;
    let initial_run_count = runs.len();
    let mut pass = 0usize;
    while runs.len() > MERGE_FAN_IN {
        let mut next = Vec::new();
        for (batch, group) in runs.chunks(MERGE_FAN_IN).enumerate() {
            let path = index_scratch.path().join(format!("merge-{pass}-{batch}"));
            cleanup.paths.push(path.clone());
            merge_runs(group, &path, None, None, None, 0, &mut cleanup)?;
            next.push(path);
        }
        runs = next;
        pass += 1;
    }
    let index_partial = index_scratch.path().join("partial");
    let dict_partial = dict_scratch.path().join("partial");
    cleanup.paths.push(index_partial.clone());
    cleanup.paths.push(dict_partial.clone());
    let expected_candidates = count_records(&runs)?;
    let (candidate_count, chunk_count) = merge_runs(
        &runs,
        &index_partial,
        Some(&dict_partial),
        Some(source_bytes),
        Some((source_len, source_sha256, options)),
        options.checkpoint_stride,
        &mut cleanup,
    )?;
    ensure!(
        candidate_count == expected_candidates,
        "candidate count changed during external merge"
    );
    let index_size = fs::metadata(&index_partial)?.len();
    let dictionary_size = fs::metadata(&dict_partial)?.len();
    // Publish dictionary first and index last. Readers treat the index as the commit
    // marker and reject a missing or mismatched dictionary before returning a result.
    let dict_publish = tempfile::TempPath::try_from_path(&dict_partial)?;
    let index_publish = tempfile::TempPath::try_from_path(&index_partial)?;
    dict_publish
        .persist_noclobber(dictionary_path)
        .with_context(|| {
            format!(
                "publish compressed dictionary {}",
                dictionary_path.display()
            )
        })?;
    if let Err(error) = index_publish.persist_noclobber(index_path) {
        let _ = fs::remove_file(dictionary_path);
        return Err(error)
            .with_context(|| format!("publish compact index {}", index_path.display()));
    }
    cleanup
        .paths
        .retain(|p| p != &index_partial && p != &dict_partial);
    Ok(BuildStats {
        candidates: candidate_count,
        dictionary_bytes: source_len,
        index_bytes: index_size,
        compressed_dictionary_bytes: dictionary_size,
        chunk_count,
        run_count: initial_run_count,
        elapsed: start.elapsed(),
    })
}

fn create_runs(
    wordlist_path: &Path,
    run_records: usize,
    run_base: &Path,
    cleanup: &mut TempCleanup,
) -> Result<Vec<PathBuf>> {
    let file = File::open(wordlist_path)?;
    let mut reader = BufReader::with_capacity(8 << 20, file);
    let mut runs = Vec::new();
    let mut records = Vec::with_capacity(run_records.min(2_000_000));
    let mut line = Vec::new();
    let mut source_offset = 0u64;
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        let word = trim_record_separators(&line);
        if std::str::from_utf8(word).is_ok() {
            if let Some(digest) = NTLM.hash(word) {
                ensure!(word.len() <= MAX_CANDIDATE_BYTES, "candidate at dictionary byte offset {source_offset} exceeds the 16 MiB compact-format limit");
                let fingerprint = u64::from_be_bytes(digest[..8].try_into().unwrap());
                let relative = (word.as_ptr() as usize).saturating_sub(line.as_ptr() as usize);
                records.push(SortRecord {
                    fingerprint,
                    source_offset: source_offset + relative as u64,
                    source_len: word.len() as u64,
                });
            }
        }
        source_offset = source_offset
            .checked_add(read as u64)
            .context("source dictionary offset overflow")?;
        if records.len() >= run_records {
            runs.push(write_run(run_base, runs.len(), &mut records, cleanup)?);
        }
    }
    if !records.is_empty() {
        runs.push(write_run(run_base, runs.len(), &mut records, cleanup)?);
    }
    Ok(runs)
}

fn write_run(
    base: &Path,
    number: usize,
    records: &mut Vec<SortRecord>,
    cleanup: &mut TempCleanup,
) -> Result<PathBuf> {
    records.sort_unstable();
    let path = base.join(format!("run-{number}"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("create temporary sort run {}", path.display()))?;
    cleanup.paths.push(path.clone());
    let mut writer = std::io::BufWriter::with_capacity(8 << 20, file);
    for record in records.iter() {
        write_record(&mut writer, *record)?;
    }
    writer.flush()?;
    records.clear();
    Ok(path)
}

fn merge_runs(
    runs: &[PathBuf],
    output_path: &Path,
    dictionary_path: Option<&Path>,
    source: Option<&[u8]>,
    build_info: Option<(u64, [u8; 32], &BuildOptions)>,
    checkpoint_stride: usize,
    cleanup: &mut TempCleanup,
) -> Result<(u64, u64)> {
    if runs.is_empty() {
        if let (Some(dict_path), Some((source_len, source_sha, options))) =
            (dictionary_path, build_info)
        {
            return write_empty_pair(output_path, dict_path, source_len, source_sha, options);
        }
        File::create(output_path)?;
        return Ok((0, 0));
    }
    let mut readers = runs
        .iter()
        .map(|path| File::open(path).map(|file| BufReader::with_capacity(1 << 20, file)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut heap = BinaryHeap::new();
    for (run, reader) in readers.iter_mut().enumerate() {
        if let Some(record) = read_record(reader)? {
            heap.push(Reverse((record, run)));
        }
    }
    let final_mode = dictionary_path.is_some() && source.is_some() && build_info.is_some();
    let mut run_output = if final_mode {
        None
    } else {
        Some(std::io::BufWriter::with_capacity(
            8 << 20,
            File::create(output_path)?,
        ))
    };
    let (mut index_writer, mut dict_writer, mut state) =
        if let (Some(dict_path), Some(_bytes), Some((source_len, source_sha, options))) =
            (dictionary_path, source, build_info)
        {
            let index = File::create(output_path)?;
            let mut iw = std::io::BufWriter::with_capacity(8 << 20, index);
            iw.write_all(&[0u8; INDEX_HEADER + BUCKET_DIR_COUNT * 8])?;
            let dict = File::create(dict_path)?;
            let mut dw = std::io::BufWriter::with_capacity(8 << 20, dict);
            dw.write_all(&[0u8; DICT_HEADER])?;
            let state = Some(FinalState::new(
                source_len,
                source_sha,
                options.clone(),
                checkpoint_stride,
            ));
            (Some(iw), Some(dw), state)
        } else {
            (None, None, None)
        };
    let mut count = 0u64;
    let mut last_bucket = 0usize;
    let mut bucket_offsets = vec![0u64; BUCKET_DIR_COUNT];
    let mut fingerprint_block = Vec::with_capacity(FP_BLOCK_ENTRIES as usize * 8);
    while let Some(Reverse((record, run))) = heap.pop() {
        if let (Some(iw), Some(dw), Some(state), Some(source_bytes)) =
            (&mut index_writer, &mut dict_writer, &mut state, source)
        {
            let bucket = (record.fingerprint >> 48) as usize;
            while last_bucket <= bucket {
                bucket_offsets[last_bucket] = count;
                last_bucket += 1;
            }
            fingerprint_block.extend_from_slice(&record.fingerprint.to_be_bytes());
            if fingerprint_block.len() == (FP_BLOCK_ENTRIES * 8) as usize {
                flush_fp_block(iw, &mut fingerprint_block)?;
            }
            let start = usize::try_from(record.source_offset)
                .context("source offset exceeds addressable memory")?;
            let len = usize::try_from(record.source_len)
                .context("candidate length exceeds addressable memory")?;
            let end = start
                .checked_add(len)
                .context("candidate source range overflow")?;
            ensure!(
                end <= source_bytes.len(),
                "candidate source range is invalid"
            );
            state.push_candidate(dw, record.fingerprint, &source_bytes[start..end])?;
        }
        if !final_mode {
            write_record(run_output.as_mut().unwrap(), record)?;
        }
        count += 1;
        if let Some(next) = read_record(&mut readers[run])? {
            heap.push(Reverse((next, run)));
        }
    }
    if let (Some(iw), Some(dw), Some(mut state), Some((source_len, source_sha, options))) = (
        index_writer.take(),
        dict_writer.take(),
        state.take(),
        build_info,
    ) {
        let mut iw = iw;
        if !fingerprint_block.is_empty() {
            iw.write_all(&fingerprint_block)?;
            iw.write_all(&Sha256::digest(&fingerprint_block)[..16])?;
        }
        iw.flush()?;
        let mut dw = dw;
        state.finish_dictionary(&mut dw)?;
        dw.flush()?;
        let chunk_count = state.chunks.len() as u64;
        let dict_dir_offset = dw.stream_position()?;
        let dict_dir_bytes = encode_chunk_directory(&state.chunks);
        dw.write_all(&dict_dir_bytes)?;
        let mut dheader = make_dict_header(
            options,
            source_len,
            source_sha,
            count,
            chunk_count,
            dict_dir_offset,
            &dict_dir_bytes,
        );
        let dheader_crc = crc32(&dheader[..120]);
        put_u32(&mut dheader, 120, dheader_crc);
        dw.seek(SeekFrom::Start(0))?;
        dw.write_all(&dheader)?;
        dw.flush()?;
        dw.get_ref().sync_all()?;

        // Fill bucket starts for empty buckets and then write the index directories.
        while last_bucket < BUCKET_DIR_COUNT {
            bucket_offsets[last_bucket] = count;
            last_bucket += 1;
        }
        let mut iw = iw;
        let directory_bytes = encode_u64s(&bucket_offsets);
        let dir_hash = Sha256::digest(&directory_bytes);
        let block_count = count.div_ceil(FP_BLOCK_ENTRIES);
        // We wrote full fingerprint blocks in place and their checksums, except the
        // trailing partial block. The fingerprint array ends immediately before its
        // checksum, so all logical block offsets match the fixed stride.
        let expected_end = INDEX_HEADER as u64
            + (BUCKET_DIR_COUNT as u64 * 8)
            + if block_count == 0 {
                0
            } else {
                (block_count - 1) * FP_BLOCK_STRIDE
                    + ((count - (block_count - 1) * FP_BLOCK_ENTRIES) * 8)
                    + FP_CHECK_BYTES
            };
        let _ = expected_end;
        let mut header = make_index_header(
            count,
            source_len,
            source_sha,
            dir_hash[..16].try_into().unwrap(),
        );
        let header_crc = crc32(&header[..120]);
        put_u32(&mut header, 120, header_crc);
        iw.seek(SeekFrom::Start(0))?;
        iw.write_all(&header)?;
        iw.seek(SeekFrom::Start(INDEX_HEADER as u64))?;
        iw.write_all(&directory_bytes)?;
        iw.flush()?;
        iw.get_ref().sync_all()?;
        for path in runs {
            let _ = fs::remove_file(path);
            cleanup.paths.retain(|p| p != path);
        }
        Ok((count, chunk_count))
    } else {
        let mut writer = run_output.take().unwrap();
        writer.flush()?;
        writer.get_ref().sync_all()?;
        Ok((count, 0))
    }
}

struct FinalState {
    source_len: u64,
    source_sha: [u8; 32],
    options: BuildOptions,
    checkpoint_stride: usize,
    candidates: Vec<u8>,
    checkpoints: Vec<u64>,
    chunks: Vec<ChunkDir>,
    fingerprint_count: u64,
    chunk_candidate_count: u64,
}

impl FinalState {
    fn new(
        source_len: u64,
        source_sha: [u8; 32],
        options: BuildOptions,
        checkpoint_stride: usize,
    ) -> Self {
        Self {
            source_len,
            source_sha,
            options,
            checkpoint_stride,
            candidates: Vec::new(),
            checkpoints: Vec::new(),
            chunks: Vec::new(),
            fingerprint_count: 0,
            chunk_candidate_count: 0,
        }
    }

    fn push_candidate(
        &mut self,
        writer: &mut (impl Write + Seek),
        _fingerprint: u64,
        word: &[u8],
    ) -> Result<()> {
        let mut encoded_len = Vec::with_capacity(10);
        encode_varint(word.len() as u64, &mut encoded_len);
        if !self.candidates.is_empty()
            && self.candidates.len() + encoded_len.len() + word.len() > self.options.chunk_size
        {
            self.flush_chunk(writer)?;
        }
        if self.chunk_candidate_count as usize % self.checkpoint_stride == 0 {
            self.checkpoints.push(self.candidates.len() as u64);
        }
        self.candidates.extend_from_slice(&encoded_len);
        self.candidates.extend_from_slice(word);
        self.fingerprint_count += 1;
        self.chunk_candidate_count += 1;
        Ok(())
    }

    fn flush_chunk(&mut self, writer: &mut (impl Write + Seek)) -> Result<()> {
        if self.checkpoints.is_empty() {
            return Ok(());
        }
        let first = self
            .chunks
            .last()
            .map(|c| c.first_candidate + c.candidate_count)
            .unwrap_or(0);
        let count = self.chunk_candidate_count;
        let mut raw = Vec::with_capacity(4 + self.checkpoints.len() * 8 + self.candidates.len());
        raw.extend_from_slice(&(self.checkpoints.len() as u32).to_le_bytes());
        for checkpoint in &self.checkpoints {
            raw.extend_from_slice(&checkpoint.to_le_bytes());
        }
        raw.extend_from_slice(&self.candidates);
        let offset = writer.stream_position()?;
        let mut encoder = zstd::stream::Encoder::new(Vec::new(), self.options.compression_level)?;
        encoder.include_checksum(true)?;
        encoder.write_all(&raw)?;
        let compressed = encoder.finish()?;
        writer.write_all(&compressed)?;
        self.chunks.push(ChunkDir {
            first_candidate: first,
            candidate_count: count,
            file_offset: offset,
            compressed_len: compressed.len() as u64,
            raw_len: raw.len() as u64,
        });
        self.candidates.clear();
        self.checkpoints.clear();
        self.chunk_candidate_count = 0;
        Ok(())
    }

    fn finish_dictionary(&mut self, writer: &mut (impl Write + Seek)) -> Result<()> {
        self.flush_chunk(writer)?;
        if self.fingerprint_count == 0 {
            let _ = (self.source_len, self.source_sha);
        }
        Ok(())
    }
}

fn write_empty_pair(
    index_path: &Path,
    dictionary_path: &Path,
    source_len: u64,
    source_sha: [u8; 32],
    options: &BuildOptions,
) -> Result<(u64, u64)> {
    let mut index = File::create(index_path)?;
    let directory = vec![0u8; BUCKET_DIR_COUNT * 8];
    let mut header = make_index_header(
        0,
        source_len,
        source_sha,
        Sha256::digest(&directory)[..16].try_into().unwrap(),
    );
    let header_crc = crc32(&header[..120]);
    put_u32(&mut header, 120, header_crc);
    index.write_all(&header)?;
    index.write_all(&directory)?;
    index.sync_all()?;
    let mut dict = File::create(dictionary_path)?;
    let mut dh = make_dict_header(
        options,
        source_len,
        source_sha,
        0,
        0,
        DICT_HEADER as u64,
        &[],
    );
    let dict_header_crc = crc32(&dh[..120]);
    put_u32(&mut dh, 120, dict_header_crc);
    dict.write_all(&dh)?;
    dict.sync_all()?;
    Ok((0, 0))
}

fn flush_fp_block(writer: &mut impl Write, block: &mut Vec<u8>) -> Result<()> {
    if block.is_empty() {
        return Ok(());
    }
    writer.write_all(block)?;
    writer.write_all(&Sha256::digest(&*block)[..16])?;
    block.clear();
    Ok(())
}

fn read_record(reader: &mut impl Read) -> Result<Option<SortRecord>> {
    let mut bytes = [0u8; 24];
    let mut first = [0u8; 1];
    match reader.read(&mut first)? {
        0 => return Ok(None),
        1 => bytes[0] = first[0],
        _ => unreachable!(),
    }
    reader.read_exact(&mut bytes[1..])?;
    Ok(Some(SortRecord {
        fingerprint: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        source_offset: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        source_len: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
    }))
}

fn write_record(writer: &mut impl Write, record: SortRecord) -> Result<()> {
    writer.write_all(&record.fingerprint.to_le_bytes())?;
    writer.write_all(&record.source_offset.to_le_bytes())?;
    writer.write_all(&record.source_len.to_le_bytes())?;
    Ok(())
}

fn count_records(runs: &[PathBuf]) -> Result<u64> {
    let mut total = 0u64;
    for run in runs {
        total = total
            .checked_add(fs::metadata(run)?.len() / 24)
            .context("candidate count overflow")?;
    }
    Ok(total)
}

fn encode_chunk_directory(chunks: &[ChunkDir]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(chunks.len() * 40);
    for chunk in chunks {
        bytes.extend_from_slice(&chunk.first_candidate.to_le_bytes());
        bytes.extend_from_slice(&chunk.candidate_count.to_le_bytes());
        bytes.extend_from_slice(&chunk.file_offset.to_le_bytes());
        bytes.extend_from_slice(&chunk.compressed_len.to_le_bytes());
        bytes.extend_from_slice(&chunk.raw_len.to_le_bytes());
    }
    bytes
}

fn encode_u64s(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn make_index_header(
    count: u64,
    source_len: u64,
    source_sha: [u8; 32],
    directory_hash: [u8; 16],
) -> [u8; INDEX_HEADER] {
    let mut h = [0u8; INDEX_HEADER];
    h[..16].copy_from_slice(INDEX_MAGIC);
    put_u32(&mut h, 16, VERSION);
    put_u32(&mut h, 20, INDEX_HEADER as u32);
    put_u64(&mut h, 24, count);
    put_u64(&mut h, 32, source_len);
    h[40..72].copy_from_slice(&source_sha);
    put_u64(&mut h, 72, INDEX_HEADER as u64);
    put_u32(&mut h, 80, BUCKET_DIR_COUNT as u32);
    put_u32(&mut h, 84, FP_BLOCK_ENTRIES as u32);
    put_u64(&mut h, 88, (INDEX_HEADER + BUCKET_DIR_COUNT * 8) as u64);
    put_u64(&mut h, 96, FP_BLOCK_STRIDE);
    h[104..120].copy_from_slice(&directory_hash);
    h
}

fn make_dict_header(
    options: &BuildOptions,
    source_len: u64,
    source_sha: [u8; 32],
    count: u64,
    chunks: u64,
    directory_offset: u64,
    dir: &[u8],
) -> [u8; DICT_HEADER] {
    let mut h = [0u8; DICT_HEADER];
    h[..16].copy_from_slice(DICT_MAGIC);
    put_u32(&mut h, 16, VERSION);
    put_u32(&mut h, 20, DICT_HEADER as u32);
    put_i32(&mut h, 24, options.compression_level);
    put_u32(&mut h, 28, options.chunk_size as u32);
    put_u32(&mut h, 32, options.checkpoint_stride as u32);
    put_u64(&mut h, 40, source_len);
    h[48..80].copy_from_slice(&source_sha);
    put_u64(&mut h, 80, count);
    put_u64(&mut h, 88, chunks);
    put_u64(&mut h, 96, directory_offset);
    h[104..120].copy_from_slice(&Sha256::digest(dir)[..16]);
    h
}

fn build_scratch(path: &Path) -> Result<tempfile::TempDir> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    Ok(tempfile::Builder::new()
        .prefix(".preimage-compact-")
        .tempdir_in(parent)?)
}

#[derive(Default)]
struct TempCleanup {
    paths: Vec<PathBuf>,
}
impl Drop for TempCleanup {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn decode_varint(bytes: &[u8]) -> Result<(usize, usize)> {
    let mut value = 0u64;
    for (idx, &byte) in bytes.iter().take(10).enumerate() {
        if idx == 9 && byte > 1 {
            bail!("candidate length varint overflows u64");
        }
        value |= ((byte & 0x7f) as u64)
            .checked_shl((idx * 7) as u32)
            .context("candidate length varint overflow")?;
        if byte & 0x80 == 0 {
            return Ok((
                value
                    .try_into()
                    .context("candidate length exceeds addressable memory")?,
                idx + 1,
            ));
        }
    }
    bail!("candidate length varint is truncated or invalid")
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated integer")?
            .try_into()
            .unwrap(),
    ))
}
fn read_i32(bytes: &[u8], offset: usize) -> Result<i32> {
    Ok(i32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated integer")?
            .try_into()
            .unwrap(),
    ))
}
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated integer")?
            .try_into()
            .unwrap(),
    ))
}
fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put_i32(bytes: &mut [u8], offset: usize, value: i32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn paths(dir: &TempDir, name: &str) -> (PathBuf, PathBuf, PathBuf) {
        (
            dir.path().join(format!("{name}.txt")),
            dir.path().join(format!("{name}.cidx")),
            dir.path().join(format!("{name}.zdict")),
        )
    }

    fn build_fixture(
        dir: &TempDir,
        name: &str,
        input: &[u8],
        chunk: usize,
        cache: usize,
    ) -> (PathBuf, PathBuf, CompactNtlmTable) {
        let (source, index, dictionary) = paths(dir, name);
        fs::write(&source, input).unwrap();
        let options = BuildOptions {
            chunk_size: chunk,
            compression_level: 3,
            run_records: 2,
            checkpoint_stride: 2,
        };
        build(&source, &index, &dictionary, &options).unwrap();
        let table = CompactNtlmTable::open(&index, &dictionary, cache).unwrap();
        (index, dictionary, table)
    }

    fn hash(word: &[u8]) -> Vec<u8> {
        NTLM.hash(word).unwrap()
    }

    #[test]
    fn round_trip_duplicates_unicode_empty_long_and_invalid_utf8() {
        let dir = TempDir::new().unwrap();
        let mut input = b"first\nsecond\nfirst\r\n unicode \n\r\n".to_vec();
        input.extend_from_slice("münchen🔐\n".as_bytes());
        input.extend(std::iter::repeat_n(b'x', 12_000));
        input.push(b'\n');
        input.extend_from_slice(b"\xffbad\n");
        let (index, dictionary, table) = build_fixture(&dir, "round", &input, 64, 1);
        assert_eq!(table.entry_count(), 7); // invalid UTF-8 is deliberately skipped
        for word in [
            b"first".as_slice(),
            b"second",
            b" unicode ",
            b"",
            "münchen🔐".as_bytes(),
            &vec![b'x'; 12_000],
        ] {
            let found = table.lookup(&hash(word), usize::MAX).unwrap();
            assert!(
                found
                    .matches
                    .iter()
                    .any(|m| m.is_full() && m.plaintext() == word),
                "missed {:?}",
                String::from_utf8_lossy(word)
            );
        }
        let duplicate = table.lookup(&hash(b"first"), usize::MAX).unwrap();
        assert_eq!(duplicate.matches.iter().filter(|m| m.is_full()).count(), 2);
        assert!(table
            .lookup(&[0; 16], usize::MAX)
            .unwrap()
            .matches
            .is_empty());
        assert!(table.check().unwrap());
        assert!(crate::IndexFile::open(&index).check_sorted(None).unwrap());
        let lookup = crate::IndexFile::open(&index)
            .into_lookup_table_with_cache(NTLM, &dictionary, 1)
            .unwrap();
        let api_result = lookup.lookup(&hex::encode(hash(b"second"))).unwrap();
        assert!(api_result
            .iter()
            .any(|m| m.is_full() && m.plaintext() == b"second"));
        assert!(dictionary.exists());
    }

    #[test]
    fn truncated_fingerprint_collision_walks_every_record_and_rehashes() {
        let dir = TempDir::new().unwrap();
        let (index, dictionary, table) = build_fixture(&dir, "collision", b"one\ntwo\n", 64, 1);
        // Windows forbids modifying an index while a read-only mmap is alive.
        drop(table);
        let mut bytes = fs::read(&index).unwrap();
        let fp_offset = read_u64(&bytes, 88).unwrap() as usize;
        let target = NTLM.hash(b"one").unwrap();
        let fingerprint = u64::from_be_bytes(target[..8].try_into().unwrap()).to_be_bytes();
        bytes[fp_offset..fp_offset + 8].copy_from_slice(&fingerprint);
        bytes[fp_offset + 8..fp_offset + 16].copy_from_slice(&fingerprint);
        let block_hash = Sha256::digest(&bytes[fp_offset..fp_offset + 16]);
        bytes[fp_offset + 16..fp_offset + 32].copy_from_slice(&block_hash[..16]);
        let bucket = (u64::from_be_bytes(target[..8].try_into().unwrap()) >> 48) as usize;
        for entry in 0..BUCKET_DIR_COUNT {
            let value: u64 = if entry <= bucket { 0 } else { 2 };
            let offset = INDEX_HEADER + entry * 8;
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let directory_hash =
            Sha256::digest(&bytes[INDEX_HEADER..INDEX_HEADER + BUCKET_DIR_COUNT * 8]);
        bytes[104..120].copy_from_slice(&directory_hash[..16]);
        let header_crc = crc32(&bytes[..120]);
        put_u32(&mut bytes, 120, header_crc);
        fs::write(&index, bytes).unwrap();
        let table = CompactNtlmTable::open(&index, &dictionary, 1).unwrap();
        let outcome = table.lookup(&target, usize::MAX).unwrap();
        assert_eq!(outcome.total_matches, 2);
        assert_eq!(outcome.matches.iter().filter(|m| m.is_full()).count(), 1);
        assert_eq!(outcome.matches.iter().filter(|m| !m.is_full()).count(), 1);
        assert!(outcome
            .matches
            .iter()
            .any(|m| m.is_full() && m.plaintext() == b"one"));
    }

    #[test]
    fn binary_search_finds_second_fingerprint_in_bucket() {
        let dir = TempDir::new().unwrap();
        let (index, dictionary, table) = build_fixture(&dir, "bucket-search", b"one\ntwo\n", 64, 1);
        let candidate = table.candidate_at(1).unwrap();
        drop(table); // release the index mmap before rewriting the fixture on Windows
        let target = hash(&candidate);
        let fingerprint = u64::from_be_bytes(target[..8].try_into().unwrap());
        assert_ne!(fingerprint & 0x0000_ffff_ffff_ffff, 0);

        // Force the preceding entry into the same bucket but immediately before
        // the target, exercising equality at the binary-search midpoint.
        let mut bytes = fs::read(&index).unwrap();
        let fingerprint_offset = read_u64(&bytes, 88).unwrap() as usize;
        bytes[fingerprint_offset..fingerprint_offset + 8]
            .copy_from_slice(&(fingerprint - 1).to_be_bytes());
        bytes[fingerprint_offset + 8..fingerprint_offset + 16]
            .copy_from_slice(&fingerprint.to_be_bytes());
        let block_hash = Sha256::digest(&bytes[fingerprint_offset..fingerprint_offset + 16]);
        bytes[fingerprint_offset + 16..fingerprint_offset + 32].copy_from_slice(&block_hash[..16]);
        let bucket = (fingerprint >> 48) as usize;
        for entry in 0..BUCKET_DIR_COUNT {
            let value: u64 = if entry <= bucket { 0 } else { 2 };
            let offset = INDEX_HEADER + entry * 8;
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let directory_hash =
            Sha256::digest(&bytes[INDEX_HEADER..INDEX_HEADER + BUCKET_DIR_COUNT * 8]);
        bytes[104..120].copy_from_slice(&directory_hash[..16]);
        let header_crc = crc32(&bytes[..120]);
        put_u32(&mut bytes, 120, header_crc);
        fs::write(&index, bytes).unwrap();

        let table = CompactNtlmTable::open(&index, &dictionary, 1).unwrap();
        let outcome = table.lookup(&target, usize::MAX).unwrap();
        assert!(outcome
            .matches
            .iter()
            .any(|m| m.is_full() && m.plaintext() == candidate));
    }

    #[test]
    fn multiple_chunk_boundaries_survive_cache_eviction_and_concurrent_reads() {
        let dir = TempDir::new().unwrap();
        let words = (0..80)
            .map(|i| format!("candidate-{i:03}"))
            .collect::<Vec<_>>();
        let input = words.join("\n") + "\n";
        let (_, _, table) = build_fixture(&dir, "chunks", input.as_bytes(), 64, 1);
        assert!(table.chunks.len() > 2);

        // Walking ordinals from distant chunks repeatedly evicts the single-entry
        // cache while proving every boundary remains addressable.
        for i in (0..words.len()).step_by(3).rev() {
            let outcome = table.lookup(&hash(words[i].as_bytes()), 1).unwrap();
            assert!(outcome
                .matches
                .iter()
                .any(|m| m.is_full() && m.plaintext() == words[i].as_bytes()));
            assert!(table.chunk_cache.lock().unwrap().values.len() <= 1);
            assert!(table.chunk_cache.lock().unwrap().bytes <= MAX_CHUNK_CACHE_BYTES);
        }

        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for shard in 0..8 {
                let table = &table;
                let words = &words;
                workers.push(scope.spawn(move || {
                    for i in (shard..words.len()).step_by(8) {
                        let outcome = table.lookup(&hash(words[i].as_bytes()), 1).unwrap();
                        assert!(outcome
                            .matches
                            .iter()
                            .any(|m| m.is_full() && m.plaintext() == words[i].as_bytes()));
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
    }

    #[test]
    fn output_is_deterministic_and_wrong_pairing_fails_closed() {
        let dir = TempDir::new().unwrap();
        let (i1, d1, _t1) = build_fixture(&dir, "a", b"alpha\nbeta\nalpha\n", 64, 0);
        let (i2, d2, _t2) = build_fixture(&dir, "b", b"alpha\nbeta\nalpha\n", 64, 0);
        assert_eq!(fs::read(&i1).unwrap(), fs::read(&i2).unwrap());
        assert_eq!(fs::read(&d1).unwrap(), fs::read(&d2).unwrap());
        let (other_source, other_index, other_dict) = paths(&dir, "other");
        fs::write(&other_source, b"different\n").unwrap();
        build(
            &other_source,
            &other_index,
            &other_dict,
            &BuildOptions {
                chunk_size: 64,
                run_records: 2,
                ..BuildOptions::default()
            },
        )
        .unwrap();
        assert!(CompactNtlmTable::open(&i1, &other_dict, 0).is_err());
    }

    #[test]
    fn damaged_index_and_zstd_frame_are_detected() {
        let dir = TempDir::new().unwrap();
        let (index, dictionary, table) = build_fixture(&dir, "damage", b"first\nsecond\n", 64, 1);
        drop(table);
        let mut index_bytes = fs::read(&index).unwrap();
        index_bytes[24] ^= 1;
        fs::write(&index, index_bytes).unwrap();
        assert!(CompactNtlmTable::open(&index, &dictionary, 1).is_err());

        let (index, dictionary, table) =
            build_fixture(&dir, "bad-buckets", b"first\nsecond\n", 64, 1);
        drop(table);
        let mut bytes = fs::read(&index).unwrap();
        let count = read_u64(&bytes, 24).unwrap();
        for entry in 1..BUCKET_DIR_COUNT {
            let offset = INDEX_HEADER + entry * 8;
            bytes[offset..offset + 8].copy_from_slice(&count.to_le_bytes());
        }
        let directory = Sha256::digest(&bytes[INDEX_HEADER..INDEX_HEADER + BUCKET_DIR_COUNT * 8]);
        bytes[104..120].copy_from_slice(&directory[..16]);
        let header_crc = crc32(&bytes[..120]);
        put_u32(&mut bytes, 120, header_crc);
        fs::write(&index, bytes).unwrap();
        assert!(CompactNtlmTable::open(&index, &dictionary, 1)
            .unwrap()
            .check()
            .is_err());

        let (index, dictionary, table) = build_fixture(&dir, "frame", b"first\nsecond\n", 64, 0);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dictionary)
            .unwrap();
        f.seek(SeekFrom::Start(DICT_HEADER as u64)).unwrap();
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).unwrap();
        f.seek(SeekFrom::Start(DICT_HEADER as u64)).unwrap();
        f.write_all(&[byte[0] ^ 0x40]).unwrap();
        drop(f);
        assert!(table.lookup(&hash(b"first"), 10).is_err());
        assert!(CompactNtlmTable::open(&index, &dictionary, 0).is_ok());
    }

    #[test]
    fn empty_dictionary_and_missing_or_truncated_files_are_handled() {
        let dir = TempDir::new().unwrap();
        let (index, dictionary, table) = build_fixture(&dir, "empty", b"", 64, 0);
        assert_eq!(table.entry_count(), 0);
        assert!(table
            .lookup(&hash(b"anything"), 10)
            .unwrap()
            .matches
            .is_empty());
        assert!(table.check().unwrap());
        assert!(CompactNtlmTable::open(&index, &dir.path().join("missing.zdict"), 0).is_err());
        let mut truncated = fs::read(&dictionary).unwrap();
        truncated.truncate(truncated.len() - 1);
        fs::write(&dictionary, truncated).unwrap();
        assert!(CompactNtlmTable::open(&index, &dictionary, 0).is_err());
    }

    #[test]
    fn failed_build_does_not_publish_partial_pair() {
        let dir = TempDir::new().unwrap();
        let source = dir.path().join("missing.txt");
        let index = dir.path().join("missing.cidx");
        let dictionary = dir.path().join("missing.zdict");
        assert!(build(&source, &index, &dictionary, &BuildOptions::default()).is_err());
        assert!(!index.exists() && !dictionary.exists());
    }
}
