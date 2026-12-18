use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use sealmux_core::{Result as CoreResult, VaultRepository};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// RFC 3986 `encodeURIComponent`-style percent-encoding set leaving `-_.!~*'()` unencoded.
const URI_COMPONENT_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Summary of secrets redacted during a single DLP scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubReport {
    /// Total matched occurrences replaced.
    pub total_redactions: usize,
    /// Per-handle redaction counts.
    pub handles: BTreeMap<String, usize>,
}

impl ScrubReport {
    /// Merge another [`ScrubReport`] into this one.
    pub fn merge(&mut self, other: ScrubReport) {
        self.total_redactions += other.total_redactions;
        for (handle, count) in other.handles {
            *self.handles.entry(handle).or_insert(0) += count;
        }
    }

    /// Returns `true` if at least one secret pattern was redacted.
    pub fn was_scrubbed(&self) -> bool {
        self.total_redactions > 0
    }
}

/// Extensible Data Loss Prevention scrubber boundary.
pub trait DlpScrubber: Send + Sync {
    /// Scrub UTF-8 text, replacing any secret representation with `[SEALMUX_REDACTED:<handle>]`.
    fn scrub_text(&self, input: &str) -> (String, ScrubReport);

    /// Scrub arbitrary bytes, replacing any matched encoding with `[SEALMUX_REDACTED:<handle>]`.
    fn scrub_bytes(&self, input: &[u8]) -> (Vec<u8>, ScrubReport);
}

struct CompiledScrubber {
    automaton: Option<AhoCorasick>,
    pattern_handles: Vec<String>,
    /// Patterns in byte order, so "is this tail the start of a secret?" is a binary search.
    sorted_patterns: Vec<Zeroizing<Vec<u8>>>,
    longest_pattern: usize,
}

impl CompiledScrubber {
    fn empty() -> Self {
        Self {
            automaton: None,
            pattern_handles: Vec::new(),
            sorted_patterns: Vec::new(),
            longest_pattern: 0,
        }
    }

    fn build(secrets: &[(String, SecretString)]) -> Self {
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pattern_handles: Vec<String> = Vec::new();

        for (handle, secret) in secrets {
            let raw = secret.expose_secret();
            if raw.len() < 8 {
                continue;
            }
            for variant in generate_secret_variants(raw) {
                if variant.len() >= 8 && seen.insert(variant.as_bytes().to_vec()) {
                    patterns.push(variant.into_bytes());
                    pattern_handles.push(handle.clone());
                }
            }
        }

        if patterns.is_empty() {
            return Self::empty();
        }

        let automaton = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)
            .ok();
        let longest_pattern = patterns.iter().map(Vec::len).max().unwrap_or(0);
        patterns.sort_unstable();

        Self {
            automaton,
            pattern_handles,
            sorted_patterns: patterns.into_iter().map(Zeroizing::new).collect(),
            longest_pattern,
        }
    }

    /// Offset of the earliest tail of `input` that could still grow into a secret
    /// (`input.len()` when none can).
    fn undecided_from(&self, input: &[u8]) -> usize {
        let first = input
            .len()
            .saturating_sub(self.longest_pattern.saturating_sub(1));
        (first..input.len())
            .find(|&start| {
                let tail = &input[start..];
                let at = self
                    .sorted_patterns
                    .partition_point(|p| p.as_slice() <= tail);
                self.sorted_patterns
                    .get(at)
                    .is_some_and(|p| p.starts_with(tail))
            })
            .unwrap_or(input.len())
    }

    fn scrub_bytes(&self, input: &[u8]) -> (Vec<u8>, ScrubReport) {
        let Some(ac) = &self.automaton else {
            return (input.to_vec(), ScrubReport::default());
        };

        let mut report = ScrubReport::default();
        let mut out = Vec::with_capacity(input.len());
        let mut last_end = 0usize;

        for mat in ac.find_iter(input) {
            out.extend_from_slice(&input[last_end..mat.start()]);
            let handle = &self.pattern_handles[mat.pattern().as_usize()];
            out.extend_from_slice(b"[SEALMUX_REDACTED:");
            out.extend_from_slice(handle.as_bytes());
            out.push(b']');
            report.total_redactions += 1;
            *report.handles.entry(handle.clone()).or_insert(0) += 1;
            last_end = mat.end();
        }

        if report.total_redactions == 0 {
            return (input.to_vec(), report);
        }

        out.extend_from_slice(&input[last_end..]);
        (out, report)
    }
}

/// Lock-free hot-swappable multi-encoding Aho-Corasick DLP scrubber.
#[derive(Clone)]
pub struct DlpEngine {
    inner: Arc<ArcSwap<CompiledScrubber>>,
}

impl std::fmt::Debug for DlpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let loaded = self.inner.load();
        f.debug_struct("DlpEngine")
            .field("indexed_patterns", &loaded.pattern_handles.len())
            .finish()
    }
}

impl Default for DlpEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DlpEngine {
    /// Construct an empty DLP engine.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(CompiledScrubber::empty())),
        }
    }

    /// Atomically replace the active pattern table from `(handle, secret)` pairs.
    pub fn rebuild(&self, secrets: &[(String, SecretString)]) {
        let compiled = CompiledScrubber::build(secrets);
        self.inner.store(Arc::new(compiled));
    }

    /// Rebuild the active pattern table from all decrypted credentials in `vault`.
    pub fn rebuild_from_vault(&self, vault: &dyn VaultRepository) -> CoreResult<()> {
        let creds = vault.list_decrypted_credentials()?;
        let mut pairs = Vec::new();
        for cred in creds {
            for secret in cred.payload().extract_dlp_secrets() {
                pairs.push((cred.meta.handle.clone(), secret));
            }
        }
        self.rebuild(&pairs);
        Ok(())
    }

    /// Start scrubbing a response that arrives in chunks (SSE, NDJSON).
    pub fn stream_scrubber(&self) -> DlpStream {
        DlpStream {
            scrubber: self.inner.load_full(),
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Scan an outbound payload (`input`) for any stored secret encoding belonging to a handle
    /// NOT in `allowed_handles`. Used before dispatching HTTP proxy or MCP requests.
    pub fn scan_outbound(&self, input: &[u8], allowed_handles: &HashSet<String>) -> ScrubReport {
        let loaded = self.inner.load();
        let Some(ac) = &loaded.automaton else {
            return ScrubReport::default();
        };
        let mut report = ScrubReport::default();
        for mat in ac.find_iter(input) {
            let handle = &loaded.pattern_handles[mat.pattern().as_usize()];
            if !allowed_handles.contains(handle) {
                report.total_redactions += 1;
                *report.handles.entry(handle.clone()).or_insert(0) += 1;
            }
        }
        report
    }
}

/// Incremental scrubber with the same output as [`DlpScrubber::scrub_bytes`] on the whole body.
///
/// Only bytes that could still be the start of a secret are held back, so streamed tokens reach
/// the client immediately while a secret split across chunks is still redacted.
pub struct DlpStream {
    scrubber: Arc<CompiledScrubber>,
    pending: Zeroizing<Vec<u8>>,
}

impl DlpStream {
    /// Add a chunk and return every byte that is now safe to forward.
    pub fn push(&mut self, chunk: &[u8]) -> (Vec<u8>, ScrubReport) {
        self.pending.extend_from_slice(chunk);
        let mut cut = self.scrubber.undecided_from(&self.pending);
        if let Some(ac) = &self.scrubber.automaton {
            for mat in ac.find_iter(self.pending.as_slice()) {
                if mat.start() >= cut {
                    break;
                }
                // A finished secret may reach past the cut: redact it in one piece.
                cut = cut.max(mat.end());
            }
        }
        let out = self.scrubber.scrub_bytes(&self.pending[..cut]);
        self.pending.drain(..cut);
        out
    }

    /// Flush the held-back tail once the upstream body has ended.
    pub fn finish(&mut self) -> (Vec<u8>, ScrubReport) {
        let out = self.scrubber.scrub_bytes(&self.pending);
        self.pending.clear();
        out
    }
}

impl DlpScrubber for DlpEngine {
    fn scrub_text(&self, input: &str) -> (String, ScrubReport) {
        let (bytes, report) = self.scrub_bytes(input.as_bytes());
        if report.total_redactions == 0 {
            return (input.to_string(), report);
        }
        // Because all `[SEALMUX_REDACTED:<handle>]` replacements are valid ASCII and matches
        // occur strictly on valid UTF-8 secret codepoint boundaries, output remains valid UTF-8.
        let text = String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        (text, report)
    }

    fn scrub_bytes(&self, input: &[u8]) -> (Vec<u8>, ScrubReport) {
        self.inner.load().scrub_bytes(input)
    }
}

/// Generate all 7 required encodings for a secret value:
/// raw UTF-8, Base64 (padded/unpadded), Base64URL (padded/unpadded),
/// URL percent-encoded, JSON-escaped inner string, and hex (lowercase + uppercase).
fn generate_secret_variants(secret: &str) -> Vec<String> {
    let mut variants = Vec::with_capacity(10);
    variants.push(secret.to_string());
    variants.push(STANDARD.encode(secret.as_bytes()));
    variants.push(STANDARD_NO_PAD.encode(secret.as_bytes()));
    variants.push(URL_SAFE.encode(secret.as_bytes()));
    variants.push(URL_SAFE_NO_PAD.encode(secret.as_bytes()));
    variants.push(utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string());
    variants.push(utf8_percent_encode(secret, URI_COMPONENT_SET).to_string());
    variants.push(hex::encode(secret.as_bytes()));
    variants.push(hex::encode_upper(secret.as_bytes()));

    if let Ok(json_quoted) = serde_json::to_string(secret)
        && json_quoted.len() >= 2
    {
        let inner = &json_quoted[1..json_quoted.len() - 1];
        variants.push(inner.to_string());
    }
    variants
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_scrubber_matches_whole_body_scrub_for_every_chunk_size() {
        let engine = DlpEngine::new();
        engine.rebuild(&[
            ("one".to_string(), SecretString::from("tok-abcabcabd-1")),
            (
                "two".to_string(),
                SecretString::from("tok-abcabcabd-1-longer"),
            ),
        ]);
        let body = "data: tok-abcabc tok-abcabcabd-1 x tok-abcabcabd-1-longer\n\ntok-abcabcabd-1-long tok-abc";
        let (expected, report) = engine.scrub_bytes(body.as_bytes());
        assert!(report.total_redactions >= 3);

        for size in 1..=body.len() {
            let mut stream = engine.stream_scrubber();
            let mut out = Vec::new();
            let mut redactions = 0;
            for chunk in body.as_bytes().chunks(size) {
                let (bytes, r) = stream.push(chunk);
                out.extend(bytes);
                redactions += r.total_redactions;
            }
            let (bytes, r) = stream.finish();
            out.extend(bytes);
            assert_eq!(out, expected, "chunk size {size}");
            assert_eq!(redactions + r.total_redactions, report.total_redactions);
        }

        // Text that cannot start a secret is forwarded at once.
        let mut stream = engine.stream_scrubber();
        assert_eq!(stream.push(b"data: hello\n\n").0, b"data: hello\n\n");
    }

    #[test]
    fn scrubs_all_five_encodings_without_corrupting_benign_text() {
        let engine = DlpEngine::new();
        let raw_secret = "sk-live/key+\"line\nbreak\"=99887766";
        engine.rebuild(&[("openai_prod".to_string(), SecretString::from(raw_secret))]);

        let b64 = STANDARD.encode(raw_secret.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(raw_secret.as_bytes());
        let pct = utf8_percent_encode(raw_secret, NON_ALPHANUMERIC).to_string();
        let hex_lo = hex::encode(raw_secret.as_bytes());
        let hex_hi = hex::encode_upper(raw_secret.as_bytes());
        let json_val = serde_json::to_string(raw_secret).unwrap();
        let json_inner = &json_val[1..json_val.len() - 1];

        let payload = format!(
            "hello world! raw={raw_secret} b64={b64} url64={b64_url} pct={pct} json={json_inner} hexlo={hex_lo} hexhi={hex_hi} safe=ok"
        );
        let (scrubbed, report) = engine.scrub_text(&payload);

        assert!(!scrubbed.contains(raw_secret));
        assert!(!scrubbed.contains(&b64));
        assert!(!scrubbed.contains(&b64_url));
        assert!(!scrubbed.contains(&pct));
        assert!(!scrubbed.contains(json_inner));
        assert!(!scrubbed.contains(&hex_lo));
        assert!(!scrubbed.contains(&hex_hi));
        assert!(scrubbed.contains("hello world!"));
        assert!(scrubbed.contains("safe=ok"));
        assert_eq!(report.total_redactions, 7);
        assert_eq!(report.handles.get("openai_prod"), Some(&7));

        // scan_outbound catches forbidden secrets and respects allowed_handles exclusion
        let mut allowed = HashSet::new();
        assert_eq!(
            engine
                .scan_outbound(payload.as_bytes(), &allowed)
                .total_redactions,
            7
        );
        allowed.insert("openai_prod".to_string());
        assert_eq!(
            engine
                .scan_outbound(payload.as_bytes(), &allowed)
                .total_redactions,
            0
        );
    }
}
