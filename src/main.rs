//! PeopleTools HashWithSalt multi-hash cracker.
//!
//! Validated recipe (PeopleTools 8.54, PSOPRDEFN.OPERPSWD / OPERPSWDSALT):
//!
//!   input  = UTF16LE(salt_b64_ascii) || UTF16LE(password)
//!   digest = SHA1(input)
//!   stored = "{1}" || Base64(digest)
//!
//! Multi-hash: `--hashes FILE` where each non-blank, non-comment line is
//!   "<hash>:<salt>"
//! The "{1}" prefix on the hash is optional.
//!
//! Resumable: a TSV state file records the current (wordlist_index,
//! wordlist_byte_offset) and every cracked target keyed by its original
//! "hash:salt" content, so line-number shifts in the input file do not
//! invalidate past cracks.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Parser;
use rayon::prelude::*;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PREFIX: &str = "{1}";
const DEFAULT_CHUNK_SIZE: usize = 65_536;
const DEFAULT_PROGRESS_INTERVAL: u64 = 2;

#[derive(Parser, Debug)]
#[command(name = "ptcracker", version, about = "PeopleTools HashWithSalt multi-hash cracker")]
struct Args {
    /// Hash file: one "hash:salt" per line. {1} on hash optional. '#' comments.
    #[arg(long, short = 'H')]
    hashes: Option<PathBuf>,

    /// Single hash (use with --salt; for --verify mode).
    #[arg(long)]
    hash: Option<String>,

    /// Salt for --hash.
    #[arg(long)]
    salt: Option<String>,

    /// Wordlist path(s). May be repeated. '-' means stdin.
    #[arg(long = "wordlist", short = 'w')]
    wordlists: Vec<String>,

    /// Verify a known password against --hash/--salt and exit
    /// (0 = match, 1 = no match).
    #[arg(long)]
    verify: Option<String>,

    /// State file for resumable cracking.
    /// Default: <hashes>.ptcracker.state
    #[arg(long)]
    state_file: Option<PathBuf>,

    /// Ignore any existing state file and start fresh.
    #[arg(long)]
    no_resume: bool,

    /// Lines per parallel batch.
    #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
    chunk_size: usize,

    /// Progress interval in seconds.
    #[arg(long, default_value_t = DEFAULT_PROGRESS_INTERVAL)]
    progress_interval: u64,

    /// Quiet mode.
    #[arg(long, short = 'q')]
    quiet: bool,
}

// ---------------------------------------------------------------------------
// Target
// ---------------------------------------------------------------------------

struct Target {
    line_number: usize,
    original_line: String,
    salt_utf16le: Vec<u8>,
    digest: [u8; 20],
    cracked: AtomicBool,
}

impl Target {
    fn from_line(trimmed: &str, line_number: usize) -> Result<Self> {
        let (hash, salt) = trimmed
            .split_once(':')
            .ok_or_else(|| anyhow!("expected 'hash:salt'"))?;
        let b64 = hash.strip_prefix(PREFIX).unwrap_or(hash);
        let digest_bytes = STANDARD
            .decode(b64)
            .with_context(|| format!("invalid Base64 digest: {b64}"))?;
        if digest_bytes.len() != 20 {
            return Err(anyhow!(
                "expected 20-byte SHA-1 digest, got {} bytes",
                digest_bytes.len()
            ));
        }
        let mut digest = [0u8; 20];
        digest.copy_from_slice(&digest_bytes);

        let mut salt_utf16le = Vec::with_capacity(salt.len() * 2);
        for u in salt.encode_utf16() {
            salt_utf16le.push((u & 0xff) as u8);
            salt_utf16le.push((u >> 8) as u8);
        }

        Ok(Self {
            line_number,
            original_line: trimmed.to_string(),
            salt_utf16le,
            digest,
            cracked: AtomicBool::new(false),
        })
    }

    #[inline(always)]
    fn check_into(&self, pw_utf16le: &[u8], buf: &mut Vec<u8>) -> bool {
        buf.clear();
        buf.extend_from_slice(&self.salt_utf16le);
        buf.extend_from_slice(pw_utf16le);
        let d = Sha1::digest(buf.as_slice());
        &d[..] == &self.digest[..]
    }
}

// ---------------------------------------------------------------------------
// State file
// ---------------------------------------------------------------------------

struct State {
    hash_file: PathBuf,
    wordlist_idx: usize,
    wordlist_offset: u64,
    /// key = original_line (trimmed "hash:salt"), value = password bytes
    cracked: HashMap<String, Vec<u8>>,
}

impl State {
    fn new(hash_file: PathBuf) -> Self {
        Self {
            hash_file,
            wordlist_idx: 0,
            wordlist_offset: 0,
            cracked: HashMap::new(),
        }
    }

    fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("reading state file {}", path.display()))?;
        let mut st = Self::new(PathBuf::new());
        for (i, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "hash_file" => st.hash_file = PathBuf::from(v),
                    "wordlist_idx" => st.wordlist_idx = v
                        .parse()
                        .with_context(|| format!("state line {}: bad wordlist_idx", i + 1))?,
                    "wordlist_offset" => st.wordlist_offset = v
                        .parse()
                        .with_context(|| format!("state line {}: bad wordlist_offset", i + 1))?,
                    _ => {}
                }
            } else if let Some(rest) = line.strip_prefix("cracked\t") {
                let mut parts = rest.splitn(2, '\t');
                let key = parts
                    .next()
                    .ok_or_else(|| anyhow!("state line {}: missing key", i + 1))?
                    .to_string();
                let hex = parts
                    .next()
                    .ok_or_else(|| anyhow!("state line {}: missing password hex", i + 1))?;
                let pw = hex_decode(hex)
                    .with_context(|| format!("state line {}: bad hex", i + 1))?;
                st.cracked.insert(key, pw);
            }
        }
        Ok(Some(st))
    }

    fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("state.tmp");
        let mut f = File::create(&tmp)
            .with_context(|| format!("creating temp state {}", tmp.display()))?;
        writeln!(f, "# ptcracker state v1")?;
        writeln!(f, "hash_file={}", self.hash_file.display())?;
        writeln!(f, "wordlist_idx={}", self.wordlist_idx)?;
        writeln!(f, "wordlist_offset={}", self.wordlist_offset)?;
        for (key, pw) in &self.cracked {
            // Keys contain ':' and Base64 chars only; tabs/newlines cannot
            // appear, so TSV is unambiguous.
            write!(f, "cracked\t{}\t", key)?;
            for b in pw {
                write!(f, "{:02x}", b)?;
            }
            writeln!(f)?;
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
        Ok(())
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(anyhow!("odd-length hex"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(
            u8::from_str_radix(&s[i..i + 2], 16)
                .with_context(|| format!("bad hex '{}'", &s[i..i + 2]))?,
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn pw_to_utf16le(pw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pw.len() * 2);
    for &b in pw {
        out.push(b);
        out.push(0);
    }
    out
}

fn default_state_path(hashes: &Path) -> PathBuf {
    let name = hashes
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "hashes".into());
    hashes.with_file_name(format!("{name}.ptcracker.state"))
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    let args = Args::parse();

    // ---------- verify mode ----------
    if let Some(pw) = &args.verify {
        let hash = args.hash.as_deref().ok_or_else(|| anyhow!("--verify requires --hash"))?;
        let salt = args.salt.as_deref().ok_or_else(|| anyhow!("--verify requires --salt"))?;
        let target = Target::from_line(&format!("{hash}:{salt}"), 1)?;
        let pw_u16 = pw_to_utf16le(pw.as_bytes());
        let mut buf = Vec::with_capacity(256);
        if target.check_into(&pw_u16, &mut buf) {
            println!("[+] VERIFIED: {pw:?} matches the target hash");
            return Ok(());
        }
        eprintln!("[-] {pw:?} does NOT match the target hash");
        std::process::exit(1);
    }

    // ---------- crack mode ----------
    let hashes_path = args
        .hashes
        .as_ref()
        .ok_or_else(|| anyhow!("provide --hashes FILE (multi-hash) or --verify (single test)"))?;
    if args.wordlists.is_empty() {
        return Err(anyhow!("provide at least one --wordlist"));
    }

    let hash_content = fs::read_to_string(hashes_path)
        .with_context(|| format!("reading hashes file {}", hashes_path.display()))?;

    // Build targets.
    let mut targets: Vec<Arc<Target>> = Vec::new();
    let mut line_number = 0usize;
    let mut skipped = 0usize;
    for raw in hash_content.lines() {
        line_number += 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match Target::from_line(trimmed, line_number) {
            Ok(t) => targets.push(Arc::new(t)),
            Err(e) => {
                eprintln!("[!] skipping line {line_number}: {e}");
                skipped += 1;
            }
        }
    }
    if targets.is_empty() {
        return Err(anyhow!("no valid hashes in {}", hashes_path.display()));
    }
    if !args.quiet {
        eprintln!(
            "[*] loaded {} target hash(es) from {} (skipped {} invalid line(s))",
            targets.len(),
            hashes_path.display(),
            skipped
        );
    }

    // ---------- state path + load ----------
    let state_path: Option<PathBuf> = if args.no_resume {
        None
    } else {
        Some(
            args.state_file
                .clone()
                .unwrap_or_else(|| default_state_path(hashes_path)),
        )
    };

    let mut state = match state_path.as_deref() {
        Some(sp) if !args.no_resume => match State::load(sp)? {
            Some(mut s) => {
                s.hash_file = hashes_path.clone();
                // Drop cracked entries that don't match any current target
                // (handles edited hash files with shifted line numbers).
                let valid: HashSet<&str> =
                    targets.iter().map(|t| t.original_line.as_str()).collect();
                s.cracked.retain(|k, _| valid.contains(k.as_str()));
                if !args.quiet {
                    eprintln!(
                        "[*] resuming: wordlist_idx={}, offset={}, {} cracked retained",
                        s.wordlist_idx,
                        s.wordlist_offset,
                        s.cracked.len()
                    );
                }
                s
            }
            None => State::new(hashes_path.clone()),
        },
        _ => State::new(hashes_path.clone()),
    };
    state.hash_file = hashes_path.clone();

    // Mark already-cracked targets.
    let mut already_cracked = 0usize;
    for t in &targets {
        if state.cracked.contains_key(&t.original_line) {
            t.cracked.store(true, Ordering::Relaxed);
            already_cracked += 1;
        }
    }
    if already_cracked > 0 && !args.quiet {
        eprintln!("[*] {already_cracked} target(s) already cracked (from state)");
    }

    let remaining = Arc::new(AtomicUsize::new(targets.len() - already_cracked));
    let cracked_map: Arc<Mutex<HashMap<String, Vec<u8>>>> =
        Arc::new(Mutex::new(state.cracked.clone()));

    let total_targets = targets.len();
    let resume_idx = state.wordlist_idx;
    let resume_offset = state.wordlist_offset;
    let has_state = state_path.is_some();

    // ---------- progress ----------
    let total_candidates = Arc::new(AtomicU64::new(0));
    let stop_progress = Arc::new(AtomicBool::new(false));
    let start_time = Instant::now();

    let progress = if !args.quiet {
        let total = Arc::clone(&total_candidates);
        let stop = Arc::clone(&stop_progress);
        let rem = Arc::clone(&remaining);
        let interval = Duration::from_secs(args.progress_interval.max(1));
        Some(thread::spawn(move || {
            let mut last = 0u64;
            loop {
                thread::sleep(interval);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let now = total.load(Ordering::Relaxed);
                let cracked = total_targets - rem.load(Ordering::Relaxed);
                let elapsed = start_time.elapsed().as_secs_f64();
                let rate = if elapsed > 0.0 { now as f64 / elapsed } else { 0.0 };
                eprintln!(
                    "[*] candidates={now:>12} (+{delta:>9}) cracked={cracked:>4}/{total_targets} {rate:>10.0}/s {elapsed:>6.1}s",
                    delta = now - last,
                    total_targets = total_targets,
                );
                last = now;
            }
        }))
    } else {
        None
    };

    // ---------- wordlist processing ----------
    let mut current_wl_idx = resume_idx;
    let mut current_offset = resume_offset;

    'outer: for (wl_idx, wl_path) in args.wordlists.iter().enumerate() {
        if remaining.load(Ordering::Relaxed) == 0 {
            break;
        }
        if wl_idx < resume_idx {
            continue;
        }
        let start_offset = if wl_idx == resume_idx { resume_offset } else { 0 };

        if !args.quiet {
            if start_offset > 0 {
                eprintln!("[*] reading {wl_path} from byte {start_offset}");
            } else {
                eprintln!("[*] reading {wl_path}");
            }
        }

        let file = File::open(wl_path)
            .with_context(|| format!("opening wordlist {wl_path}"))?;
        let mut reader = BufReader::with_capacity(1 << 20, file);
        if start_offset > 0 {
            reader.seek(SeekFrom::Start(start_offset))?;
        }

        let mut bytes_consumed = start_offset;
        let mut raw: Vec<u8> = Vec::with_capacity(256);

        loop {
            if remaining.load(Ordering::Relaxed) == 0 {
                break;
            }

            // ---- read one chunk ----
            let mut chunk: Vec<Vec<u8>> = Vec::with_capacity(args.chunk_size);
            loop {
                raw.clear();
                let n = reader.read_until(b'\n', &mut raw)?;
                if n == 0 {
                    break;
                }
                bytes_consumed += n as u64;
                while matches!(raw.last(), Some(b'\n') | Some(b'\r')) {
                    raw.pop();
                }
                if !raw.is_empty() {
                    chunk.push(raw.clone());
                }
                if chunk.len() >= args.chunk_size {
                    break;
                }
            }
            if chunk.is_empty() {
                break;
            }
            let n_candidates = chunk.len();

            // ---- parallel search ----
            chunk.par_iter().for_each_init(
                || (Vec::<u8>::with_capacity(256), Vec::<u8>::with_capacity(512)),
                |(pw_u16, combined), pw| {
                    if remaining.load(Ordering::Relaxed) == 0 {
                        return;
                    }
                    pw_u16.clear();
                    for &b in pw.iter() {
                        pw_u16.push(b);
                        pw_u16.push(0);
                    }
                    for t in &targets {
                        if t.cracked.load(Ordering::Relaxed) {
                            continue;
                        }
                        if t.check_into(pw_u16.as_slice(), combined) {
                            if !t.cracked.swap(true, Ordering::AcqRel) {
                                cracked_map
                                    .lock()
                                    .unwrap()
                                    .insert(t.original_line.clone(), pw.clone());
                                remaining.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                    }
                },
            );

            total_candidates.fetch_add(n_candidates as u64, Ordering::Relaxed);
            current_wl_idx = wl_idx;
            current_offset = bytes_consumed;

            // ---- save state ----
            if let Some(sp) = state_path.as_deref() {
                state.wordlist_idx = current_wl_idx;
                state.wordlist_offset = current_offset;
                {
                    let cm = cracked_map.lock().unwrap();
                    state.cracked = cm.clone();
                }
                if let Err(e) = state.save(sp) {
                    eprintln!("[!] failed to save state: {e}");
                }
            }

            if remaining.load(Ordering::Relaxed) == 0 {
                break 'outer;
            }
        }
    }

    stop_progress.store(true, Ordering::Relaxed);
    if let Some(h) = progress {
        let _ = h.join();
    }

    // ---------- report ----------
    let elapsed = start_time.elapsed().as_secs_f64();
    let n = total_candidates.load(Ordering::Relaxed);
    let rate = if elapsed > 0.0 { n as f64 / elapsed } else { 0.0 };
    let final_rem = remaining.load(Ordering::Relaxed);
    let cracked_count = total_targets - final_rem;

    if !args.quiet {
        eprintln!();
        eprintln!(
            "[+] done: cracked {cracked_count}/{total_targets}, tried ~{n} candidates in {elapsed:.2}s ({rate:.0}/s)"
        );
        if !has_state {
            eprintln!("[i] --no-resume: state not saved");
        }
    }

    // Cracked lines to stdout: "<line_number>\t<password_lossy>"
    let cm = cracked_map.lock().unwrap();
    for t in &targets {
        if let Some(pw) = cm.get(&t.original_line) {
            println!("{}\t{}", t.line_number, String::from_utf8_lossy(pw));
        }
    }

    if cracked_count == 0 {
        std::process::exit(1);
    }
    Ok(())
}
