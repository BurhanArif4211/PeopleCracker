//! PeopleTools HashWithSalt cracker.
//!
//! Validated recipe (PeopleTools 8.54, PSOPRDEFN.OPERPSWD / OPERPSWDSALT):
//!
//!   input  = UTF16LE( salt_b64_ascii ) || UTF16LE( password )
//!   digest = SHA1( input )
//!   stored = "{1}" || Base64( digest )
//!
//! The salt is *not* Base64-decoded before hashing. The Base64 ASCII
//! string itself is encoded as UTF-16LE. This was confirmed against the
//! known PTWEBSERVER/PTWEBSERVER test vector.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Parser;
use rayon::prelude::*;
use sha1::{Digest, Sha1};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PREFIX: &str = "{1}";
const DEFAULT_CHUNK_SIZE: usize = 65_536;
const DEFAULT_PROGRESS_INTERVAL: u64 = 2;

#[derive(Parser, Debug)]
#[command(
    name = "pt_salted_cracker",
    version,
    about = "PeopleTools HashWithSalt (SHA-1 + UTF-16LE) cracker"
)]
struct Args {
    /// Target hash including the {1} prefix, e.g. "{1}laveJy3CDqrrECMqJfAU4dF5T1A="
    #[arg(long)]
    hash: String,

    /// Salt as stored in OPERPSWDSALT, e.g. "s3s20fe4Emk+HNEYD0r53w=="
    #[arg(long)]
    salt: String,

    /// Wordlist path(s). Use "-" for stdin. May be repeated. Ignored if --verify is set.
    #[arg(long = "wordlist", short = 'w')]
    wordlists: Vec<String>,

    /// Verify a single known password against the target hash and exit (0 = match, 1 = no match)
    #[arg(long)]
    verify: Option<String>,

    /// Number of lines per parallel batch
    #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
    chunk_size: usize,

    /// Progress print interval (seconds)
    #[arg(long, default_value_t = DEFAULT_PROGRESS_INTERVAL)]
    progress_interval: u64,

    /// Silence non-result output
    #[arg(long, short = 'q')]
    quiet: bool,
}

struct Target {
    digest: [u8; 20],
    salt_utf16le: Vec<u8>,
}

impl Target {
    fn new(hash: &str, salt: &str) -> Result<Self> {
        let b64 = hash.strip_prefix(PREFIX).unwrap_or(hash);
        let digest_bytes = STANDARD
            .decode(b64)
            .with_context(|| format!("Invalid Base64 digest: {b64}"))?;
        if digest_bytes.len() != 20 {
            return Err(anyhow!(
                "Expected 20-byte SHA-1 digest, got {} bytes",
                digest_bytes.len()
            ));
        }
        let mut digest = [0u8; 20];
        digest.copy_from_slice(&digest_bytes);

        // The salt is hashed as the UTF-16LE expansion of the Base64 ASCII
        // string — NOT as the decoded salt bytes.
        let mut salt_utf16le = Vec::with_capacity(salt.len() * 2);
        for u in salt.encode_utf16() {
            salt_utf16le.push((u & 0xff) as u8);
            salt_utf16le.push((u >> 8) as u8);
        }

        Ok(Self {
            digest,
            salt_utf16le,
        })
    }

/// Test one candidate. `password_bytes` is the raw byte sequence as it
/// appeared in the wordlist. Each byte is treated as a Latin-1 code point
/// and expanded to a UTF-16LE code unit (b, 0x00). For ASCII this is
/// identical to `str::encode_utf16()`, so the validated PTWEBSERVER
/// vector still matches. For non-ASCII / non-UTF-8 bytes it lets the
/// cracker still try candidates instead of aborting the whole run.
#[inline(always)]
fn check(&self, password_bytes: &[u8], buf: &mut Vec<u8>) -> bool {
    buf.clear();
    buf.extend_from_slice(&self.salt_utf16le);
    buf.reserve(password_bytes.len() * 2);
    for &b in password_bytes {
        buf.push(b);
        buf.push(0);
    }
    let d = Sha1::digest(buf.as_slice());
    d.as_slice() == self.digest
}

}

fn main() -> Result<()> {
    let args = Args::parse();

    let target = Arc::new(Target::new(&args.hash, &args.salt)?);

    // ---- verify mode -----------------------------------------------------
    if let Some(pw) = &args.verify {
    let mut buf = Vec::with_capacity(256);
    if target.check(pw.as_bytes(), &mut buf) {
            println!("[+] VERIFIED: {pw:?} matches the target hash");
            return Ok(());
        } else {
            eprintln!("[-] {pw:?} does NOT match the target hash");
            std::process::exit(1);
        }
    }

    if args.wordlists.is_empty() {
        eprintln!("[-] No wordlist provided. Use --wordlist (or --verify).");
        std::process::exit(2);
    }

    // ---- banner ----------------------------------------------------------
    if !args.quiet {
        eprintln!("[*] PeopleTools HashWithSalt cracker");
        eprintln!("[*] Recipe : SHA1( UTF16LE(salt_b64_ascii) || UTF16LE(password) )");
        eprintln!("[*] Digest : {}", hex(&target.digest));
        eprintln!(
            "[*] Salt   : {} bytes (UTF-16LE of {}-char Base64 string)",
            target.salt_utf16le.len(),
            args.salt.len()
        );
        eprintln!("[*] Threads: {}", rayon::current_num_threads());
        eprintln!("[*] Chunk  : {} lines", args.chunk_size);
        eprintln!();
    }

    let found = Arc::new(AtomicBool::new(false));
    let cracked: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));    
    let total = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    // ---- progress thread -------------------------------------------------
    let progress = if !args.quiet {
        let total = Arc::clone(&total);
        let found = Arc::clone(&found);
        let interval = Duration::from_secs(args.progress_interval.max(1));
        Some(thread::spawn(move || {
            let mut last = 0u64;
            loop {
                thread::sleep(interval);
                let now = total.load(Ordering::Relaxed);
                let elapsed = start.elapsed().as_secs_f64();
                let rate = if elapsed > 0.0 {
                    now as f64 / elapsed
                } else {
                    0.0
                };
                eprintln!(
                    "[*] {:>12} tried (+{:>9}) | {:>10.0}/s | {:>6.1}s elapsed",
                    now,
                    now - last,
                    rate,
                    elapsed
                );
                last = now;
                if found.load(Ordering::Relaxed) {
                    break;
                }
            }
        }))
    } else {
        None
    };

    // ---- run wordlists ---------------------------------------------------
    for path in &args.wordlists {
        if found.load(Ordering::Relaxed) {
            break;
        }
        if !args.quiet {
            eprintln!("[*] Reading: {}", path);
        }
        process_wordlist(
            path,
            &target,
            args.chunk_size,
            &found,
            &cracked,
            &total,
            args.quiet,
        )?;
    }

    found.store(true, Ordering::Relaxed);
    if let Some(h) = progress {
        let _ = h.join();
    }

    let n = total.load(Ordering::Relaxed);
    let elapsed = start.elapsed().as_secs_f64();
    let rate = if elapsed > 0.0 { n as f64 / elapsed } else { 0.0 };

let found_pw: Option<Vec<u8>> = cracked.lock().unwrap().take();

if let Some(pw) = found_pw {
    if !args.quiet {
        eprintln!();
    }
    // Raw bytes on stdout so non-UTF-8 passwords survive intact for scripting.
    {
        use std::io::Write;
        let mut out = io::stdout().lock();
        out.write_all(&pw)?;
        out.write_all(b"\n")?;
    }
    if !args.quiet {
        eprintln!("[+] CRACKED: {}", String::from_utf8_lossy(&pw));
        eprintln!("[+] Tried ~{n} candidates in {elapsed:.2}s ({rate:.0}/s)");
    }
    Ok(())
} else {
    if !args.quiet {
        eprintln!();
        eprintln!(
            "[-] Exhausted wordlist(s). Tried ~{n} candidates in {elapsed:.2}s ({rate:.0}/s)"
        );
    }
    std::process::exit(1);
}


}

fn process_wordlist(
    path: &str,
    target: &Arc<Target>,
    chunk_size: usize,
    found: &Arc<AtomicBool>,
    cracked: &Arc<Mutex<Option<Vec<u8>>>>,
    total: &Arc<AtomicU64>,
    quiet: bool,
) -> Result<()> {
    let mut reader = open_source(path)?;
    let mut chunk: Vec<Vec<u8>> = Vec::with_capacity(chunk_size);
    let mut raw: Vec<u8> = Vec::with_capacity(256);

    loop {
        chunk.clear();
        // ---- fill one chunk ---------------------------------------------
        loop {
            raw.clear();
            let n = reader.read_until(b'\n', &mut raw)?;
            if n == 0 {
                break;
            }
            // Strip trailing CR / LF only; interior bytes are preserved.
            while matches!(raw.last(), Some(b'\n') | Some(b'\r')) {
                raw.pop();
            }
            if !raw.is_empty() {
                chunk.push(raw.clone());
            }
            if chunk.len() >= chunk_size {
                break;
            }
        }
        if chunk.is_empty() {
            break;
        }

        // ---- parallel search --------------------------------------------
        let hit = chunk
            .par_iter()
            .map_init(
                || Vec::<u8>::with_capacity(256),
                |buf, pw| {
                    if found.load(Ordering::Relaxed) {
                        return None;
                    }
                    if target.check(pw, buf) {
                        found.store(true, Ordering::Relaxed);
                        Some(pw.clone())
                    } else {
                        None
                    }
                },
            )
            .find_map_any(|x| x);

        total.fetch_add(chunk.len() as u64, Ordering::Relaxed);

        if let Some(pw) = hit {
            *cracked.lock().unwrap() = Some(pw);
            return Ok(());
        }

        if found.load(Ordering::Relaxed) {
            return Ok(());
        }
    }

    let _ = quiet;
    Ok(())
}

fn open_source(path: &str) -> Result<Box<dyn BufRead>> {
    if path == "-" {
        Ok(Box::new(BufReader::new(io::stdin())))
    } else {
        let f = File::open(path).with_context(|| format!("Opening wordlist: {path}"))?;
        // 1 MiB buffer is plenty for sequential file reads.
        Ok(Box::new(BufReader::with_capacity(1 << 20, f)))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
