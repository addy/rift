//! Receiving side.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use indicatif::{HumanBytes, ProgressBar};
use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, RecvStream},
};
use tokio::{
    task::{JoinSet, block_in_place, spawn_blocking},
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

use crate::{
    PROTOCOL,
    code::Pairing,
    crypto::{AuthFailed, Initiator, SERVER_HELLO_LEN},
    fsutil,
    net::{self, NetOptions},
    proto::{
        Done, FileEntry, FileHeader, Finished, Go, MAX_MESSAGE, Manifest, Reply, ResumeClaim, Verdict,
        segment_count, segment_range,
    },
    record::{CONTROL_STREAM, RecordReader, RecordWriter},
    ui::{Summary, Ui},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// Accept without asking.
    Yes,
    /// Show what is offered and ask on the terminal.
    Ask,
}

pub struct ReceiveOptions {
    /// Short code or ticket from the sender.
    pub code: String,
    /// Directory to write into.
    pub out: PathBuf,
    pub confirm: Confirm,
    /// Replace existing files that differ from what is being sent.
    pub overwrite: bool,
    /// Known addresses of the sender (required with `net.offline`).
    pub peer_addrs: Vec<SocketAddr>,
    pub net: NetOptions,
    /// How long to keep looking for the sender.
    pub connect_timeout: Duration,
    pub quiet: bool,
}

pub async fn receive(opts: ReceiveOptions) -> Result<Summary> {
    let ui = Ui { quiet: opts.quiet };
    let pairing = Pairing::parse(&opts.code)?;
    if opts.net.offline && opts.peer_addrs.is_empty() {
        bail!("offline mode needs the sender's address: pass --peer-addr IP:PORT");
    }
    fs::create_dir_all(&opts.out).with_context(|| format!("cannot create {}", opts.out.display()))?;
    let out = fs::canonicalize(&opts.out)?;

    let endpoint = net::bind(None, &opts.net).await?;
    let result = async {
        let conn = if !opts.net.offline && opts.peer_addrs.is_empty() {
            tokio::select! {
                res = connect(&endpoint, &pairing, &opts, ui) => res?,
                (url, reason) = net::wait_auth_denied(&endpoint) => {
                    return Err(net::auth_denied_error(&url, &reason, opts.net.relay.has_auth_token()));
                }
            }
        } else {
            connect(&endpoint, &pairing, &opts, ui).await?
        };
        let result = session(&endpoint, &conn, pairing, &opts, &out, ui).await;
        match &result {
            Ok(_) => {
                // Let the sender close first so our final message is not cut off.
                let _ = timeout(Duration::from_secs(5), conn.closed()).await;
            }
            Err(_) => conn.close(1u32.into(), b"receive failed"),
        }
        result
    }
    .await;
    endpoint.close().await;
    result
}

async fn connect(
    endpoint: &Endpoint,
    pairing: &Pairing,
    opts: &ReceiveOptions,
    ui: Ui,
) -> Result<Connection> {
    let mut addr = EndpointAddr::new(net::endpoint_id(&pairing.endpoint_secret));
    for a in &opts.peer_addrs {
        addr = addr.with_ip_addr(*a);
    }
    let deadline = Instant::now() + opts.connect_timeout;
    let mut announced = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match timeout(left, endpoint.connect(addr.clone(), PROTOCOL)).await {
            Ok(Ok(conn)) => return Ok(conn),
            Ok(Err(e)) if Instant::now() + Duration::from_secs(1) < deadline => {
                // Usually: the sender has not started or published its address yet.
                if !announced {
                    ui.say("Looking for the sender...");
                    announced = true;
                }
                let _ = e;
                sleep(Duration::from_secs(1)).await;
            }
            Ok(Err(e)) => return Err(anyhow!(e).context("could not reach the sender")),
            Err(_) => {
                bail!("could not reach the sender in time - is it still running, and is the code right?")
            }
        }
    }
}

async fn session(
    endpoint: &Endpoint,
    conn: &Connection,
    pairing: Pairing,
    opts: &ReceiveOptions,
    out: &Path,
    ui: Ui,
) -> Result<Summary> {
    // --- Pairing handshake -------------------------------------------------
    let (mut send, mut recv) = conn.open_bi().await.context("connection lost")?;
    let binding = net::binding(conn, endpoint.id(), conn.remote_id())?;
    let initiator = Initiator::start(&pairing.password, binding)?;
    drop(pairing);
    send.write_all(initiator.client_hello()).await?;
    let mut server_hello = vec![0u8; SERVER_HELLO_LEN];
    timeout(Duration::from_secs(30), recv.read_exact(&mut server_hello))
        .await
        .map_err(|_| anyhow!("the sender did not answer the pairing handshake"))?
        .map_err(|_| {
            anyhow!("the sender refused the connection - the code may already have been used or cancelled")
        })?;
    let (keys, finish) = initiator.finish(&server_hello).map_err(|e| {
        if e.downcast_ref::<AuthFailed>().is_some() {
            anyhow!(
                "pairing failed: the code does not match the sender's. Check for a typo; if the code \
                 is right, someone may be interfering with the connection."
            )
        } else {
            e
        }
    })?;
    send.write_all(&finish).await?;

    let mut tx = RecordWriter::new(send, &keys.receiver_to_sender, CONTROL_STREAM);
    let mut rx = RecordReader::new(recv, &keys.sender_to_receiver, CONTROL_STREAM);

    // --- Offer ---------------------------------------------------------------
    let manifest: Manifest = rx.recv_message(MAX_MESSAGE).await.context("the sender disconnected")?;
    fsutil::validate_manifest(&manifest).context("the sender offered an invalid file list")?;
    let total = manifest.total_size().expect("validated");
    let manifest = Arc::new(manifest);

    describe_offer(&manifest, total, ui);
    if opts.confirm == Confirm::Ask && !ask_yes_no(&format!("Save into {}? [y/N] ", out.display())).await? {
        tx.send_message(&Reply::Decline).await?;
        bail!("declined");
    }

    // --- Resume negotiation --------------------------------------------------
    let plans = {
        let (manifest, out, overwrite) = (manifest.clone(), out.to_path_buf(), opts.overwrite);
        spawn_blocking(move || plan(&manifest, &out, overwrite)).await?
    };
    let plans = match plans {
        Ok(plans) => plans,
        Err(e) => {
            tx.send_message(&Reply::Decline).await?;
            return Err(e);
        }
    };
    let claims: Vec<ResumeClaim> = plans.iter().filter_map(|p| p.claim.clone()).collect();
    tx.send_message(&Reply::Accept { claims: claims.clone() }).await?;
    let verdict: Verdict = rx.recv_message(MAX_MESSAGE).await.context("the sender disconnected")?;
    if verdict.accepted.len() != claims.len()
        || verdict.accepted.iter().zip(&claims).any(|(bits, claim)| bits.len() != claim.segments.len())
    {
        bail!("the sender answered the resume request incorrectly");
    }

    // kept[i][s]: segment s of file i is already on disk and verified.
    let n = manifest.files.len();
    let mut kept: Vec<Vec<bool>> =
        manifest.files.iter().map(|f| vec![false; segment_count(f.size) as usize]).collect();
    let mut conflicts = Vec::new();
    for (claim, bits) in claims.iter().zip(&verdict.accepted) {
        let i = claim.index as usize;
        let identical = bits.len() == kept[i].len() && bits.iter().all(|b| *b);
        match plans[i].existing {
            // A finished file is either identical (skip it) or a conflict.
            Existing::Final if identical => kept[i].fill(true),
            Existing::Final if opts.overwrite => {}
            Existing::Final => conflicts.push(manifest.files[i].path.join("/")),
            Existing::Part => kept[i][..bits.len()].copy_from_slice(bits),
            Existing::Nothing => unreachable!("claims are only made for existing data"),
        }
    }
    if !conflicts.is_empty() {
        tx.send_message(&Go::Abort).await?;
        bail!(
            "these files already exist here with different contents (use --overwrite to replace them): {}",
            preview(&conflicts)
        );
    }
    let already: u64 = manifest
        .files
        .iter()
        .zip(&kept)
        .flat_map(|(f, bits)| {
            bits.iter().enumerate().filter(|(_, k)| **k).map(|(s, _)| segment_range(f.size, s as u32).1)
        })
        .sum();

    // --- Prepare the disk ----------------------------------------------------
    let pending = {
        let (manifest, out) = (manifest.clone(), out.to_path_buf());
        let finals: Vec<bool> = plans.iter().map(|p| p.existing == Existing::Final).collect();
        let replace_ok: Vec<bool> = plans.iter().map(|p| p.replace_ok || opts.overwrite).collect();
        spawn_blocking(move || -> Result<Pending> {
            for dir in &manifest.dirs {
                fsutil::prepare_dest(&out, dir, true)?;
            }
            let mut pending = Pending::default();
            for (i, file) in manifest.files.iter().enumerate() {
                let dest = fsutil::prepare_dest(&out, &file.path, false)?;
                let missing: Vec<u32> = (0..kept[i].len() as u32).filter(|s| !kept[i][*s as usize]).collect();
                let job = Job {
                    entry: file.clone(),
                    part: fsutil::part_path(&dest),
                    dest,
                    replace_ok: replace_ok[i],
                    remaining: missing.len(),
                };
                if missing.is_empty() {
                    if !finals[i] {
                        // A complete partial file left by an interrupted run.
                        finalize(&job)?;
                    }
                    continue;
                }
                if missing.len() == kept[i].len() && fsutil::regular_len(&job.part)?.is_some() {
                    // Nothing in the old partial file is usable.
                    fs::remove_file(&job.part)?;
                }
                pending.segments.extend(missing.into_iter().map(|s| (i as u32, s)));
                pending.files.insert(i as u32, job);
            }
            Ok(pending)
        })
        .await??
    };
    let expected = pending.segments.len();
    if already > 0 {
        ui.say(format!("Resuming: {} is already here", HumanBytes(already)));
    }
    tx.send_message(&Go::Start).await?;

    // --- Receive files -------------------------------------------------------
    let began = Instant::now();
    let progress = ui.progress(total, already);
    let shared = Arc::new(Shared {
        key: keys.sender_to_receiver.clone(),
        pending: Mutex::new(pending),
        seen_streams: Mutex::new(HashSet::new()),
        progress: progress.clone(),
    });
    let mut tasks: JoinSet<Result<()>> = JoinSet::new();
    let mut left = expected;
    let received = async {
        while left > 0 {
            tokio::select! {
                stream = conn.accept_uni() => {
                    let stream = stream.context("the connection was lost before the transfer finished")?;
                    tasks.spawn(receive_segment(shared.clone(), stream));
                    progress.set_message(net::path_kind(conn));
                }
                Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                    done??;
                    left -= 1;
                }
            }
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = received {
        progress.abandon();
        ui.say("Partial files were kept; run receive again in the same folder to resume.");
        return Err(e);
    }

    let _: Done = rx.recv_message(64).await.context("the sender disconnected")?;
    tx.send_message(&Finished).await?;
    tx.get_mut().finish().ok();
    let path = net::path_kind(conn);
    progress.finish_and_clear();

    Ok(Summary {
        files: n,
        total_bytes: total,
        transferred_bytes: total - already,
        elapsed: began.elapsed(),
        path,
    })
}

fn describe_offer(manifest: &Manifest, total: u64, ui: Ui) {
    let names: Vec<String> = manifest.files.iter().map(|f| display_name(&f.path)).collect();
    let folders = match manifest.dirs.len() {
        0 => String::new(),
        1 => " in 1 folder".to_string(),
        n => format!(" in {n} folders"),
    };
    ui.say(format!(
        "Incoming: {} file{}{folders}, {} total",
        names.len(),
        if names.len() == 1 { "" } else { "s" },
        HumanBytes(total),
    ));
    for name in names.iter().take(8) {
        ui.say(format!("  {name}"));
    }
    if names.len() > 8 {
        ui.say(format!("  ... and {} more", names.len() - 8));
    }
}

/// Path for showing to a human. Control characters are already rejected by
/// manifest validation; this also neutralises Unicode direction overrides,
/// which could otherwise make `evil\u{202e}fdp.exe` read as `evilexe.pdf`.
fn display_name(path: &[String]) -> String {
    path.join("/")
        .chars()
        .map(|c| match c {
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                '\u{fffd}'
            }
            c => c,
        })
        .collect()
}

fn preview(names: &[String]) -> String {
    let mut s = names.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > 5 {
        s.push_str(&format!(" and {} more", names.len() - 5));
    }
    s
}

async fn ask_yes_no(question: &str) -> Result<bool> {
    let question = question.to_owned();
    spawn_blocking(move || {
        eprint!("{question}");
        io::stderr().flush().ok();
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
    })
    .await?
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Existing {
    Nothing,
    /// A `.rift-part` file from an interrupted transfer.
    Part,
    /// A finished file with the same name and size.
    Final,
}

struct FilePlan {
    existing: Existing,
    claim: Option<ResumeClaim>,
    /// The existing destination is known to be identical (both empty).
    replace_ok: bool,
}

/// Looks at what is already on disk and decides, per file, which segments to
/// offer the sender for verification. Fails on conflicts that need `--overwrite`.
fn plan(manifest: &Manifest, out: &Path, overwrite: bool) -> Result<Vec<FilePlan>> {
    let mut plans = Vec::with_capacity(manifest.files.len());
    let mut conflicts = Vec::new();
    for (i, file) in manifest.files.iter().enumerate() {
        ensure_real_ancestors(out, &file.path)?;
        let dest = fsutil::dest_path(out, &file.path);
        let part = fsutil::part_path(&dest);
        let claim = |path: &Path, segments: u32| -> Result<Option<ResumeClaim>> {
            let segments = fsutil::hash_segments(path, file.size, segments)?;
            Ok(Some(ResumeClaim { index: i as u32, segments }))
        };
        let mut plan = FilePlan { existing: Existing::Nothing, claim: None, replace_ok: false };
        match (fsutil::regular_len(&dest)?, fsutil::regular_len(&part)?) {
            (Some(0), _) if file.size == 0 => plan.replace_ok = true,
            (Some(len), _) if len == file.size => {
                plan.existing = Existing::Final;
                plan.claim = claim(&dest, segment_count(file.size))?;
            }
            (Some(_), _) if !overwrite => conflicts.push(file.path.join("/")),
            (_, Some(len)) if file.size > 0 && fsutil::whole_segments(file.size, len) > 0 => {
                // After a crash the partial file can contain holes or garbage;
                // that is fine, such segments simply fail the sender's check.
                plan.existing = Existing::Part;
                plan.claim = claim(&part, fsutil::whole_segments(file.size, len))?;
            }
            _ => {}
        }
        plans.push(plan);
    }
    if !conflicts.is_empty() {
        bail!(
            "these files already exist here with a different size (use --overwrite to replace them): {}",
            preview(&conflicts)
        );
    }
    Ok(plans)
}

/// Before reading anything for the resume check, make sure no existing parent
/// of the destination is a symlink, so the sender cannot make us hash (and
/// thereby confirm the contents of) files outside the output directory.
fn ensure_real_ancestors(out: &Path, path: &[String]) -> Result<()> {
    let mut cur = out.to_path_buf();
    for comp in &path[..path.len() - 1] {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => bail!("{} exists and is not a directory", cur.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e).with_context(|| format!("cannot access {}", cur.display())),
        }
    }
    Ok(())
}

/// A file that still has segments outstanding.
struct Job {
    entry: FileEntry,
    dest: PathBuf,
    part: PathBuf,
    replace_ok: bool,
    /// Segments not yet completely written.
    remaining: usize,
}

#[derive(Default)]
struct Pending {
    files: HashMap<u32, Job>,
    /// (file index, segment) pairs still to arrive. An entry is removed when
    /// its stream shows up, so each segment is accepted at most once.
    segments: HashSet<(u32, u32)>,
}

struct Shared {
    key: Zeroizing<[u8; 32]>,
    pending: Mutex<Pending>,
    seen_streams: Mutex<HashSet<u32>>,
    progress: ProgressBar,
}

async fn receive_segment(shared: Arc<Shared>, mut stream: RecvStream) -> Result<()> {
    let mut no = [0u8; 4];
    stream.read_exact(&mut no).await.map_err(|_| anyhow!("connection lost"))?;
    let stream_no = u32::from_be_bytes(no);
    // A repeated stream number would mean nonce reuse (or a replayed stream).
    if stream_no == CONTROL_STREAM || !shared.seen_streams.lock().unwrap().insert(stream_no) {
        bail!("the sender reused a stream number");
    }
    let mut reader = RecordReader::new(stream, &shared.key, stream_no);
    let header: FileHeader = reader.recv_message(64).await?;

    let (part, size, name) = {
        let mut pending = shared.pending.lock().unwrap();
        if !pending.segments.remove(&(header.index, header.segment)) {
            bail!("the sender sent data that was not expected (or sent it twice)");
        }
        let job = &pending.files[&header.index];
        (job.part.clone(), job.entry.size, job.entry.path.join("/"))
    };
    let (offset, len) = segment_range(size, header.segment);

    let mut file = block_in_place(|| open_part(&part, offset))
        .with_context(|| format!("cannot write {}", part.display()))?;
    let mut written = 0u64;
    loop {
        let (data, last) = reader.recv().await.with_context(|| format!("while receiving {name}"))?;
        written += data.len() as u64;
        if written > len {
            bail!("the sender sent more data than it announced");
        }
        block_in_place(|| file.write_all(data))
            .with_context(|| format!("cannot write {}", part.display()))?;
        shared.progress.inc(data.len() as u64);
        if last {
            break;
        }
    }
    if written != len {
        bail!("{name} ended early");
    }
    drop(file);

    let finished = {
        let mut pending = shared.pending.lock().unwrap();
        let job = pending.files.get_mut(&header.index).expect("file has outstanding segments");
        job.remaining -= 1;
        if job.remaining == 0 { pending.files.remove(&header.index) } else { None }
    };
    if let Some(job) = finished {
        block_in_place(|| finalize(&job)).with_context(|| format!("cannot finish {}", job.dest.display()))?;
    }
    Ok(())
}

fn open_part(part: &Path, offset: u64) -> Result<File> {
    // Refuses symlinks and other non-regular files at the partial-file path.
    fsutil::regular_len(part)?;
    // No truncation: other segments of the same file are written concurrently.
    let mut file = OpenOptions::new().write(true).create(true).truncate(false).open(part)?;
    file.seek(SeekFrom::Start(offset))?;
    Ok(file)
}

/// Applies metadata and moves the completed partial file into place.
fn finalize(job: &Job) -> Result<()> {
    let file = OpenOptions::new().write(true).open(&job.part)?;
    // A stale partial file from an older, larger version may be too long.
    file.set_len(job.entry.size)?;
    if let Some(secs) = job.entry.mtime {
        let _ = file.set_modified(UNIX_EPOCH + Duration::from_secs(secs));
    }
    #[cfg(unix)]
    if job.entry.executable {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        // Executable for whoever can already read it; never setuid/setgid.
        let _ = file.set_permissions(fs::Permissions::from_mode((mode | ((mode & 0o444) >> 2)) & 0o777));
    }
    drop(file);
    if !job.replace_ok && fsutil::regular_len(&job.dest)?.is_some() {
        bail!("a file appeared at the destination during the transfer");
    }
    fs::rename(&job.part, &job.dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_overrides_are_not_shown() {
        let shown = display_name(&["evil\u{202e}fdp.exe".to_string()]);
        assert!(!shown.contains('\u{202e}'));
        assert_eq!(display_name(&["a".to_string(), "b c.txt".to_string()]), "a/b c.txt");
    }
}
