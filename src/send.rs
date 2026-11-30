//! Sending side.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use indicatif::{HumanBytes, ProgressBar};
use iroh::{
    Endpoint, EndpointId, RelayUrl,
    endpoint::{Connection, Incoming, RecvStream, SendStream},
};
use tokio::{
    sync::{Semaphore, mpsc},
    task::{JoinSet, block_in_place, spawn_blocking},
    time::timeout,
};
use zeroize::Zeroizing;

use crate::{
    code::{Mode, Pairing},
    crypto::{CLIENT_FINISH_LEN, CLIENT_HELLO_LEN, Responder, SessionKeys},
    fsutil::{self, Scan},
    net::{self, NetOptions, RelayWait},
    proto::{
        Done, FileHeader, Finished, Go, MAX_MESSAGE, Reply, ResumeClaim, Verdict, segment_count,
        segment_range,
    },
    record::{CONTROL_STREAM, MAX_PLAINTEXT, RecordReader, RecordWriter},
    ui::{Summary, Ui},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// Handshakes processed at once; further connections are refused.
const MAX_PENDING_HANDSHAKES: usize = 8;
pub const DEFAULT_ATTEMPTS: u32 = 3;
/// Streams in flight at once. Each carries one file segment.
pub const DEFAULT_PARALLEL: usize = 8;

pub struct SendOptions {
    pub paths: Vec<PathBuf>,
    /// Use a 256-bit ticket instead of a short code.
    pub ticket: bool,
    /// Words in a short code.
    pub words: usize,
    /// Wrong guesses tolerated before a short code is burned.
    pub max_attempts: u32,
    /// Segments (streams) sent concurrently.
    pub parallel: usize,
    pub net: NetOptions,
    pub quiet: bool,
}

/// A bound endpoint with a pairing secret, waiting for the receiver.
pub struct Sender {
    endpoint: Endpoint,
    home_relay: Option<RelayUrl>,
    pairing: Pairing,
    scan: Scan,
    max_attempts: u32,
    parallel: usize,
    ui: Ui,
}

struct Paired {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    keys: SessionKeys,
}

enum Event {
    Paired(Box<Paired>),
    /// A guess was spent and it was wrong (or the peer went silent).
    Failed,
}

impl Sender {
    pub async fn bind(opts: SendOptions) -> Result<Self> {
        let ui = Ui { quiet: opts.quiet };
        let paths = opts.paths.clone();
        let scan = spawn_blocking(move || fsutil::scan(&paths)).await??;
        if scan.skipped > 0 {
            ui.say(format!("note: skipping {} symlink(s) or special file(s)", scan.skipped));
        }
        let pairing =
            if opts.ticket { Pairing::generate_ticket()? } else { Pairing::generate_code(opts.words)? };
        let endpoint = net::bind(Some(&pairing.endpoint_secret), &opts.net).await?;
        let home_relay = if !opts.net.offline {
            // Publishing our address needs a relay connection first.
            match net::wait_online(&endpoint, Duration::from_secs(10)).await {
                RelayWait::Connected(url) => Some(url),
                RelayWait::AuthDenied { url, reason } => {
                    endpoint.close().await;
                    return Err(net::auth_denied_error(&url, &reason, opts.net.relay.has_auth_token()));
                }
                RelayWait::TimedOut { last_error } => {
                    match last_error {
                        Some((url, err)) => ui.say(format!(
                            "warning: could not reach relay {url} yet ({err}); the receiver may not find this machine"
                        )),
                        None => ui.say(
                            "warning: could not reach a relay server yet; the receiver may not find this machine",
                        ),
                    }
                    None
                }
            }
        } else {
            None
        };
        let max_attempts = match pairing.mode {
            Mode::Code => opts.max_attempts.max(1),
            // A 256-bit secret cannot be guessed, so failures are only noise.
            Mode::Ticket => u32::MAX,
        };
        Ok(Self {
            endpoint,
            home_relay,
            pairing,
            scan,
            max_attempts,
            parallel: opts.parallel.clamp(1, 64),
            ui,
        })
    }

    /// The code or ticket to give to the receiver.
    pub fn code(&self) -> &str {
        &self.pairing.display
    }

    pub fn mode(&self) -> Mode {
        self.pairing.mode
    }

    /// The connected home relay, if online.
    pub fn home_relay(&self) -> Option<&RelayUrl> {
        self.home_relay.as_ref()
    }

    pub fn file_count(&self) -> usize {
        self.scan.manifest.files.len()
    }

    pub fn total_size(&self) -> u64 {
        self.scan.manifest.total_size().unwrap_or(u64::MAX)
    }

    /// Local UDP sockets, for `--peer-addr` on the receiving side.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Waits for the receiver, then transfers everything.
    pub async fn run(self) -> Result<Summary> {
        let Self { endpoint, home_relay: _, pairing, scan, max_attempts, parallel, ui } = self;
        let result = async {
            let paired = pair(&endpoint, &pairing, max_attempts, ui).await?;
            drop(pairing);
            let conn = paired.conn.clone();
            let result = transfer(paired, Arc::new(scan), parallel, ui).await;
            match &result {
                Ok(_) => conn.close(0u32.into(), b"done"),
                Err(_) => conn.close(1u32.into(), b"transfer failed"),
            }
            result
        }
        .await;
        endpoint.close().await;
        result
    }
}

/// Accepts connections until one proves knowledge of the pairing secret.
async fn pair(endpoint: &Endpoint, pairing: &Pairing, max_attempts: u32, ui: Ui) -> Result<Paired> {
    let password = Arc::new(pairing.password.clone());
    let spent = Arc::new(AtomicU32::new(0));
    let (tx, mut rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
    let mut tasks = JoinSet::new();
    let mut failed = 0u32;

    loop {
        tokio::select! {
            event = rx.recv() => match event.expect("sender half is alive") {
                Event::Paired(paired) => {
                    tasks.abort_all();
                    return Ok(*paired);
                }
                Event::Failed => {
                    failed += 1;
                    if failed >= max_attempts {
                        bail!(
                            "{failed} pairing attempt(s) used the wrong code, so this code has been \
                             cancelled. Run send again for a fresh one."
                        );
                    }
                    ui.say(format!(
                        "warning: someone connected with the wrong code ({} attempt(s) left)",
                        max_attempts - failed
                    ));
                }
            },
            incoming = endpoint.accept() => {
                let incoming = incoming.ok_or_else(|| anyhow!("the network endpoint shut down"))?;
                if tasks.len() >= MAX_PENDING_HANDSHAKES {
                    incoming.refuse();
                    continue;
                }
                tasks.spawn(handshake(
                    incoming,
                    endpoint.id(),
                    password.clone(),
                    spent.clone(),
                    max_attempts,
                    tx.clone(),
                ));
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

async fn handshake(
    incoming: Incoming,
    our_id: EndpointId,
    password: Arc<Zeroizing<Vec<u8>>>,
    spent: Arc<AtomicU32>,
    max_attempts: u32,
    tx: mpsc::Sender<Event>,
) {
    // Set once we have answered with anything that depends on the password.
    let guess_spent = AtomicBool::new(false);
    let attempt = async {
        let conn = incoming.accept()?.await?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let mut hello = vec![0u8; CLIENT_HELLO_LEN];
        recv.read_exact(&mut hello).await?;

        let binding = net::binding(&conn, conn.remote_id(), our_id)?;
        let (responder, reply) = Responder::respond(&hello, &password, &binding)?;

        // Our reply lets the peer test exactly one password guess. Never hand
        // out more of those than the limit, even across parallel connections.
        if spent.fetch_add(1, Ordering::SeqCst) >= max_attempts {
            conn.close(2u32.into(), b"no pairing attempts left");
            return Ok(None);
        }
        guess_spent.store(true, Ordering::SeqCst);
        send.write_all(&reply).await?;

        let mut finish = vec![0u8; CLIENT_FINISH_LEN];
        recv.read_exact(&mut finish).await?;
        match responder.finish(&finish) {
            Ok(keys) => Ok(Some(Paired { conn, send, recv, keys })),
            Err(e) => {
                conn.close(1u32.into(), b"pairing failed");
                Err(e)
            }
        }
    };
    let outcome: Result<Result<Option<Paired>>, _> = timeout(HANDSHAKE_TIMEOUT, attempt).await;
    let event = match outcome {
        Ok(Ok(Some(paired))) => Event::Paired(Box::new(paired)),
        _ if guess_spent.load(Ordering::SeqCst) => Event::Failed,
        // Port scans, wrong protocol versions, dropped connections: no guess
        // was spent, so nothing to count.
        _ => return,
    };
    let _ = tx.send(event).await;
}

async fn transfer(paired: Paired, scan: Arc<Scan>, parallel: usize, ui: Ui) -> Result<Summary> {
    let Paired { conn, send, recv, keys } = paired;
    let mut tx = RecordWriter::new(send, &keys.sender_to_receiver, CONTROL_STREAM);
    let mut rx = RecordReader::new(recv, &keys.receiver_to_sender, CONTROL_STREAM);
    let files = &scan.manifest.files;
    let total = scan.manifest.total_size().ok_or_else(|| anyhow!("total size overflows"))?;

    ui.say("Receiver connected and verified. Waiting for them to accept...");
    tx.send_message(&scan.manifest).await?;
    let reply: Reply = rx.recv_message(MAX_MESSAGE).await.context("the receiver disconnected")?;
    let claims = match reply {
        Reply::Accept { claims } => claims,
        Reply::Decline => bail!("the receiver declined the transfer"),
    };

    // Resume: check which already-received segments really match our files.
    let accepted = {
        let scan = scan.clone();
        let claims = claims.clone();
        spawn_blocking(move || check_claims(&scan, &claims)).await?
    };
    tx.send_message(&Verdict { accepted: accepted.clone() }).await?;
    match rx.recv_message::<Go>(64).await.context("the receiver disconnected")? {
        Go::Start => {}
        Go::Abort => bail!(
            "the receiver stopped: files with the same names but different contents already exist there"
        ),
    }

    // Everything the receiver does not verifiably have becomes one job per segment.
    let mut kept: HashMap<u32, &Vec<bool>> = HashMap::new();
    for (claim, bits) in claims.iter().zip(&accepted) {
        kept.entry(claim.index).or_insert(bits);
    }
    let mut jobs: Vec<(u32, u32)> = Vec::new();
    let mut already = 0u64;
    for (i, file) in files.iter().enumerate() {
        let bits = kept.get(&(i as u32));
        for segment in 0..segment_count(file.size) {
            if bits.is_some_and(|b| b.get(segment as usize).copied().unwrap_or(false)) {
                already += segment_range(file.size, segment).1;
            } else {
                jobs.push((i as u32, segment));
            }
        }
    }
    if already > 0 {
        ui.say(format!("Resuming: the receiver already has {}", HumanBytes(already)));
    }

    let began = Instant::now();
    let progress = ui.progress(total, already);
    let key = Arc::new(keys.sender_to_receiver.clone());
    let limit = Arc::new(Semaphore::new(parallel));
    let mut tasks: JoinSet<Result<()>> = JoinSet::new();
    let sent = async {
        for (n, (index, segment)) in jobs.into_iter().enumerate() {
            let permit = limit.clone().acquire_owned().await?;
            while let Some(done) = tasks.try_join_next() {
                done??;
            }
            let stream_no = u32::try_from(n + 1).context("too many segments")?;
            let job = FileJob {
                conn: conn.clone(),
                key: key.clone(),
                stream_no,
                index,
                segment,
                size: files[index as usize].size,
                path: scan.sources[index as usize].clone(),
                progress: progress.clone(),
            };
            tasks.spawn(async move {
                let result = send_file(job).await;
                drop(permit);
                result
            });
            progress.set_message(net::path_kind(&conn));
        }
        while let Some(done) = tasks.join_next().await {
            done??;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = sent {
        progress.abandon();
        return Err(e.context("the transfer was interrupted (the receiver can resume it later)"));
    }

    tx.send_message(&Done).await?;
    // The receiver answers only once every file is complete on its disk.
    let _: Finished = rx
        .recv_message(64)
        .await
        .context("the receiver disconnected before confirming that everything arrived")?;
    let path = net::path_kind(&conn);
    progress.finish_and_clear();

    Ok(Summary {
        files: files.len(),
        total_bytes: total,
        transferred_bytes: total - already,
        elapsed: began.elapsed(),
        path,
    })
}

/// A claimed segment is honoured only if our file holds exactly those bytes.
fn check_claims(scan: &Scan, claims: &[ResumeClaim]) -> Vec<Vec<bool>> {
    let mut seen = HashSet::new();
    claims
        .iter()
        .map(|c| {
            let none = vec![false; c.segments.len()];
            let Some(file) = scan.manifest.files.get(c.index as usize) else { return none };
            if !seen.insert(c.index) || file.size == 0 || c.segments.len() > segment_count(file.size) as usize
            {
                return none;
            }
            match fsutil::hash_segments(&scan.sources[c.index as usize], file.size, c.segments.len() as u32) {
                Ok(ours) => ours.iter().zip(&c.segments).map(|(a, b)| a == b).collect(),
                Err(_) => none,
            }
        })
        .collect()
}

struct FileJob {
    conn: Connection,
    key: Arc<Zeroizing<[u8; 32]>>,
    stream_no: u32,
    index: u32,
    segment: u32,
    size: u64,
    path: PathBuf,
    progress: ProgressBar,
}

async fn send_file(job: FileJob) -> Result<()> {
    let mut stream = job.conn.open_uni().await?;
    // The stream number is part of every nonce on this stream. It travels in
    // the clear; lying about it only makes decryption fail.
    stream.write_all(&job.stream_no.to_be_bytes()).await?;
    let mut writer = RecordWriter::new(stream, &job.key, job.stream_no);
    writer.send_message(&FileHeader { index: job.index, segment: job.segment }).await?;
    let (offset, len) = segment_range(job.size, job.segment);

    let mut file = block_in_place(|| -> Result<File> {
        let mut file = File::open(&job.path)?;
        if file.metadata()?.len() != job.size {
            bail!("size changed since the transfer was set up");
        }
        file.seek(SeekFrom::Start(offset))?;
        Ok(file)
    })
    .with_context(|| format!("cannot send {}", job.path.display()))?;

    let mut left = len;
    loop {
        let n = left.min(MAX_PLAINTEXT as u64) as usize;
        if n > 0 {
            block_in_place(|| file.read_exact(&mut writer.payload_mut()[..n]))
                .with_context(|| format!("{} changed during the transfer", job.path.display()))?;
        }
        left -= n as u64;
        writer.send_filled(n, left == 0).await?;
        job.progress.inc(n as u64);
        if left == 0 {
            break;
        }
    }
    writer.get_mut().finish().map_err(|_| anyhow!("stream closed early"))?;
    Ok(())
}
