use std::{
    io::{self, BufRead, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use indicatif::HumanBytes;
use rift::{
    code::{self, Mode},
    net::NetOptions,
    receive::{Confirm, ReceiveOptions, receive},
    send::{DEFAULT_ATTEMPTS, DEFAULT_PARALLEL, SendOptions, Sender},
};

#[derive(Parser)]
#[command(name = "rift", version, about = "Send files directly to another computer, end-to-end encrypted")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send files or folders
    Send(SendArgs),
    /// Receive files using the code or ticket shown by the sender
    #[command(visible_alias = "recv")]
    Receive(ReceiveArgs),
}

#[derive(Args)]
struct NetArgs {
    /// Use no relay or lookup servers at all; the receiver must pass --peer-addr
    #[arg(long)]
    offline: bool,
    /// Local UDP address to bind, e.g. 0.0.0.0:4433
    #[arg(long, value_name = "ADDR")]
    bind: Option<SocketAddr>,
    /// Print only errors
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Args)]
struct SendArgs {
    /// Files and folders to send
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Pair with a long one-time ticket (256-bit secret) instead of a short code
    #[arg(long)]
    ticket: bool,
    /// Number of words in the short code (11 bits each)
    #[arg(long, default_value_t = code::DEFAULT_WORDS, value_name = "N")]
    words: usize,
    /// Wrong-code attempts tolerated before the code is cancelled
    #[arg(long, default_value_t = DEFAULT_ATTEMPTS, value_name = "N")]
    attempts: u32,
    /// Streams used at the same time (large files are split across them)
    #[arg(long, value_name = "N")]
    parallel: Option<usize>,
    #[command(flatten)]
    net: NetArgs,
}

#[derive(Args)]
struct ReceiveArgs {
    /// Code or ticket from the sender (prompted for if omitted, which keeps it
    /// out of your shell history)
    code: Option<String>,
    /// Folder to save into
    #[arg(short, long, default_value = ".", value_name = "DIR")]
    out: PathBuf,
    /// Accept without asking
    #[arg(short, long)]
    yes: bool,
    /// Replace existing files that differ from the incoming ones
    #[arg(long)]
    overwrite: bool,
    /// Address of the sender, e.g. 192.168.1.20:4433 (repeatable)
    #[arg(long, value_name = "ADDR")]
    peer_addr: Vec<SocketAddr>,
    /// Seconds to keep looking for the sender
    #[arg(long, default_value_t = 120, value_name = "SECS")]
    timeout: u64,
    #[command(flatten)]
    net: NetArgs,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Send(args) => {
            let quiet = args.net.quiet;
            let offline = args.net.offline;
            let parallel = args.parallel.unwrap_or(DEFAULT_PARALLEL);
            let sender = Sender::bind(SendOptions {
                paths: args.paths,
                ticket: args.ticket,
                words: args.words,
                max_attempts: args.attempts,
                parallel,
                net: NetOptions { offline, bind: args.net.bind, customize: None },
                quiet,
            })
            .await?;

            eprintln!(
                "Sending {} file{} ({})",
                sender.file_count(),
                if sender.file_count() == 1 { "" } else { "s" },
                HumanBytes(sender.total_size())
            );
            let what = if sender.mode() == Mode::Ticket { "ticket" } else { "code" };
            eprintln!("\nOn the other computer, run:\n\n    rift receive {}\n", sender.code());
            if offline {
                let ports: Vec<String> =
                    sender.bound_sockets().iter().map(|a| a.port().to_string()).collect();
                eprintln!(
                    "Offline mode: the receiver also needs --offline --peer-addr <this machine's IP>:{}\n",
                    ports.first().map(String::as_str).unwrap_or("PORT")
                );
            }
            eprintln!("Share the {what} over a channel you trust. It works once.");
            // The code alone on stdout, for scripts.
            if !io::stdout().is_terminal() {
                println!("{}", sender.code());
            }
            let summary = sender.run().await?;
            if !quiet {
                eprintln!("Sent {summary}");
            }
        }
        Command::Receive(args) => {
            let quiet = args.net.quiet;
            let code = match args.code {
                Some(code) => code,
                None => prompt_code()?,
            };
            let summary = receive(ReceiveOptions {
                code,
                out: args.out,
                confirm: if args.yes { Confirm::Yes } else { Confirm::Ask },
                overwrite: args.overwrite,
                peer_addrs: args.peer_addr,
                net: NetOptions { offline: args.net.offline, bind: args.net.bind, customize: None },
                connect_timeout: Duration::from_secs(args.timeout),
                quiet,
            })
            .await?;
            if !quiet {
                eprintln!("Received {summary}");
            }
        }
    }
    Ok(())
}

fn prompt_code() -> Result<String> {
    eprint!("Code or ticket: ");
    io::stderr().flush().ok();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if line.trim().is_empty() {
        bail!("no code given");
    }
    Ok(line)
}
