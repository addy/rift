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
    net::{self, NetOptions, RELAY_ENV, RelayOptions},
    receive::{Confirm, ReceiveOptions, receive},
    send::{DEFAULT_ATTEMPTS, DEFAULT_PARALLEL, SendOptions, Sender},
};
use zeroize::Zeroizing;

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
    /// Self-hosted relay server URL (repeatable; overrides n0's public relays).
    /// Also configurable via RIFT_RELAY (comma-separated). For token-gated
    /// relays, set RIFT_RELAY_TOKEN in the environment.
    #[arg(long, value_name = "URL", conflicts_with_all = ["offline", "n0_relays"])]
    relay: Vec<String>,
    /// Use n0's public iroh relays, ignoring any RIFT_RELAY in the environment
    #[arg(long, conflicts_with_all = ["offline", "relay", "relay_quic_port"])]
    n0_relays: bool,
    /// UDP port of the custom relay's QUIC address discovery endpoint (default: 7842)
    #[arg(long, value_name = "PORT", conflicts_with_all = ["offline", "n0_relays"])]
    relay_quic_port: Option<u16>,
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

impl NetArgs {
    fn to_net_options(&self) -> Result<NetOptions> {
        let env_relay = std::env::var(RELAY_ENV).ok();
        let env_token = net::relay_token_from_env();
        self.to_net_options_with_env(env_relay.as_deref(), env_token)
    }

    fn to_net_options_with_env(
        &self,
        env_relay: Option<&str>,
        env_token: Option<Zeroizing<String>>,
    ) -> Result<NetOptions> {
        if self.offline {
            return Ok(NetOptions {
                offline: true,
                bind: self.bind,
                relay: RelayOptions::N0,
                customize: None,
            });
        }
        let relay = if self.n0_relays {
            RelayOptions::N0
        } else {
            let custom_urls = if !self.relay.is_empty() {
                Some(self.relay.clone())
            } else if let Some(raw) = env_relay {
                net::parse_relay_env_urls(raw)?
            } else {
                None
            };
            match custom_urls {
                Some(urls) => {
                    RelayOptions::Custom { urls, auth_token: env_token, quic_port: self.relay_quic_port }
                }
                None => {
                    if self.relay_quic_port.is_some() {
                        bail!("--relay-quic-port requires --relay or {RELAY_ENV}");
                    }
                    RelayOptions::N0
                }
            }
        };
        Ok(NetOptions { offline: false, bind: self.bind, relay, customize: None })
    }

    /// Extra relay flags the receiver should pass when a custom relay is configured.
    fn receive_relay_hint(&self, resolved: &RelayOptions) -> String {
        if self.offline {
            return String::new();
        }
        match resolved {
            RelayOptions::N0 => String::new(),
            RelayOptions::Custom { urls, quic_port, .. } => {
                let mut out = String::new();
                for u in urls {
                    out.push_str(&format!("--relay {} ", u.trim()));
                }
                if let Some(port) = quic_port
                    && *port != net::DEFAULT_RELAY_QUIC_PORT
                {
                    out.push_str(&format!("--relay-quic-port {port} "));
                }
                out
            }
        }
    }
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
            let net_opts = args.net.to_net_options()?;
            let relay_hint = args.net.receive_relay_hint(&net_opts.relay);
            let parallel = args.parallel.unwrap_or(DEFAULT_PARALLEL);
            let sender = Sender::bind(SendOptions {
                paths: args.paths,
                ticket: args.ticket,
                words: args.words,
                max_attempts: args.attempts,
                parallel,
                net: net_opts,
                quiet,
            })
            .await?;

            eprintln!(
                "Sending {} file{} ({})",
                sender.file_count(),
                if sender.file_count() == 1 { "" } else { "s" },
                HumanBytes(sender.total_size())
            );
            if !quiet && let Some(relay) = sender.home_relay() {
                eprintln!("Relay: {relay}");
            }
            let what = if sender.mode() == Mode::Ticket { "ticket" } else { "code" };
            eprintln!("\nOn the other computer, run:\n\n    rift receive {relay_hint}{}\n", sender.code());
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
            let net_opts = args.net.to_net_options()?;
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
                net: net_opts,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_send(args: &[&str]) -> std::result::Result<SendArgs, clap::Error> {
        let mut argv = vec!["rift", "send"];
        argv.extend_from_slice(args);
        argv.push("file.bin");
        match Cli::try_parse_from(argv)?.command {
            Command::Send(s) => Ok(s),
            Command::Receive(_) => unreachable!(),
        }
    }

    #[test]
    fn default_cli_uses_n0_relays_and_ignores_ambient_token() {
        let s = parse_send(&[]).unwrap();
        let opts = s.net.to_net_options_with_env(None, Some(Zeroizing::new("tok".into()))).unwrap();
        assert!(!opts.offline);
        assert_eq!(opts.relay, RelayOptions::N0);
        assert_eq!(s.net.receive_relay_hint(&opts.relay), "");
    }

    #[test]
    fn cli_relay_overrides_env_relay_and_carries_token() {
        let s = parse_send(&[
            "--relay",
            "https://one.example",
            "--relay",
            "https://two.example",
            "--relay-quic-port",
            "7843",
        ])
        .unwrap();
        let opts = s
            .net
            .to_net_options_with_env(Some("https://env.example"), Some(Zeroizing::new("tok".into())))
            .unwrap();
        assert_eq!(
            opts.relay,
            RelayOptions::Custom {
                urls: vec!["https://one.example".into(), "https://two.example".into()],
                auth_token: Some(Zeroizing::new("tok".into())),
                quic_port: Some(7843),
            }
        );
        assert_eq!(
            s.net.receive_relay_hint(&opts.relay),
            "--relay https://one.example --relay https://two.example --relay-quic-port 7843 "
        );
    }

    #[test]
    fn env_relay_enables_custom_relays_and_blank_uses_n0() {
        let s = parse_send(&[]).unwrap();
        let opts = s
            .net
            .to_net_options_with_env(
                Some("https://a.example, https://b.example"),
                Some(Zeroizing::new("tok".into())),
            )
            .unwrap();
        assert_eq!(
            opts.relay,
            RelayOptions::Custom {
                urls: vec!["https://a.example".into(), "https://b.example".into()],
                auth_token: Some(Zeroizing::new("tok".into())),
                quic_port: None,
            }
        );
        let fallback = s.net.to_net_options_with_env(Some("   "), None).unwrap();
        assert_eq!(fallback.relay, RelayOptions::N0);
    }

    #[test]
    fn quic_port_requires_custom_relay_via_cli_or_env() {
        let s = parse_send(&["--relay-quic-port", "7843"]).unwrap();
        assert!(s.net.to_net_options_with_env(None, None).is_err());
        let ok = s.net.to_net_options_with_env(Some("https://a.example"), None).unwrap();
        assert_eq!(
            ok.relay,
            RelayOptions::Custom {
                urls: vec!["https://a.example".into()],
                auth_token: None,
                quic_port: Some(7843),
            }
        );
    }

    #[test]
    fn offline_and_n0_relays_override_ambient_env() {
        let off = parse_send(&["--offline"]).unwrap();
        let opts = off
            .net
            .to_net_options_with_env(Some("https://env.example"), Some(Zeroizing::new("tok".into())))
            .unwrap();
        assert!(opts.offline);

        let n0 = parse_send(&["--n0-relays"]).unwrap();
        let opts = n0
            .net
            .to_net_options_with_env(Some("https://env.example"), Some(Zeroizing::new("tok".into())))
            .unwrap();
        assert_eq!(opts.relay, RelayOptions::N0);
        assert_eq!(n0.net.receive_relay_hint(&opts.relay), "");
    }

    #[test]
    fn conflicting_cli_relay_flags_are_rejected() {
        assert!(parse_send(&["--relay", "https://a.example", "--offline"]).is_err());
        assert!(parse_send(&["--relay", "https://a.example", "--n0-relays"]).is_err());
        assert!(parse_send(&["--n0-relays", "--offline"]).is_err());
        assert!(parse_send(&["--n0-relays", "--relay-quic-port", "7843"]).is_err());
        assert!(parse_send(&["--offline", "--relay-quic-port", "7843"]).is_err());
    }
}
