//! Terminal output. Everything goes to stderr so stdout stays scriptable.

use std::{fmt::Display, time::Duration};

use indicatif::{HumanBytes, ProgressBar, ProgressDrawTarget, ProgressStyle};

#[derive(Debug, Clone, Copy)]
pub struct Ui {
    pub quiet: bool,
}

impl Ui {
    pub fn say(&self, msg: impl Display) {
        if !self.quiet {
            eprintln!("{msg}");
        }
    }

    pub fn progress(&self, total: u64, done: u64) -> ProgressBar {
        let bar = ProgressBar::with_draw_target(
            Some(total),
            if self.quiet { ProgressDrawTarget::hidden() } else { ProgressDrawTarget::stderr_with_hz(8) },
        );
        bar.set_style(
            ProgressStyle::with_template(
                "{bytes:>10} / {total_bytes:<10} [{wide_bar}] {binary_bytes_per_sec:>12}  eta {eta:<4} {msg}",
            )
            .expect("valid template")
            .progress_chars("=> "),
        );
        bar.set_position(done);
        // Rates should reflect this session only, not bytes resumed from disk.
        bar.reset_eta();
        bar
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Summary {
    pub files: usize,
    /// Size of everything in the manifest.
    pub total_bytes: u64,
    /// Bytes that actually crossed the network this session.
    pub transferred_bytes: u64,
    pub elapsed: Duration,
    /// Selected transport path at transfer end (`"direct"`, `"relayed"`, or `"connecting"`).
    pub path: &'static str,
}

impl Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secs = self.elapsed.as_secs_f64().max(1e-3);
        write!(
            f,
            "{} file{}, {} ({} transferred in {:.1}s, {}/s",
            self.files,
            if self.files == 1 { "" } else { "s" },
            HumanBytes(self.total_bytes),
            HumanBytes(self.transferred_bytes),
            secs,
            HumanBytes((self.transferred_bytes as f64 / secs) as u64),
        )?;
        if self.path != "connecting" {
            write!(f, ", {}", self.path)?;
        }
        f.write_str(")")
    }
}
