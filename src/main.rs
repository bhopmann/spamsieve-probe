//! Scores one .eml file with SpamSieve, or trains SpamSieve with it, to try its Apple events
//! interface from Rust. It changes no mail. Only `--train` changes what SpamSieve has learnt.

#[cfg(not(target_os = "macos"))]
compile_error!("SpamSieve runs on macOS only");

mod spamsieve;

use spamsieve::Category;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

const USAGE: &str = "usage: spamsieve-probe [--train spam|good] [--dry-run] <message.eml>";

fn main() -> ExitCode {
    let done = Asked::read(std::env::args_os().skip(1)).and_then(|asked| run(&asked));
    match done {
        Ok(said) => {
            println!("{said}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("spamsieve-probe: {error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, PartialEq)]
struct Asked {
    file: PathBuf,
    /// Train SpamSieve with the message; `None`: score it.
    train: Option<Category>,
    /// Make the event, send nothing.
    dry_run: bool,
}

impl Asked {
    fn read(args: impl IntoIterator<Item = OsString>) -> Result<Self, String> {
        let (mut file, mut train, mut dry_run) = (None, None, false);
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--dry-run") => dry_run = true,
                Some("--train") if train.is_none() => {
                    train = match args.next().as_ref().and_then(|a| a.to_str()) {
                        Some("spam") => Some(Category::Spam),
                        Some("good") => Some(Category::Good),
                        _ => return Err(USAGE.into()),
                    }
                }
                Some(flag) if flag.starts_with('-') => return Err(USAGE.into()),
                _ if file.is_some() => return Err(USAGE.into()),
                _ => file = Some(PathBuf::from(arg)),
            }
        }
        Ok(Asked {
            file: file.ok_or(USAGE)?,
            train,
            dry_run,
        })
    }
}

fn run(asked: &Asked) -> Result<String, String> {
    let file = asked.file.display();
    let raw = std::fs::read(&asked.file).map_err(|e| format!("{file}: {e}"))?;
    if raw.is_empty() {
        return Err(format!("{file}: the file is empty"));
    }
    let origin = spamsieve::Origin {
        context: "spamsieve-probe.menu",
        account: "spamsieve-probe",
        // Where a message is before the user corrects it: good mail is taken out of Junk.
        mailbox: match asked.train {
            Some(Category::Good) => "Junk",
            _ => "INBOX",
        },
    };
    let event = match asked.train {
        Some(category) => spamsieve::train_event(&raw, &origin, category),
        None => spamsieve::score_event(&raw, &origin),
    }
    .map_err(|e| e.to_string())?;
    let bytes = raw.len();
    let what = match asked.train {
        Some(Category::Spam) => "train as spam",
        Some(Category::Good) => "train as good",
        None => "score",
    };
    if asked.dry_run {
        let to = spamsieve::BUNDLE_ID;
        return Ok(format!(
            "{what}: {bytes} bytes ready for {to}, nothing sent"
        ));
    }

    let start = Instant::now();
    let said = if asked.train.is_some() {
        spamsieve::train(&event).map(|()| format!("{what}: done"))
    } else {
        spamsieve::score(&event).map(|score| {
            let spam = score >= spamsieve::SPAM_FROM;
            format!("score {score}/100 ({})", if spam { "spam" } else { "good" })
        })
    }
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "{said}, {bytes} bytes, {} ms",
        start.elapsed().as_millis()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Result<Asked, String> {
        Asked::read(args.iter().map(OsString::from))
    }

    #[test]
    fn it_trains_only_when_told_to() {
        assert_eq!(read(&["a.eml"]).unwrap().train, None);
        let spam = read(&["--train", "spam", "a.eml"]).unwrap();
        assert_eq!(spam.train, Some(Category::Spam));
        let good = read(&["a.eml", "--train", "good"]).unwrap();
        assert_eq!(good.train, Some(Category::Good));
    }

    #[test]
    fn what_it_does_not_know_is_refused() {
        for args in [
            &["--train", "a.eml"][..],
            &["--train", "maybe", "a.eml"],
            &["--train", "spam", "--train", "good", "a.eml"],
            &["--train", "spam"],
            &["--untrain", "a.eml"],
            &["a.eml", "b.eml"],
            &[],
        ] {
            assert_eq!(read(args), Err(USAGE.into()), "{args:?}");
        }
    }
}
