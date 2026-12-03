use sg_scanner::{RuleMode, Verdict, scan_path};
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "Usage: sg-scan [--demo-rules] [--] FILE_OR_DIRECTORY";

fn execute() -> Result<u8, String> {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let demo = args.peek().is_some_and(|a| a == "--demo-rules");
    if demo {
        args.next();
    }
    let literal = args.peek().is_some_and(|a| a == "--");
    if literal {
        args.next();
    }
    let target = args.next().ok_or(USAGE)?;
    if args.next().is_some()
        || (!literal && target.to_string_lossy().starts_with('-'))
        || target == OsStr::new("")
    {
        return Err(USAGE.into());
    }
    let mode = if demo {
        RuleMode::Demo
    } else {
        RuleMode::FingerprintOnly
    };
    let report = scan_path(Path::new(&target), mode)?;
    let mut status = 0;
    for verdict in report.summary.keys() {
        status |= match verdict {
            Verdict::Clean => 0,
            Verdict::Malicious | Verdict::Suspicious => 1,
            Verdict::Error | Verdict::Skipped | Verdict::Unsupported => 2,
        };
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer(&mut out, &report).map_err(|e| e.to_string())?;
    out.write_all(b"\n")
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())?;
    Ok(status)
}

fn main() -> ExitCode {
    match execute() {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(64)
        }
    }
}
