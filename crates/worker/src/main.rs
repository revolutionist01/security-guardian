mod store;

use sg_scanner::{
    rules::{Channel, DEMO_ROOT, SignedPack},
    scan_with_pack,
};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use store::{Result, Store};

const USAGE: &str = "Usage: sg-worker STATE_DIR init-demo | init-key PUBLIC_KEY_HEX | activate PACK_DIR | scan TARGET | status JOB_ID | history | report JOB_ID [--html]";

fn job_id(id: &OsStr) -> Result<i64> {
    id.to_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid_job_id".into())
}

fn write_html(report: &serde_json::Value) -> Result<()> {
    // Keep filenames and stored evidence inside the inert JSON element.
    let data = serde_json::to_string(report)?.replace('<', "\\u003c");
    let (start, end) = include_str!("report.html")
        .split_once("{{REPORT_JSON}}")
        .expect("report template must contain a data slot");
    let mut out = io::BufWriter::new(io::stdout().lock());
    write!(out, "{start}{data}{end}")?;
    out.flush()?;
    Ok(())
}

fn execute(args: &[OsString]) -> Result<u8> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let [state, command, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let dir = Path::new(state);
    let mut code = 0;
    let value = match (command.to_str(), rest) {
        (Some("init-demo"), []) => {
            Store::open(dir)?.pin(Channel::Demo, DEMO_ROOT)?;
            serde_json::json!({"trusted_channel":"test-only"})
        }
        (Some("init-key"), [key]) => {
            Store::open(dir)?.pin(
                Channel::Development,
                key.to_str().ok_or("invalid_public_key")?,
            )?;
            serde_json::json!({"trusted_channel":"development"})
        }
        (Some("activate"), [pack]) => {
            let candidate = SignedPack::read(Path::new(pack))?;
            let label = Store::open(dir)?.activate(&candidate)?;
            serde_json::json!({"active_rule_pack":label})
        }
        (Some("scan"), [target]) => {
            let target = Path::new(target);
            if sg_scanner::scopes_overlap(dir, target)? {
                return Err("scan_scope_overlaps_state_directory".into());
            }
            let mut store = Store::open(dir)?;
            let pack = store.active()?;
            let job = store.start(pack.as_ref())?;
            eprintln!(
                "{}",
                serde_json::json!({"event":"job_started","job_id":job})
            );
            let report = scan_with_pack(target, pack.as_ref())?;
            store.finish(job, &report)?;
            code = report.exit_code();
            serde_json::json!({"job_id":job,"report":report})
        }
        (Some("status"), [id]) => {
            let id = job_id(id)?;
            Store::open(dir)?.status(id)?
        }
        (Some("history"), []) => Store::open(dir)?.history()?,
        (Some("report"), [id, options @ ..]) => {
            let html = match options {
                [] => false,
                [flag] if flag == "--html" => true,
                _ => return Err(USAGE.into()),
            };
            let id = job_id(id)?;
            let report = Store::open(dir)?.report(id)?;
            if html {
                write_html(&report)?;
                return Ok(0);
            }
            report
        }
        _ => return Err(USAGE.into()),
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer(&mut out, &value)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(code)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match execute(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(64)
        }
    }
}
