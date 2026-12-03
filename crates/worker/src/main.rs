mod store;

use sg_scanner::{
    rules::{Channel, DEMO_ROOT, SignedPack},
    scan_with_pack,
};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use store::{Result, Store};

const USAGE: &str = "Usage: sg-worker STATE_DIR init-demo | init-key PUBLIC_KEY_HEX | activate PACK_DIR | scan TARGET | status JOB_ID";

fn existing_or_new(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(p) => Ok(p),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            Ok(parent.canonicalize()?.join(path.file_name().ok_or(e)?))
        }
        Err(e) => Err(e),
    }
}

fn check_scope(dir: &Path, target: &Path) -> Result<()> {
    let state = existing_or_new(dir)?;
    let target = match target.canonicalize() {
        Ok(p) => p,
        Err(_) => return Ok(()), // Discovery reports the specific file error in JSON.
    };
    if target.starts_with(&state) || state.starts_with(&target) {
        return Err("scan_scope_overlaps_state_directory".into());
    }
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
            check_scope(dir, target)?;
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
            let id = id.to_str().ok_or("invalid_job_id")?.parse::<i64>()?;
            Store::open(dir)?.status(id)?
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
