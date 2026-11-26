use std::env;
use std::path::Path;
fn main() {
    let path = match env::args().nth(1) {
        Some(v) => v,
        None => { eprintln!("Usage: d0s_inspect FILE.d0s (structure only, does NOT verify AES-GCM)"); std::process::exit(2); }
    };
    match d0s_core::inspect_file(Path::new(&path)) {
        Ok(report) => {
            println!("format={} frames={} bytes={} authenticated={}",
                report.version, report.frames, report.bytes, report.authenticated);
        }
        Err(e) => {
            eprintln!("DØS structure inspection failed: {e:?}");
            std::process::exit(1);
        }
    }
}
