//! A store that `leynetd init` wrote in version 1, with a throwaway key.
//! Every later version has to open it. See the test of the same name in
//! `leynet-host` for the rules.
use std::io::Result;
use std::path::Path;
use std::process::Command;

fn check(folder: &Path, key: u8) -> Result<bool> {
    std::fs::write(folder.join("key"), [key; 32])?;
    std::fs::create_dir_all(folder.join("run"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, mode) in [
            ("", 0o700),
            ("run", 0o700),
            ("key", 0o600),
            ("state.sac", 0o600),
        ] {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(folder.join(name), mode)?;
        }
    }
    let config = serde_json::json!({
        "cluster": "fixture",
        "health": "127.0.0.1:49401",
        "run_dir": folder.join("run"),
        "state_file": folder.join("state.sac"),
        "service": {"role": "owner", "key_file": folder.join("key"), "gateway": null, "stun": null}
    });
    let file = folder.join("config.json");
    std::fs::write(&file, config.to_string())?;
    let output = Command::new(env!("CARGO_BIN_EXE_leynetd"))
        .env("HOME", folder)
        .arg("--config")
        .arg(file)
        .arg("check")
        .output()?;
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    Ok(output.status.success())
}

#[test]
#[cfg_attr(windows, ignore = "needs an access list on the temporary folder")]
fn a_saved_daemon_store_opens_only_with_its_key() -> Result<()> {
    let folder = tempfile::tempdir()?;
    // A short path, because the control socket goes below it.
    let folder = folder.path().canonicalize()?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/stored/v1/state.sac");
    std::fs::copy(source, folder.join("state.sac"))?;
    assert!(!check(&folder, 34)?, "another key");
    assert!(check(&folder, 33)?);
    Ok(())
}
