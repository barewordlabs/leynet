//! A meeting point that only serves those with a pass, from the key of its operator to
//! two devices that find each other there.

use std::io::{BufRead, BufReader, Error, Result, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn meet(args: &[&str]) -> Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_leynet-meet"));
    command.args(args).stdin(Stdio::null()).output()
}

fn leynet(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_leynet"));
    command.env("LEYNET_HOME", home).args(args);
    command.stdin(Stdio::null());
    command
}

fn text(output: Output) -> Result<String> {
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    match output.status.success() {
        true => Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned()),
        false => Err(Error::other(errors)),
    }
}

fn refusal(output: Output) -> String {
    assert!(!output.status.success());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn an_operator_issues_passes_and_only_their_devices_get_in() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = |name: &str| root.path().join(name);
    let key = path("pass.key").to_string_lossy().into_owned();
    let public = text(meet(&["new-pass-key", &key])?)?;
    assert_eq!(public.len(), 64);
    let secret = std::fs::read_to_string(&key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key)?.permissions().mode() & 0o777, 0o600);
    }
    // Never replaces a key: all its passes would be worth nothing.
    refusal(meet(&["new-pass-key", &key])?);
    assert_eq!(std::fs::read_to_string(&key)?, secret);
    let issue = |name: &str| meet(&["new-pass", "--key", &key, "--for", name, "--days", "30"]);
    let (good, blocked) = (issue("license 1")?, issue("license 2")?);
    let told = String::from_utf8_lossy(&blocked.stderr).into_owned();
    let holder = told
        .trim()
        .rsplit(' ')
        .next()
        .unwrap_or_default()
        .to_owned();
    let (good, blocked) = (text(good)?, text(blocked)?);
    std::fs::write(path("good.pass"), good.clone() + "\n")?;
    std::fs::write(path("blocked.pass"), &blocked)?;

    let address = TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
    let serve = ["--listen", &address, "--pass-key", &public];
    // Settings that would do something else than they seem to.
    for wrong in [
        &["--listen", &address, "--pass-key", &public[1..]][..],
        &["--listen", &address, "--block-holder", &holder],
        &["--listen", &address, "--relay-allowance", "1000000"],
        &[],
    ] {
        refusal(meet(wrong)?);
    }
    let _server = Running(
        Command::new(env!("CARGO_BIN_EXE_leynet-meet"))
            .args(serve)
            .args(["--block-holder", &holder])
            .stderr(Stdio::null())
            .spawn()?,
    );
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&address).is_err() {
        assert!(Instant::now() < end, "the meeting point did not start");
        std::thread::sleep(Duration::from_millis(50));
    }

    let (owner, member) = (path("owner"), path("member"));
    text(leynet(&owner, &["create", "--meeting", &address]).output()?)?;
    let invite = ["invite", "--name", "member", "--yes"];
    let told = refusal(leynet(&owner, &invite).output()?);
    assert!(
        told.contains("only connects devices if one of them has a pass"),
        "{told}"
    );
    let set = |file: &str| {
        let file = path(file).to_string_lossy().into_owned();
        leynet(&owner, &["config", "set", "--meeting-pass", &file]).output()
    };
    let told = refusal(set("pass.key")?);
    assert!(told.contains("does not hold a pass") && !told.contains(secret.trim()));
    text(set("blocked.pass")?)?;
    let told = refusal(leynet(&owner, &invite).output()?);
    assert!(
        told.contains("does not accept this device's pass"),
        "{told}"
    );

    text(set("good.pass")?)?;
    let shown = text(leynet(&owner, &["config", "show"]).output()?)?;
    // The first of the 30 days may have begun a moment ago, or not yet.
    let lasts = |days: u8| shown.contains(&format!("is valid for {days} more days"));
    assert!(lasts(29) || lasts(30), "{shown}");
    assert!(
        !shown.contains(&good[..16]),
        "the pass itself stays private"
    );
    let mut inviting = leynet(&owner, &invite).stdout(Stdio::piped()).spawn()?;
    let mut code = String::new();
    let stdout = inviting.stdout.take().ok_or(Error::other("stdout"))?;
    BufReader::new(stdout).read_line(&mut code)?;
    let mut joining = leynet(&member, &["join"]).stdin(Stdio::piped()).spawn()?;
    let mut input = joining.stdin.take().ok_or(Error::other("stdin"))?;
    input.write_all(code.as_bytes())?;
    drop(input);
    assert!(inviting.wait()?.success() && joining.wait()?.success());

    // A joined member can reach an owner who supplies the pass. The policy
    // probe itself has deliberately not proved registration with a credential.
    let _owner = Running(
        leynet(&owner, &["up"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let member_report = leynet(&member, &["doctor", "--json"]).output()?;
    let report: serde_json::Value = serde_json::from_slice(&member_report.stdout)?;
    let meeting = report["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|entry| entry["name"] == "meeting"))
        .ok_or(Error::other("missing member meeting check"))?;
    assert_eq!(meeting["ok"], true);
    assert_eq!(meeting["outcome"], "pass_required");
    assert_eq!(report["registration_verified"], false);
    assert!(
        meeting["detail"]
            .as_str()
            .is_some_and(|s| s.contains("other device"))
    );
    drop(_owner);

    text(leynet(&owner, &["config", "set", "--no-meeting-pass"]).output()?)?;
    let shown = text(leynet(&owner, &["config", "show", "--json"]).output()?)?;
    assert!(shown.contains("\"meeting_pass_until\": null"), "{shown}");
    Ok(())
}
