// Test-owned paths only. Reset inheritance so the result does not depend
// on the ACL of a particular runner's temporary directory.
use std::path::Path;
use std::process::Command;

pub fn private(path: &Path) {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let user = String::from_utf8_lossy(&output.stdout);
    let sid = user.trim().rsplit(',').next().unwrap().trim_matches('"');
    assert!(sid.starts_with("S-1-"));
    let grant = format!("*{sid}:(OI)(CI)F");
    assert!(
        Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .output()
            .unwrap()
            .status
            .success()
    );
}

pub fn public_read(path: &Path) {
    assert!(
        Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap()
            .status
            .success()
    );
}
