//! Generate and manage a per-user background service for `leynet up`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Subcommand, ValueEnum};

use crate::home::Home;
use crate::serve::{Forward, Share};
use crate::{Failure, Result, UpArgs, serve};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Target {
    /// macOS LaunchAgent property list (launchd).
    Launchd,
    /// Linux systemd user service unit.
    Systemd,
    /// Windows Task Scheduler PowerShell registration script.
    Windows,
}

impl Target {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Launchd
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Systemd
        }
    }
}

#[derive(Subcommand)]
pub enum ServiceAction {
    /// Print the generated service definition for `leynet up` to standard output.
    Print {
        #[command(flatten)]
        up: UpArgs,
        /// Target platform format (defaults to the current OS).
        #[arg(long, value_enum)]
        target: Option<Target>,
    },
    /// Install the user background service for `leynet up`.
    Install {
        #[command(flatten)]
        up: UpArgs,
        /// Write the service definition without starting it immediately.
        #[arg(long)]
        no_start: bool,
    },
    /// Stop and remove the installed user background service.
    Uninstall,
    /// Check whether the user background service is installed and running.
    Status,
}

pub async fn run(home: &Home, action: ServiceAction) -> Result<()> {
    match action {
        ServiceAction::Print { up, target } => {
            let exe = current_executable()?;
            let args = build_args(home, &up)?;
            let rendered = render(target.unwrap_or_else(Target::current), home, &exe, &args)?;
            print!("{rendered}");
            Ok(())
        }
        ServiceAction::Install { up, no_start } => install(home, &up, no_start),
        ServiceAction::Uninstall => uninstall(home),
        ServiceAction::Status => status(home).await,
    }
}

fn current_executable() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

fn check_safe_arg(value: &str) -> Result<()> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(
            "Service arguments and paths cannot be empty or contain control characters.".into(),
        );
    }
    Ok(())
}

fn path_string(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| Failure::from("Service paths must be valid UTF-8."))?;
    check_safe_arg(text)?;
    Ok(text.to_owned())
}

fn build_args(home: &Home, up: &UpArgs) -> Result<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for share in &up.share {
        if !names.insert(share.name()) {
            return Err("Each shared service needs its own name.".into());
        }
    }
    let mut sync_names = std::collections::BTreeSet::new();
    for sync in &up.sync {
        if !sync_names.insert(sync.name()) {
            return Err("Each synced folder needs its own name.".into());
        }
    }
    let mut args = Vec::new();
    if home.has_explicit_home() {
        args.push("--home".into());
        args.push(path_string(home.path())?);
    } else if let Some(profile) = home.profile_name() {
        check_safe_arg(profile)?;
        args.push("--profile".into());
        args.push(profile.to_owned());
    }
    args.push("up".into());
    if let Some(inbox) = &up.inbox {
        let abs = std::path::absolute(inbox)?;
        args.push("--inbox".into());
        args.push(path_string(&abs)?);
        if up.max_file_mib != 10_240 {
            args.push("--max-file-mib".into());
            args.push(up.max_file_mib.to_string());
        }
        if up.max_pending_mib != 40_960 {
            args.push("--max-pending-mib".into());
            args.push(up.max_pending_mib.to_string());
        }
    }
    for share in &up.share {
        let spec = share_spec(share);
        check_safe_arg(&spec)?;
        args.push("--share".into());
        args.push(spec);
    }
    for forward in &up.forward {
        let spec = forward_spec(forward);
        check_safe_arg(&spec)?;
        args.push("--forward".into());
        args.push(spec);
    }
    for sync in &up.sync {
        let abs = std::path::absolute(sync.dir())?;
        let spec = format!("{}={}", sync.name(), path_string(&abs)?);
        check_safe_arg(&spec)?;
        args.push("--sync".into());
        args.push(spec);
    }
    if up.share_proxy {
        args.push("--share-proxy".into());
        if up.proxy_egress != crate::socks::ProxyEgress::Lan {
            args.push("--proxy-egress".into());
            args.push(up.proxy_egress.as_cli_str().into());
        }
    }
    for socks in &up.socks {
        let spec = format!("{}={}", socks.listen(), socks.peer());
        check_safe_arg(&spec)?;
        args.push("--socks".into());
        args.push(spec);
    }
    if let Some(http) = &up.http {
        args.push("--http".into());
        args.push(http.addr().to_string());
    }
    for peer in &up.allow {
        check_safe_arg(peer)?;
        args.push("--allow".into());
        args.push(peer.clone());
    }
    Ok(args)
}

fn share_spec(share: &Share) -> String {
    format!("{}={}", share.name(), share.target())
}

fn forward_spec(forward: &Forward) -> String {
    format!("{}={}/{}", forward.listen(), forward.peer(), forward.name())
}

fn launchd_label(home: &Home) -> String {
    match home.profile_name() {
        Some(profile) => format!("dev.bareword.leynet.client.{profile}"),
        None => "dev.bareword.leynet.client".into(),
    }
}

fn systemd_unit_name(home: &Home) -> String {
    match home.profile_name() {
        Some(profile) => format!("leynet-{profile}.service"),
        None => "leynet.service".into(),
    }
}

fn windows_task_name(home: &Home) -> String {
    match home.profile_name() {
        Some(profile) => format!("LeyNet-{profile}"),
        None => "LeyNet".into(),
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn systemd_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Windows programs split their own command line. Backslashes only count before
/// a quote, so a folder that ends in one would swallow the closing quote.
fn windows_quote(input: &str) -> String {
    if !input.contains([' ', '"', '\t']) {
        return input.to_owned();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in input.chars() {
        if c == '"' {
            out.extend(std::iter::repeat_n('\\', slashes + 1));
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes));
    out.push('"');
    out
}

fn powershell_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "''"))
}

pub fn render(target: Target, home: &Home, exe: &Path, args: &[String]) -> Result<String> {
    let exe_str = path_string(exe)?;
    for arg in args {
        check_safe_arg(arg)?;
    }
    match target {
        Target::Launchd => {
            let label = launchd_label(home);
            let log_path = path_string(&home.path().join("leynet-up.log"))?;
            let mut out = String::new();
            out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
            out.push_str("<plist version=\"1.0\">\n<dict>\n");
            let _ = writeln!(
                out,
                "  <key>Label</key>\n  <string>{}</string>",
                xml_escape(&label)
            );
            out.push_str("  <key>ProgramArguments</key>\n  <array>\n");
            let _ = writeln!(out, "    <string>{}</string>", xml_escape(&exe_str));
            for arg in args {
                let _ = writeln!(out, "    <string>{}</string>", xml_escape(arg));
            }
            out.push_str("  </array>\n");
            out.push_str("  <key>RunAtLoad</key>\n  <true/>\n");
            out.push_str("  <key>KeepAlive</key>\n  <true/>\n");
            let _ = writeln!(
                out,
                "  <key>StandardOutPath</key>\n  <string>{}</string>",
                xml_escape(&log_path)
            );
            let _ = writeln!(
                out,
                "  <key>StandardErrorPath</key>\n  <string>{}</string>",
                xml_escape(&log_path)
            );
            out.push_str("</dict>\n</plist>\n");
            Ok(out)
        }
        Target::Systemd => {
            let mut exec = systemd_quote(&exe_str);
            for arg in args {
                exec.push(' ');
                exec.push_str(&systemd_quote(arg));
            }
            let desc = match home.profile_name() {
                Some(p) => format!("LeyNet device service ({p})"),
                None => "LeyNet device service".into(),
            };
            let mut out = String::new();
            let _ = writeln!(
                out,
                "[Unit]\nDescription={desc}\nAfter=network-online.target\nWants=network-online.target\n"
            );
            let _ = writeln!(
                out,
                "[Service]\nType=simple\nExecStart={exec}\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=yes\nPrivateTmp=yes\n"
            );
            out.push_str("[Install]\nWantedBy=default.target\n");
            Ok(out)
        }
        Target::Windows => {
            let task = windows_task_name(home);
            let arg_list = args
                .iter()
                .map(|a| windows_quote(a))
                .collect::<Vec<_>>()
                .join(" ");
            let mut out = String::new();
            out.push_str("# Register LeyNet as a logon background task for the current user.\n");
            let _ = writeln!(
                out,
                "$action = New-ScheduledTaskAction -Execute {} -Argument {}",
                powershell_quote(&exe_str),
                powershell_quote(&arg_list)
            );
            out.push_str("$trigger = New-ScheduledTaskTrigger -AtLogOn\n");
            out.push_str("$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)\n");
            let _ = writeln!(
                out,
                "Register-ScheduledTask -TaskName {} -Action $action -Trigger $trigger -Settings $settings -Force",
                powershell_quote(&task)
            );
            Ok(out)
        }
    }
}

fn service_file_path(home: &Home) -> Result<PathBuf> {
    if cfg!(target_os = "macos") {
        let user_home = std::env::var_os("HOME").ok_or_else(|| {
            Failure::from("HOME is not set; cannot locate ~/Library/LaunchAgents.")
        })?;
        Ok(PathBuf::from(user_home)
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", launchd_label(home))))
    } else if cfg!(windows) {
        Ok(home.path().join("install-service.ps1"))
    } else {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| {
                Failure::from("HOME is not set; cannot locate ~/.config/systemd/user.")
            })?;
        Ok(config_dir
            .join("systemd")
            .join("user")
            .join(systemd_unit_name(home)))
    }
}

fn install(home: &Home, up: &UpArgs, no_start: bool) -> Result<()> {
    let _ = home.settings()?;
    home.check()?;
    if home.is_protected() {
        eprintln!(
            "Note: this profile uses an encrypted key (identity.enc). Unattended startup requires providing LEYNET_KEY_PASSPHRASE in the service environment."
        );
    }
    let exe = current_executable()?;
    let args = build_args(home, up)?;
    let target = Target::current();
    let content = render(target, home, &exe, &args)?;
    let path = service_file_path(home)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, content.as_bytes())?;
    println!("Wrote service definition to {}.", path.display());

    if no_start {
        return Ok(());
    }
    match target {
        Target::Launchd => {
            let uid = current_uid()?;
            let domain = format!("gui/{uid}");
            let _ = Command::new("launchctl")
                .args(["bootout", &domain])
                .arg(&path)
                .status();
            let status = Command::new("launchctl")
                .args(["bootstrap", &domain])
                .arg(&path)
                .status()?;
            if !status.success() {
                return Err(Failure::Message(format!(
                    "launchctl bootstrap failed. Run `launchctl bootstrap {domain} {}` to inspect.",
                    path.display()
                )));
            }
            println!("Started LaunchAgent {}.", launchd_label(home));
        }
        Target::Systemd => {
            let unit = systemd_unit_name(home);
            let reload = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status()?;
            if !reload.success() {
                return Err("systemctl --user daemon-reload failed.".into());
            }
            let enable = Command::new("systemctl")
                .args(["--user", "enable", "--now", &unit])
                .status()?;
            if !enable.success() {
                return Err(Failure::Message(format!(
                    "systemctl --user enable --now {unit} failed."
                )));
            }
            println!("Enabled and started systemd user unit {unit}.");
        }
        Target::Windows => {
            println!(
                "Run `powershell -ExecutionPolicy Bypass -File \"{}\"` to register the Windows logon task.",
                path.display()
            );
        }
    }
    Ok(())
}

fn uninstall(home: &Home) -> Result<()> {
    let path = service_file_path(home)?;
    match Target::current() {
        Target::Launchd => {
            if let Ok(uid) = current_uid() {
                let domain = format!("gui/{uid}");
                let _ = Command::new("launchctl")
                    .args(["bootout", &domain])
                    .arg(&path)
                    .status();
            }
        }
        Target::Systemd => {
            let unit = systemd_unit_name(home);
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", &unit])
                .status();
        }
        Target::Windows => {
            let task = windows_task_name(home);
            let _ = Command::new("schtasks")
                .args(["/Delete", "/TN", &task, "/F"])
                .status();
        }
    }
    match std::fs::remove_file(&path) {
        Ok(()) => println!("Removed {}.", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("No installed service file at {}.", path.display());
        }
        Err(e) => return Err(e.into()),
    }
    if Target::current() == Target::Systemd {
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
    }
    Ok(())
}

pub fn installed_path(home: &Home) -> Option<PathBuf> {
    let path = service_file_path(home).ok()?;
    path.exists().then_some(path)
}

async fn status(home: &Home) -> Result<()> {
    let path = service_file_path(home)?;
    let installed = path.exists();
    let running = serve::is_running(home).await;
    println!(
        "Service file: {} ({})",
        path.display(),
        if installed {
            "installed"
        } else {
            "not installed"
        }
    );
    println!(
        "leynet up:    {}",
        if running { "running" } else { "stopped" }
    );
    Ok(())
}

fn current_uid() -> Result<String> {
    let output = Command::new("id").arg("-u").output()?;
    if !output.status.success() {
        return Err("Could not determine the current user ID.".into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_arguments_survive_the_command_line() {
        for (input, quoted) in [
            (r"C:\Inbox\", r"C:\Inbox\"),
            (r"C:\My Files", r#""C:\My Files""#),
            (r"C:\My Files\", r#""C:\My Files\\""#),
            (r#"a "b" c"#, r#""a \"b\" c""#),
            (r#"a\"b c"#, r#""a\\\"b c""#),
        ] {
            assert_eq!(windows_quote(input), quoted);
        }
    }

    #[test]
    fn renders_escaped_service_definitions_for_all_platforms() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = Home::locate_profile(Some(dir.path().to_owned()), Some("work".into()))?;
        let exe = PathBuf::from("/usr/local/bin/leynet");
        let args = vec![
            "--profile".into(),
            "work".into(),
            "up".into(),
            "--inbox".into(),
            "/tmp/a & b/100% $inbox".into(),
            "--share".into(),
            "ssh=127.0.0.1:22".into(),
        ];

        let plist = render(Target::Launchd, &home, &exe, &args)?;
        assert!(plist.contains("<string>dev.bareword.leynet.client.work</string>"));
        assert!(plist.contains("/tmp/a &amp; b/100% $inbox"));
        assert!(plist.contains("<key>KeepAlive</key>"));

        let unit = render(Target::Systemd, &home, &exe, &args)?;
        assert!(unit.contains("Description=LeyNet device service (work)"));
        assert!(unit.contains("\"/tmp/a & b/100%% $$inbox\""));
        assert!(unit.contains("NoNewPrivileges=yes"));

        let ps1 = render(Target::Windows, &home, &exe, &args)?;
        assert!(ps1.contains("Register-ScheduledTask -TaskName 'LeyNet-work'"));
        assert!(ps1.contains("ssh=127.0.0.1:22"));

        // Reject control characters before rendering.
        assert!(
            render(
                Target::Systemd,
                &home,
                &exe,
                &["up\nExecStart=/bin/sh".into()]
            )
            .is_err()
        );
        Ok(())
    }
}
