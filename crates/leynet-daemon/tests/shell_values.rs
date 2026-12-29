use std::fmt::Write as _;
use std::io;
use std::process::Command;

const CASES: &[(&str, &[&str])] = &[
    (
        "leynet completions ",
        &["bash", "fish", "powershell", "zsh"],
    ),
    ("leynet completions pow", &["powershell"]),
    (
        "leynet --profile completions completions pow",
        &["powershell"],
    ),
    (
        "leynet completions --home='dir with spaces' pow",
        &["powershell"],
    ),
    ("leynet completions -- pow", &["powershell"]),
    ("leynet completions powder", &[]),
    ("leynet completions bash powder", &[]),
    ("leynet completions --profile prf", &[]),
    (
        "leynet service print --target ",
        &["launchd", "systemd", "windows"],
    ),
    (
        "leynet --home service service --profile install print --target sys",
        &["systemd"],
    ),
    (
        "leynet service --profile=print print --target=sys",
        &["--target=systemd"],
    ),
    (
        "leynet service print --target=",
        &["--target=launchd", "--target=systemd", "--target=windows"],
    ),
    ("leynet service print --target systemn", &[]),
    ("leynet service print --target=systemn", &[]),
    ("leynet service install --target win", &[]),
    ("leynet up --proxy-egress ", &["any", "internet", "lan"]),
    ("leynet up --share-proxy --proxy-egress inte", &["internet"]),
    (
        "leynet service print --inbox print --proxy-egress ",
        &["any", "internet", "lan"],
    ),
    (
        "leynet service install --proxy-egress=la",
        &["--proxy-egress=lan"],
    ),
    (
        "leynet config --profile show set --port-map ",
        &["false", "true"],
    ),
    ("leynet config set --port-map tr", &["true"]),
    ("leynet config set --port-map=tr", &["--port-map=true"]),
    ("leynet config set --port-map=fa", &["--port-map=false"]),
    ("leynet config set --port-map falset", &[]),
    ("leynet config set --port-map=falset", &[]),
    ("leynet config set --meeting-pass sam", &["sample.txt"]),
    (
        "leynet config set --meeting-pass=sam",
        &["--meeting-pass=sample.txt"],
    ),
    (
        "leynet create --meeting-pass fol",
        &["folder-dir", "folder.txt"],
    ),
    ("leynet create --lan --st", &["--stun"]),
    ("leynet create --lan 192.168.1.20 --st", &["--stun"]),
    ("leynet create --lan=192.168.1.20 --st", &["--stun"]),
    ("leynet create --lan --home fol", &["folder-dir"]),
    ("leynet up --inbox fol", &["folder-dir"]),
    ("leynet up --inbox=fol", &["--inbox=folder-dir"]),
    ("leynet up --inbox spaced", &["spaced dir"]),
    ("leynet up --inbox=spaced", &["--inbox=spaced dir"]),
    ("leynet up --inbox 'spaced dir/ne'", &["spaced dir/nested"]),
    ("leynet up --inbox sam", &[]),
    ("leynet up --inbox=sam", &[]),
    ("leynet service print --inbox fol", &["folder-dir"]),
    (
        "leynet service install --inbox=fol",
        &["--inbox=folder-dir"],
    ),
    ("leynet --home fol", &["folder-dir"]),
    ("leynet --home=fol", &["--home=folder-dir"]),
    ("leynet config set --home fol", &["folder-dir"]),
    ("leynet config set --home=fol", &["--home=folder-dir"]),
    ("leynet --home sam", &[]),
    ("leynet config set --home=sam", &[]),
    ("leynet send owner sam", &["sample.txt"]),
    ("leynet send owner sample.txt sam", &["sample.txt"]),
    ("leynet send owner -- sam", &["sample.txt"]),
    ("leynet send owner fol", &["folder-dir", "folder.txt"]),
    ("leynet send owner -- fol", &["folder-dir", "folder.txt"]),
];

const SYNC_VALUES: &[(&str, &[&str])] = &[
    ("notes", &[]),
    ("notes=notes-b", &["notes=notes-backup"]),
    ("notes=notes=", &["notes=notes=not-a-sync-name"]),
    #[cfg(unix)]
    ("notes=colon:di", &["notes=colon:dir"]),
    #[cfg(unix)]
    (
        "notes=colon:dir/next::fo",
        &["notes=colon:dir/next::folder"],
    ),
    ("notes=two==ot", &["notes=two==other"]),
    ("notes==lead", &["notes==leading"]),
    ("notes=sample", &[]),
    ("notes=ghost", &[]),
    ("=notes-b", &[]),
    ("Notes=notes-b", &[]),
    (
        "abcdefghijklmnopqrstuvwxyz123456=notes-b",
        &["abcdefghijklmnopqrstuvwxyz123456=notes-backup"],
    ),
    ("abcdefghijklmnopqrstuvwxyz1234567=notes-b", &[]),
    ("notes='spaced dir/ne'", &["notes=spaced dir/nested"]),
    ("notes=~", &["notes=~"]),
    ("notes=~/home-fol", &["notes=~/home-folder"]),
    ("notes=~old/literal-fol", &["notes=~old/literal-folder"]),
    ("notes=./~/literal-fol", &["notes=./~/literal-folder"]),
];

// PowerShell dispatches these path spellings to native completion. A bare
// single-dash parameter token after `--` can bypass the native completer.
const POWERSHELL_DASH_PATHS: &[(&str, &[&str])] = &[
    ("leynet send owner -- ./-no", &["-notes.txt"]),
    ("leynet send owner -- sample.txt ./-no", &["-notes.txt"]),
    ("leynet send owner -- '-no", &["-notes.txt"]),
    ("leynet send owner -- --no", &["--notes.txt"]),
    ("leynet send owner ./-no", &["-notes.txt"]),
    ("leynet config set --meeting-pass ./-no", &["-notes.txt"]),
    (
        "leynet config set --meeting-pass=-no",
        &["--meeting-pass=-notes.txt"],
    ),
    (
        "leynet create --meeting meet.example.com --meeting-pass=-no",
        &["--meeting-pass=-notes.txt"],
    ),
    ("leynet up --inbox=-ne", &["--inbox=-nested"]),
    ("leynet up --inbox ./-no", &[]),
];

fn completion_cases(shell: &str) -> Vec<(String, Vec<String>)> {
    let shell_cases = if shell == "powershell" {
        POWERSHELL_DASH_PATHS
    } else {
        &[]
    };
    let mut cases = CASES
        .iter()
        .chain(shell_cases)
        .map(|(line, expected)| {
            (
                (*line).to_owned(),
                expected
                    .iter()
                    .map(|candidate| (*candidate).to_owned())
                    .collect(),
            )
        })
        .collect::<Vec<_>>();
    for command in ["up", "service print", "service install"] {
        for (value, expected) in SYNC_VALUES {
            for separator in [' ', '='] {
                let option = if separator == '=' { "--sync=" } else { "" };
                cases.push((
                    format!("leynet {command} --sync{separator}{value}"),
                    expected
                        .iter()
                        .map(|candidate| format!("{option}{candidate}"))
                        .collect(),
                ));
            }
        }
    }
    cases
}

fn normalize_candidate(candidate: &str) -> String {
    let candidate = candidate
        .strip_prefix('\'')
        .and_then(|candidate| candidate.strip_suffix('\''))
        .unwrap_or(candidate);
    let (option, value) = if candidate.starts_with("--") {
        candidate
            .split_once('=')
            .map_or(("", candidate), |(option, value)| {
                (&candidate[..option.len() + 1], value)
            })
    } else {
        ("", candidate)
    };
    let value = value
        .trim_matches(['\'', '"'])
        .trim_start_matches("./")
        .trim_start_matches(".\\")
        .trim_end_matches(['/', '\\'])
        .replace('\\', "/");
    format!("{option}{value}")
}

fn check_completions(
    shell: &str,
    label: &str,
    program: &str,
    flags: &[&str],
    suffix: &str,
    expected_candidate: impl Fn(&str) -> &str,
    probe: impl Fn(&mut String, &str) -> std::fmt::Result,
) -> io::Result<()> {
    let generated = Command::new(env!("CARGO_BIN_EXE_leynet"))
        .args(["completions", shell])
        .output()?;
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let mut script = String::from_utf8(generated.stdout).map_err(io::Error::other)?;
    let cases = completion_cases(shell);
    for (line, _) in &cases {
        probe(&mut script, line).map_err(io::Error::other)?;
    }

    let directory = tempfile::tempdir()?;
    for name in [
        "powder.txt",
        "systemnotes.txt",
        "falsetto.txt",
        "sample.txt",
        "folder.txt",
        "spaced file.txt",
        "-notes.txt",
        "--notes.txt",
    ] {
        std::fs::write(directory.path().join(name), b"")?;
    }
    for path in [
        "folder-dir",
        "spaced dir/nested",
        #[cfg(unix)]
        "colon:dir/next::folder",
        #[cfg(unix)]
        "colon-dir",
        "notes-backup",
        "notes=not-a-sync-name",
        "two==other",
        "=leading",
        "~old/literal-folder",
        "~/literal-folder",
        "-nested",
    ] {
        std::fs::create_dir_all(directory.path().join(path))?;
    }
    let home = directory.path().join("home with spaces");
    std::fs::create_dir_all(home.join("home-folder"))?;
    let path = directory.path().join(format!("completions.{suffix}"));
    std::fs::write(&path, script)?;
    let finished = Command::new(program)
        .args(flags)
        .arg(path)
        .current_dir(directory.path())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .output()?;
    let errors = String::from_utf8_lossy(&finished.stderr);
    assert!(
        finished.status.success() && errors.is_empty(),
        "{label}: {errors}"
    );
    let output = String::from_utf8_lossy(&finished.stdout);
    assert_eq!(output.lines().count(), cases.len(), "{label}: {output:?}");
    for ((line, expected), actual) in cases.iter().zip(output.lines()) {
        let expected = expected
            .iter()
            .map(|candidate| expected_candidate(candidate))
            .collect::<Vec<_>>();
        let mut candidates = actual
            .split('\t')
            .filter(|candidate| !candidate.is_empty())
            .map(normalize_candidate)
            .collect::<Vec<_>>();
        candidates.sort_unstable();
        let fish_fuzzy_match = shell == "fish"
            && ((*line == "leynet service print --target systemn" && candidates == ["systemd"])
                || (*line == "leynet service print --target=systemn"
                    && candidates == ["--target=systemd"]));
        assert!(
            candidates == expected || fish_fuzzy_match,
            "{label} completion for {line:?}: expected {expected:?}, got {candidates:?}"
        );
    }
    Ok(())
}

#[test]
fn bash_completions_follow_value_context() -> io::Result<()> {
    // Readline chooses the replacement span independently of COMP_WORDS.
    for (mode, replace_full_word, split_words) in [
        ("bash with default word breaks", false, false),
        ("bash with split COMP_WORDS", false, true),
        ("bash with equals removed from COMP_WORDBREAKS", true, false),
    ] {
        check_completions(
            "bash",
            mode,
            "bash",
            &["--noprofile", "--norc"],
            "sh",
            |candidate| {
                if replace_full_word {
                    candidate
                } else {
                    candidate
                        .strip_prefix("--")
                        .and_then(|option| option.split_once('='))
                        .map_or(candidate, |(_, value)| value)
                }
            },
            |script, line| {
                let trailing = if line.ends_with(' ') { "''" } else { "" };
                // The synthetic array must carry the literal prefix the
                // completion function receives before Bash executes the command.
                let line = line.replace("=~", "='~'");
                writeln!(script, "COMP_WORDS=({line} {trailing})")?;
                if split_words {
                    writeln!(
                        script,
                        r#"words=("${{COMP_WORDS[@]}}")
COMP_WORDS=()
for word in "${{words[@]}}"; do
    case "$word" in
        --*=*)
            COMP_WORDS+=("${{word%%=*}}" =)
            if [[ -n "${{word#*=}}" ]]; then
                COMP_WORDS+=("${{word#*=}}")
            fi
            ;;
        *) COMP_WORDS+=("$word") ;;
    esac
done"#
                    )?;
                }
                writeln!(
                    script,
                    r#"
COMP_CWORD=$((${{#COMP_WORDS[@]}} - 1))
current="${{COMP_WORDS[COMP_CWORD]}}"
if [[ {replace_full_word} == false && ( "$current" == --*=* || "$current" == = ) ]]; then
    current="${{current#*=}}"
fi
_leynet leynet "$current" "${{COMP_WORDS[COMP_CWORD-1]}}"
printf '%s\t' "${{COMPREPLY[@]}}"
printf '\n'"#
                )
            },
        )?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn bash_readline_completes_paths_with_word_breaks() -> io::Result<()> {
    check_readline_completions("bash")
}

#[cfg(unix)]
#[test]
#[ignore = "requires zsh and python3, run via infra/scripts/check-boundaries.sh"]
fn zsh_readline_completions_follow_named_directories() -> io::Result<()> {
    check_readline_completions("zsh")
}

#[cfg(unix)]
fn check_readline_completions(shell: &str) -> io::Result<()> {
    use std::io::{Seek, Write as _};

    let generated = Command::new(env!("CARGO_BIN_EXE_leynet"))
        .args(["completions", shell])
        .output()?;
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let mut script = tempfile::tempfile()?;
    script.write_all(&generated.stdout)?;
    script.rewind()?;
    let mut check = Command::new("python3");
    check.args(["-c", include_str!("fixtures/bash_readline.py"), shell]);
    if shell == "bash" {
        check.args([
            env!("CARGO_BIN_EXE_leynet"),
            env!("CARGO_BIN_EXE_leynet-meet"),
        ]);
    }
    let checked = check.stdin(script).output()?;
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "requires fish, run via infra/scripts/check-boundaries.sh"]
fn fish_completions_follow_value_context() -> io::Result<()> {
    check_completions(
        "fish",
        "fish",
        "fish",
        &["--no-config"],
        "fish",
        |candidate| candidate,
        |script, line| {
            writeln!(
                script,
                r#"printf '%s\t' (complete -C "{line}" | string replace -r '\t.*' '')
printf '\n'"#
            )
        },
    )
}

#[test]
#[ignore = "requires pwsh, run via infra/scripts/check-boundaries.sh"]
fn powershell_completions_follow_value_context() -> io::Result<()> {
    check_completions(
        "powershell",
        "powershell",
        "pwsh",
        &["-NoProfile", "-NonInteractive", "-File"],
        "ps1",
        |candidate| candidate,
        |script, line| {
            writeln!(
                script,
                r#"$line = "{line}"
$matches = ([CommandCompletion]::CompleteInput($line, $line.Length, $null)).CompletionMatches
foreach ($entry in $matches) {{
    if ($entry.ToolTip -ceq 'No matching LeyNet values' -and $entry.CompletionText -cne $line.Split(' ')[-1]) {{
        throw "Completing $line changed the input to $($entry.CompletionText)"
    }}
}}
($matches | Where-Object ToolTip -cne 'No matching LeyNet values').CompletionText -join "`t""#
            )
        },
    )
}
