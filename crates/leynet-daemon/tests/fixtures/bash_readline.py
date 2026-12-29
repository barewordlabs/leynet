import json
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


CASES = [
    ("up --inbox=eq=di\tchild", ["up", "--inbox=eq=dir/child"]),
    ("up --inbox eq=di\tchild", ["up", "--inbox", "eq=dir/child"]),
    ("up --inbox=eq\tchild", ["up", "--inbox=eq=dir/child"]),
    ("up --inbox two==\tchild", ["up", "--inbox", "two==other/child"]),
    ("up --inbox=:=di\tchild", ["up", "--inbox=:=dir/child"]),
    ("up --inbox =lead\tchild", ["up", "--inbox", "=leading/child"]),
    ("up --inbox colon:di\tchild", ["up", "--inbox", "colon:dir/child"]),
    ("up --inbox='spaced:path di\tchild", ["up", "--inbox=spaced:path dir/child"]),
    (r"up --inbox spaced:path\ di" + "\tchild", ["up", "--inbox", "spaced:path dir/child"]),
    ("up --inbox eq=dir/ne\tchild", ["up", "--inbox", "eq=dir/nested/child"]),
    ("send owner -- eq=dir/ne\tchild", ["send", "owner", "--", "eq=dir/nested/child"]),
    ("send owner note:=fi\tlast", ["send", "owner", "note:=file.txt", "last"]),
    (
        "service --home=eq=dir print --target=sys\t--json",
        ["service", "--home=eq=dir", "print", "--target=systemd", "--json"],
    ),
    ('"config" se\t--port-map false', ["config", "set", "--port-map", "false"]),
    (r"confi\g se" + "\t--port-map false", ["config", "set", "--port-map", "false"]),
    (
        'service "--home" "eq=dir" print --target=sys\t--json',
        ["service", "--home", "eq=dir", "print", "--target=systemd", "--json"],
    ),
    ("up --inbox ./~/literal-fol\tchild", ["up", "--inbox", "./~/literal-folder/child"]),
    ("up --inbox=~old/literal-fol\tchild", ["up", "--inbox=~old/literal-folder/child"]),
    (r"up --inbox \~/home-fol" + "\tchild", ["up", "--inbox", "~/home-folder/child"]),
    ('up --inbox "~/home-fol\tchild', ["up", "--inbox", "~/home-folder/child"]),
    ("up --inbox=~/home-fol\tchild", ["up", "--inbox=~/home-folder/child"]),
    ("up --inbox='~/home-fol\tchild", ["up", "--inbox=~/home-folder/child"]),
    ("up --inbox 日本語:資\tchild", ["up", "--inbox", "日本語:資料/child"]),
    ("up --inbox 'apostro\tchild", ["up", "--inbox", "apostro'phe/child"]),
    ('up --inbox "excite\tchild', ["up", "--inbox", "excite!folder/child"]),
    ('up --inbox "excite!f\tchild', ["up", "--inbox", "excite!folder/child"]),
    (r"up --inbox excite\!f" + "\tchild", ["up", "--inbox", "excite!folder/child"]),
    ("up --inbox multiline\tchild", ["up", "--inbox", "multiline\nfolder/child"]),
    ("up --inbox multiline\tne\tchild", ["up", "--inbox", "multiline\nfolder/nested/child"]),
    ('up --inbox "multiline\tchild', ["up", "--inbox", "multiline\nfolder/child"]),
    ("up --sync=notes=multiline\tchild", ["up", "--sync=notes=multiline\nfolder/child"]),
    ("send owner -- lines\tlast", ["send", "owner", "--", "lines\nfile.txt", "last"]),
]

CONTROL_DIRECTORIES = [
    ("tab", "tab\tfolder"),
    ("controls", "controls\a\b\x1b\f\r\vfolder"),
    ("mixed", "mixed\x01\x7f'\"\\!$()folder"),
]

SYNC_CASES = [
    ("up --sync notes=notes-b\tchild", ["up", "--sync", "notes=notes-backup/child"]),
    ("up --sync=notes=notes-b\tchild", ["up", "--sync=notes=notes-backup/child"]),
    (
        "service print --sync notes=two==ot\tchild",
        ["service", "print", "--sync", "notes=two==other/child"],
    ),
    (
        "service install --sync=notes==lead\tchild",
        ["service", "install", "--sync=notes==leading/child"],
    ),
    ("up --sync notes=~/home-fol\tchild", ["up", "--sync", "notes=~/home-folder/child"]),
    ("up --sync=notes=~\thome-folder/child", ["up", "--sync=notes=~/home-folder/child"]),
    ("up --sync notes=~old/literal-fol\tchild", ["up", "--sync", "notes=~old/literal-folder/child"]),
    ("up --sync notes=./~/literal-fol\tchild", ["up", "--sync", "notes=./~/literal-folder/child"]),
    ("up --sync=notes='spaced:path di\tchild", ["up", "--sync=notes=spaced:path dir/child"]),
    ("up --sync=notes=colon:di\tchild", ["up", "--sync=notes=colon:dir/child"]),
    ("up --sync notes=日本語:資\tchild", ["up", "--sync", "notes=日本語:資料/child"]),
    ("up --sync notes\tlast", ["up", "--sync", "noteslast"]),
    ("up --sync=notes\tlast", ["up", "--sync=noteslast"]),
    ("up --sync notes=sample\tlast", ["up", "--sync", "notes=samplelast"]),
]


def check(shell, work, home, word_breaks, zsh=False, cli=None, profile=None):
    pid, tty = pty.fork()
    if pid == 0:
        os.chdir(work)
        os.execve(
            shell,
            [shell, "-f", "-i"] if zsh else [shell, "--noprofile", "--norc", "-i"],
            {
                "PATH": os.defpath,
                "HOME": str(home),
                "TERM": "dumb",
                "LC_ALL": "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
                "HISTFILE": os.devnull,
                "INPUTRC": os.devnull,
                "PS1": "LEYNET> ",
                "LEYNET_HOME": str(work / "leynet-home"),
                "LEYNET_TEST_BIN": cli or "",
            },
        )

    def read_until(marker, failure=None):
        captured = b""
        deadline = time.monotonic() + 5
        while marker not in captured:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([tty], [], [], remaining)[0]:
                raise TimeoutError((failure, marker, captured))
            chunk = os.read(tty, 4096)
            if not chunk:
                raise EOFError((failure, marker, captured))
            captured += chunk
        return captured

    def send(line):
        os.write(tty, (line + "\n").encode())

    try:
        read_until(b"LEYNET> ")
        init_completion = "autoload -U compinit; compinit -D; " if zsh else ""
        send(
            "leynet() { printf 'LEYNET ARGV'; printf ' [%s]' \"$@\"; printf ' LEYNET DONE\\n'; }; "
            f"{init_completion}source ./completion.sh && {word_breaks} && echo LEYNET READY"
        )
        read_until(b"\r\nLEYNET READY\r\n")
        home_child = str(home / "home-folder" / "child")
        bash_cases = [
            *CASES,
            ("up --inbox ~\thome-folder/child", ["up", "--inbox", home_child]),
            ("up --inbox ~/home-fol\tchild", ["up", "--inbox", home_child]),
            ("send owner -- ~/home-fol\tchild", ["send", "owner", "--", home_child]),
        ]
        bash_cases += [
            (f"up --inbox {prefix}\tne\tchild", ["up", "--inbox", f"{path}/nested/child"])
            for prefix, path in CONTROL_DIRECTORIES
        ]
        cases = SYNC_CASES if zsh else [*bash_cases, *SYNC_CASES]
        for line, expected in cases:
            send("leynet " + line)
            captured = read_until(b" LEYNET DONE\r\n", (shell, word_breaks, line))
            actual = captured.split(b"LEYNET ARGV ", 1)[1].split(b" LEYNET DONE", 1)[0]
            want = " ".join(f"[{argument}]" for argument in expected).replace("\n", "\r\n").encode()
            # Bash can expand an unquoted ~/ after a name and equals sign.
            # LeyNet resolves the same home path if the shell passes ~/ through.
            expanded = want if zsh else want.replace(b"=~/", f"={home}/".encode())
            assert actual in (want, expanded), (shell, word_breaks, line, want, actual)

        if cli is not None:
            send(
                'leynet() { "$LEYNET_TEST_BIN" "$@"; printf "LEYNET EXIT [%s] LEYNET RAN\\n" "$?"; }; '
                "echo LEYNET CLI READY"
            )
            read_until(b"\r\nLEYNET CLI READY\r\n")
            for action, filename in [
                (
                    'create --meeting meet.example.com --meeting-pass="~/meeting-p\t',
                    "meeting-pass.txt",
                ),
                ("config set --meeting-pass '~/updated p\t", "updated pass.txt"),
                ('config set --meeting-pass="~/switch!\t', "switch!\nrelay.txt"),
                ("config set --meeting-pass ~/tab\tpa\t", "tab\tfolder/pass.txt"),
            ]:
                line = f"leynet --profile {profile} {action}"
                send(line)
                captured = read_until(b" LEYNET RAN\r\n")
                assert b"\r\nLEYNET EXIT [0] LEYNET RAN\r\n" in captured, (line, captured)
                path = work / "leynet-home" / "profiles" / profile / "settings.json"
                with path.open() as file:
                    stored = json.load(file)["meeting_pass"]
                if stored != (home / filename).read_text().strip():
                    raise AssertionError(f"{line!r} did not save the completed pass")
    finally:
        os.close(tty)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "bash"
    cli, meet = sys.argv[2:] if len(sys.argv) > 2 else (None, None)
    shell = shutil.which(name)
    if shell is None:
        sys.exit(f"The PTY completion check requires {name}")
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        home = work / "home with spaces"
        (home / "home-folder").mkdir(parents=True)
        if meet is not None:
            key = work / "pass.key"
            subprocess.run([meet, "new-pass-key", str(key)], capture_output=True, check=True)
            for filename, holder in [
                ("meeting-pass.txt", "create"),
                ("updated pass.txt", "update"),
                ("switch!\nrelay.txt", "switch"),
                ("tab\tfolder/pass.txt", "tab"),
            ]:
                path = home / filename
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("wb") as file:
                    subprocess.run(
                        [meet, "new-pass", "--key", str(key), "--for", holder, "--days", "1"],
                        stdout=file, stderr=subprocess.PIPE, check=True,
                    )
        (work / "completion.sh").write_bytes(sys.stdin.buffer.read())
        for path in (
            "eq=dir/nested",
            "two==other",
            ":=dir",
            "=leading",
            "colon:dir",
            "spaced:path dir",
            "~/literal-folder",
            "~old/literal-folder",
            "notes-backup",
            "notes=not-a-sync-name",
            "日本語:資料",
            "apostro'phe",
            "excite!folder",
            "multiline\nfolder/nested",
        ):
            (work / path).mkdir(parents=True)
        for _, path in CONTROL_DIRECTORIES:
            (work / path / "nested").mkdir(parents=True)
        (work / "note:=file.txt").touch()
        (work / "lines\nfile.txt").touch()
        (work / "sample.txt").touch()
        word_breaks = ["true"] if name == "zsh" else [
            "true",
            "COMP_WORDBREAKS=${COMP_WORDBREAKS//=/}",
            "COMP_WORDBREAKS=${COMP_WORDBREAKS//:/}",
            'COMP_WORDBREAKS="${COMP_WORDBREAKS}/"',
        ]
        for index, breaks in enumerate(word_breaks):
            check(shell, work, home, breaks, zsh=name == "zsh", cli=cli, profile=f"bash-{index}")
