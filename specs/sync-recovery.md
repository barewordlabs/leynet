# Sync recovery qualification

The recovery check runs an existing native `leynet` executable with an IPv4
loopback meeting point on the same host. It uses Python 3.11 or newer and
prints the executable path and SHA-256 to identify the tested build.

Run the default 512-file case for fast feedback, choose a corpus with `--files`,
or run the 100,000-file case for capacity qualification.

```sh
python3 -B infra/scripts/check-sync-recovery.py /path/to/leynet
python3 -B infra/scripts/check-sync-recovery.py /path/to/leynet --files 24000
python3 -B infra/scripts/check-sync-recovery.py /path/to/leynet --large
python3 -B infra/scripts/test-sync-recovery.py
```

The runner creates two disposable profiles and two folders. The paired owner
starts with a flat corpus of distinct binary files, and the member starts
empty. The runner forcibly stops both `leynet up` processes and requires
evidence that the member received some of the corpus before the interruption.
The member must still be missing files when both processes have stopped.

On restart, the same member must finish the replica, with every file matching
the original bytes. The runner edits a file on the member and waits for the
same bytes on the owner. After stopping both processes again, it edits a
different file on the offline owner, restarts both, and waits for the member
to receive it. Both final replicas must contain exactly the expected names and
bytes, allowing LeyNet's own sync state and work files.

Each command and sync wait has a deadline. Both the package and recovery
runners can retry a confirmed LAN bind collision before they receive a join
code. They use a fresh disposable owner and port, up to four attempts in all.
A failed join or a transfer error still fails the check. The default is 30 seconds per wait
through 512 files and 180 seconds for larger corpora. Use `--timeout SECONDS`
on slower hosts. `--work-dir DIR` puts the disposable data on a chosen volume
and requires an existing directory. The large case creates 200,000 small data
files across its two replicas. The runner reaps the clients and removes its
temporary directory before returning, including when a check fails.

A passing run qualifies the selected executable and local filesystem for this
workload. The interruption report counts the complete files present on the
member when the two processes have stopped.

The live edit reports when the new hash appears in the editing client's local
journal and when the receiving client has the file. On Linux, run this to
exercise a quiet 100,000-file replica and require detection in under one
second.

```sh
python3 -B infra/scripts/check-sync-recovery.py /path/to/leynet --large \
  --quiet-seconds 35 --idle-cpu-seconds 35 --max-detection 1
```

Use `--edits N` to test repeated same-size in-place rewrites.
The runner selects distinct random indexed files for each member edit and one
additional file for the offline owner edit. Each live edit starts after the
configured quiet interval. After the final restart, the runner verifies all
edits and the rest of the corpus byte for byte on both replicas.

On macOS and Linux, the idle CPU sample precedes the first live edit and reports
CPU time and average usage as a percentage of one core for each client.
`--max-fds` checks open descriptors per client at both ends of the idle CPU window, or once
before the edit when there is no CPU window. It also checks once before each
subsequent live edit. A configured budget requires a complete sample for
each client. For example, run a 24,000-file workload with three live edits,
subsecond local detection, and explicit resource budgets.

```sh
python3 -B infra/scripts/check-sync-recovery.py /path/to/leynet --files 24000 \
  --edits 3 --quiet-seconds 35 --idle-cpu-seconds 35 --max-detection 1 \
  --max-fds 256 --max-idle-cpu-percent 5
```

On macOS, FSEvents and periodic reconciliation cover all synced folders.
The client also uses direct file watching for folders that fit in a shared
budget of 1,024 descriptors per process. Direct watching keeps one descriptor
open for each indexed file and covers a folder only when its full set fits.
For both the process and system limits, the client reserves one eighth of
capacity or at least 64 descriptors for other activity.

When a folder has more than 1,024 live files and direct watching cannot cover
it, LeyNet checks for a recursive APFS change counter. On a supported volume
it asks the system `apfs.util -M` to enable directory statistics once on
the user-owned sync root. This can take a few seconds on a populated folder.
The setting persists on that directory after sync stops. To prevent LeyNet
from enabling it, set `LEYNET_SYNC_APFS_STATS=0` before starting `leynet up`.
LeyNet can still read an existing counter.

If a temporary I/O error prevents setup, LeyNet retries after 125 ms and
doubles the delay on repeated errors up to 30 seconds. An unsupported
counter ends the attempt. The watcher normally checks that one counter
every 125 ms. A change prompts
a bulk metadata comparison in the directories already visited by sync. The
watcher reads one directory at a time and backs off under sustained changes.
Only indexed paths whose identity or change time differs go through the usual
path checks and content verification. The ordinary scan still handles moves,
new names and deletions. An unsupported volume, a hard link attributed to
another tree or a missed notification can leave the edit for reconciliation.

To qualify the default macOS path, leave both environment variables unset and
repeat the 24,000-file command above with `--files 100000 --timeout 600`.
The descriptor budget is per client and the CPU budget is a percentage of one core.

Set `LEYNET_SYNC_WATCH_FILES` on a macOS `leynet up` process to opt into a
larger shared direct-watch budget. Set it to `0` to disable direct watching.
The per-folder limit is 100,000 indexed files, and OS capacity may reduce
the effective budget. The run below requests direct watching on both test
processes and can hold around 200,000 file descriptors across them.

```sh
LEYNET_SYNC_WATCH_FILES=100000 python3 -B infra/scripts/check-sync-recovery.py /path/to/leynet --large \
  --quiet-seconds 35 --idle-cpu-seconds 35 --max-detection 1
```

## Check a rolling upgrade

To qualify two compatible builds, add `--previous /path/to/older/leynet`.
Use distinct local executables whose provenance you have already verified.
The runner checks their hashes, pairs using the older CLI and transfers a
262,151-byte file in each direction with both old, each side upgraded
individually and both upgraded. Each version must open both transfer
journals. The interrupted folder test then runs on the current CLI with
those same profiles. Two builds of one version exercise build compatibility
only. Record both version numbers for a release-to-release claim.
