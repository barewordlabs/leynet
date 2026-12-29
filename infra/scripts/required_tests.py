"""Run named Rust integration cases and verify that every case actually passed."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SHELLS = {
    "fish": "fish_completions_follow_value_context",
    "pwsh": "powershell_completions_follow_value_context",
    "zsh": "zsh_readline_completions_follow_named_directories",
}
TRANSPORT = (
    "a_client_that_still_sends_gets_the_whole_answer",
    "programs_on_both_ends_hear_that_a_connection_broke_off",
    "doctor_confirms_primary_and_backup_ley_net_registrations",
    "doctor_rejects_http_and_closed_ports_in_both_roles",
    "doctor_recognizes_pass_policy_without_using_the_configured_pass",
    "doctor_bounds_a_listener_that_does_not_answer",
    "doctor_distinguishes_an_exhausted_offer_slot_from_a_malformed_reply",
    "doctor_emits_one_json_report_for_unreadable_or_invalid_settings",
)
UNIX_DOCTOR = (
    "doctor_bounds_stalled_local_control_and_recovers",
    "doctor_and_up_share_a_control_socket_beyond_sun_path",
)
WINDOWS = TRANSPORT + (
    "tunnel::tests::a_program_that_does_not_read_hears_that_nobody_listens",
    "completions::tests::completions_follow_the_parser",
    "completions::tests::zsh_keeps_the_action_after_each_argument_label",
    "completions::tests::zsh_completions_preserve_value_arity_and_paths",
    "changed_source_withdraws_a_previous_offer_after_restart",
    "bash_completions_respect_directory_hints",
    "shell_completions_keep_command_context",
    "bash_completions_follow_value_context",
)


def require_passes(log, names):
    # Cargo succeeds on an empty filter, including one missing case in a
    # bigger group. Match whole names and reconcile every harness summary.
    observed = re.findall(r"^test (\S+) \.\.\. ok$", log, re.MULTILINE)
    summaries = [line for line in log.splitlines() if line.startswith("test result:")]
    counts = [re.match(r"test result: ok[.] (\d+) passed; 0 failed; 0 ignored;", line)
              for line in summaries]
    if (not names or len(set(names)) != len(names) or sorted(observed) != sorted(names)
            or not all(counts) or sum(int(match[1]) for match in counts) != len(names)):
        missing = [name for name in names if observed.count(name) != 1]
        raise ValueError(f"required tests did not complete exactly once or totals disagree: {missing}")


def run(options, names, *, ignored=False):
    command = ["cargo", "test", "--locked", *options, "--", "--exact",
               "--color", "never", "--format", "pretty"]
    if ignored:
        command.append("--ignored")
    env = os.environ.copy()
    if names == WINDOWS:
        env["LEYNET_REQUIRE_WINDOWS_SHELLS"] = "1"
    result = subprocess.run([*command, *names], cwd=ROOT, env=env, stdout=subprocess.PIPE,
                            text=True, timeout=600)
    print(result.stdout, flush=True)
    result.check_returncode()
    require_passes(result.stdout, names)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["transport", "shells"])
    parser.add_argument("programs", nargs="*")
    args = parser.parse_args()
    if args.suite == "transport":
        if args.programs:
            parser.error("only shells accepts interpreter names")
        run(["--release", "-p", "leynet-daemon", "--test", "adversarial_cli", "--test", "doctor"],
            TRANSPORT + (() if sys.platform == "win32" else UNIX_DOCTOR))
    else:
        if not args.programs or not set(args.programs) <= SHELLS.keys():
            parser.error("specify one or more of fish, pwsh, zsh")
        run(["--workspace", "--all-features", "--test", "shell_values"],
            [SHELLS[p] for p in args.programs], ignored=True)
