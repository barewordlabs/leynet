//! Shell completion scripts for bash, zsh, fish, and PowerShell with zero extra dependencies.

use clap::ValueEnum;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

pub fn generate(shell: Shell) -> &'static str {
    match shell {
        Shell::Bash => BASH,
        Shell::Zsh => ZSH,
        Shell::Fish => FISH,
        Shell::Powershell => POWERSHELL,
    }
}

const BASH: &str = r#"_leynet_completions() {
    local cur prev cmd sub
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    case "$prev" in
        --home|--inbox)
            COMPREPLY=( $(compgen -d -- "$cur") )
            return 0
            ;;
        --target)
            COMPREPLY=( $(compgen -W "launchd systemd windows" -- "$cur") )
            return 0
            ;;
    esac

    local i=1
    while [[ $i -lt $COMP_CWORD ]]; do
        case "${COMP_WORDS[$i]}" in
            --home|--profile)
                i=$((i + 2))
                ;;
            -*)
                i=$((i + 1))
                ;;
            *)
                if [[ -z "$cmd" ]]; then
                    cmd="${COMP_WORDS[$i]}"
                elif [[ -z "$sub" ]]; then
                    sub="${COMP_WORDS[$i]}"
                fi
                i=$((i + 1))
                ;;
        esac
    done

    if [[ -z "$cmd" ]]; then
        COMPREPLY=( $(compgen -W "create invite join status rename remove send transfers resume cancel pipe up relay doctor config leave grants services profiles key service completions --home --profile --help --version" -- "$cur") )
        return 0
    fi

    case "$cmd" in
        create)
            COMPREPLY=( $(compgen -W "--meeting --lan --stun --backup-relay --port-map --offline-hours --protect --home --profile --help" -- "$cur") )
            ;;
        invite)
            COMPREPLY=( $(compgen -W "--name --yes --qr --link --ttl --only --home --profile --help" -- "$cur") )
            ;;
        join)
            COMPREPLY=( $(compgen -W "--stun --backup-relay --port-map --protect --home --profile --help" -- "$cur") )
            ;;
        status|services)
            COMPREPLY=( $(compgen -W "--json --wait --home --profile --help" -- "$cur") )
            ;;
        grants)
            COMPREPLY=( $(compgen -W "--json --home --profile --help" -- "$cur") )
            ;;
        remove|leave)
            COMPREPLY=( $(compgen -W "--yes --home --profile --help" -- "$cur") )
            ;;
        send)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "--home --profile --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -f -- "$cur") )
            fi
            ;;
        pipe)
            COMPREPLY=( $(compgen -W "--listen --name --allow --home --profile --help" -- "$cur") )
            ;;
        up)
            COMPREPLY=( $(compgen -W "--inbox --max-file-mib --max-pending-mib --share --forward --sync --share-proxy --proxy-egress --socks --http --allow --home --profile --help" -- "$cur") )
            ;;
        relay)
            COMPREPLY=( $(compgen -W "--none --home --profile --help" -- "$cur") )
            ;;
        doctor)
            COMPREPLY=( $(compgen -W "--json --home --profile --help" -- "$cur") )
            ;;
        config)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "show set" -- "$cur") )
            elif [[ "$sub" == "show" ]]; then
                COMPREPLY=( $(compgen -W "--json --home --profile" -- "$cur") )
            elif [[ "$sub" == "set" ]]; then
                COMPREPLY=( $(compgen -W "--port-map --stun --no-stun --offline-hours --backup-relay --no-backup-relay --home --profile" -- "$cur") )
            fi
            ;;
        profiles)
            COMPREPLY=( $(compgen -W "--json --home --help" -- "$cur") )
            ;;
        key)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "protect rotate status" -- "$cur") )
            fi
            ;;
        service)
            if [[ -z "$sub" ]]; then
                COMPREPLY=( $(compgen -W "print install uninstall status" -- "$cur") )
            elif [[ "$sub" == "print" ]]; then
                COMPREPLY=( $(compgen -W "--inbox --max-file-mib --max-pending-mib --share --forward --sync --share-proxy --proxy-egress --socks --http --allow --target --home --profile" -- "$cur") )
            elif [[ "$sub" == "install" ]]; then
                COMPREPLY=( $(compgen -W "--inbox --max-file-mib --max-pending-mib --share --forward --sync --share-proxy --proxy-egress --socks --http --allow --no-start --home --profile" -- "$cur") )
            fi
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") )
            ;;
        *)
            COMPREPLY=( $(compgen -W "--home --profile --help" -- "$cur") )
            ;;
    esac
}
complete -F _leynet_completions leynet
"#;

const ZSH: &str = r#"#compdef leynet

_leynet() {
    local -a commands
    commands=(
        'create:Start a new network that this device owns'
        'invite:Show a one-time code and wait for one device to join'
        'join:Join a network using a one-time code or leynet://pair/ link'
        'status:List devices and how each one is connected'
        'rename:Rename a device (owner only)'
        'remove:Remove a device and refuse it from now on (owner only)'
        'send:Send files or folders to a device running leynet up --inbox'
        'transfers:List files that have not arrived yet'
        'resume:Continue unfinished file transfers'
        'cancel:Forget an outgoing transfer or discard an idle incoming partial'
        'pipe:Stream stdin/stdout directly to another device across NATs'
        'up:Stay connected, receive files, sync folders, share services and proxies'
        'relay:Show or change the backup relay of this device'
        'doctor:Check this device setup and connection'
        'config:View or update settings for this device profile'
        'leave:Remove this device local network state and key'
        'grants:List active scoped or time-limited guest grants'
        'services:Discover shared services across online devices'
        'profiles:List configured LeyNet profiles'
        'key:Inspect or encrypt this device saved identity key'
        'service:Generate or manage a user background service for leynet up'
        'completions:Print shell completion scripts'
    )

    _arguments -C \
        '--home[Path to LeyNet home directory]:directory:_files -/' \
        '--profile[Named profile under LeyNet folder]:name:' \
        '1:command:->cmd' \
        '*::args:->args'

    case "$state" in
        cmd)
            _describe 'leynet command' commands
            ;;
        args)
            case "$words[1]" in
                create)
                    _arguments '--meeting[Meeting point host]:host:' '--lan[Local address, IP or IP:PORT]::addr:' '--stun[STUN HOST:PORT]:addr:' '--backup-relay[Backup relay host]:host:' '--port-map[Enable LAN gateway port mapping]' '--offline-hours[Offline window hours]:hours:' '--protect[Encrypt device key with passphrase]'
                    ;;
                invite)
                    _arguments '--name[Name for new device]:name:' '--yes[Approve without asking]' '--qr[Show QR code on stderr]' '--link[Print leynet://pair/ link]' '--ttl[Auto-revoke guest after duration]:duration:' '*--only[Restrict guest to service/capability]:service:'
                    ;;
                join)
                    _arguments '--stun[STUN HOST:PORT]:addr:' '--backup-relay[Backup relay host]:host:' '--port-map[Enable LAN gateway port mapping]' '--protect[Encrypt device key with passphrase]'
                    ;;
                status|services)
                    _arguments '--json[JSON output]' '--wait[Seconds to wait]:seconds:'
                    ;;
                grants|doctor)
                    _arguments '--json[JSON output]'
                    ;;
                config)
                    _values 'config action' 'show[Show profile settings]' 'set[Update profile settings]'
                    ;;
                send)
                    _arguments '1:device:' '*:file or folder:_files'
                    ;;
                pipe)
                    _arguments '--listen[Wait for incoming pipe]' '--name[Pipe stream name]:name:' '*--allow[Allow device]:device:' '1:device:'
                    ;;
                up)
                    _arguments '--inbox[Save incoming files in folder]:folder:_files -/' '--max-file-mib[Max single file MiB]:mib:' '--max-pending-mib[Max pending MiB]:mib:' '*--share[Share NAME=HOST:PORT]:spec:' '*--forward[Forward a port, PORT=DEVICE/NAME]:spec:' '*--sync[Sync NAME=DIR]:spec:' '--share-proxy[Share SOCKS5 proxy]' '--proxy-egress[SOCKS5 egress policy]:policy:(lan internet any)' '*--socks[Forward SOCKS5, PORT=DEVICE]:spec:' '--http[HTTP host proxy, PORT or ADDRESS:PORT]:addr:' '*--allow[Allow device]:device:'
                    ;;
                key)
                    _values 'key action' 'protect[Encrypt identity.key into identity.enc]' 'rotate[Change passphrase on identity.enc]' 'status[Show key protection status]'
                    ;;
                service)
                    _values 'service action' 'print[Print service definition]' 'install[Install user background service]' 'uninstall[Remove user background service]' 'status[Check service status]'
                    ;;
                completions)
                    _values 'shell' bash zsh fish powershell
                    ;;
            esac
            ;;
    esac
}

compdef _leynet leynet
"#;

const FISH: &str = r#"# Fish completions for leynet
set -l leynet_cmds create invite join status rename remove send transfers resume cancel pipe up relay doctor config leave grants services profiles key service completions

complete -c leynet -l home -r -a "(__fish_complete_directories)" -d "LeyNet home folder"
complete -c leynet -l profile -r -d "Named LeyNet profile"

complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a create -d "Start a new network"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a invite -d "Show a one-time invitation code"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a join -d "Join a network"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a status -d "List devices and connections"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a rename -d "Rename a device"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a remove -d "Remove a device"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a send -d "Send files or folders"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a transfers -d "List unfinished transfers"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a resume -d "Continue unfinished transfers"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a cancel -d "Cancel a transfer"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a pipe -d "Stream stdin/stdout to another device"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a up -d "Stay connected and serve"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a relay -d "Show or change backup relay"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a doctor -d "Check setup and connectivity"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a config -d "View or update profile settings"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a leave -d "Remove local network state"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a grants -d "List active guest grants"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a services -d "Discover shared services"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a profiles -d "List configured profiles"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a key -d "Inspect or encrypt identity key"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a service -d "Manage background service"
complete -c leynet -n "not __fish_seen_subcommand_from $leynet_cmds" -a completions -d "Print shell completions"

complete -c leynet -n "__fish_seen_subcommand_from create" -l meeting -r -d "Meeting point host"
complete -c leynet -n "__fish_seen_subcommand_from create" -l lan -d "Private LAN IP[:PORT]"
complete -c leynet -n "__fish_seen_subcommand_from create" -l stun -r -d "STUN HOST:PORT"
complete -c leynet -n "__fish_seen_subcommand_from create" -l backup-relay -r -d "Backup relay host"
complete -c leynet -n "__fish_seen_subcommand_from create" -l offline-hours -r -d "Offline window hours"
complete -c leynet -n "__fish_seen_subcommand_from create" -l protect -d "Encrypt key with passphrase"

complete -c leynet -n "__fish_seen_subcommand_from invite" -l name -r -d "Device name"
complete -c leynet -n "__fish_seen_subcommand_from invite" -l yes -d "Approve without prompting"
complete -c leynet -n "__fish_seen_subcommand_from invite" -l qr -d "Show terminal QR code"
complete -c leynet -n "__fish_seen_subcommand_from invite" -l link -d "Print leynet://pair/ link"

complete -c leynet -n "__fish_seen_subcommand_from join" -l stun -r -d "STUN HOST:PORT"
complete -c leynet -n "__fish_seen_subcommand_from join" -l backup-relay -r -d "Backup relay host"
complete -c leynet -n "__fish_seen_subcommand_from join" -l protect -d "Encrypt key with passphrase"

complete -c leynet -n "__fish_seen_subcommand_from status" -l json -d "JSON output"
complete -c leynet -n "__fish_seen_subcommand_from status" -l wait -r -d "Seconds to wait"

complete -c leynet -n "__fish_seen_subcommand_from pipe" -l listen -d "Wait for incoming pipe"
complete -c leynet -n "__fish_seen_subcommand_from pipe" -l name -r -d "Stream name"
complete -c leynet -n "__fish_seen_subcommand_from pipe" -l allow -r -d "Allow device"

complete -c leynet -n "__fish_seen_subcommand_from up" -l inbox -r -a "(__fish_complete_directories)" -d "Inbox directory"
complete -c leynet -n "__fish_seen_subcommand_from up" -l share -r -d "Share NAME=HOST:PORT"
complete -c leynet -n "__fish_seen_subcommand_from up" -l forward -r -d "Forward [ADDR:]PORT=DEVICE/NAME"
complete -c leynet -n "__fish_seen_subcommand_from up" -l sync -r -d "Sync NAME=DIR"
complete -c leynet -n "__fish_seen_subcommand_from up" -l share-proxy -d "Offer SOCKS5 proxy"
complete -c leynet -n "__fish_seen_subcommand_from up" -l proxy-egress -r -a "lan internet any" -d "SOCKS5 egress policy"
complete -c leynet -n "__fish_seen_subcommand_from up" -l socks -r -d "Expose remote SOCKS5 proxy"
complete -c leynet -n "__fish_seen_subcommand_from up" -l http -r -d "HTTP host proxy [ADDR:]PORT"
complete -c leynet -n "__fish_seen_subcommand_from up" -l allow -r -d "Allow device"

complete -c leynet -n "__fish_seen_subcommand_from profiles" -l json -d "JSON output"
complete -c leynet -n "__fish_seen_subcommand_from doctor" -l json -d "JSON output"
complete -c leynet -n "__fish_seen_subcommand_from config" -a "show set"
complete -c leynet -n "__fish_seen_subcommand_from key" -a "protect rotate status"
complete -c leynet -n "__fish_seen_subcommand_from service" -a "print install uninstall status"
complete -c leynet -n "__fish_seen_subcommand_from completions" -a "bash zsh fish powershell"
"#;

const POWERSHELL: &str = r#"Register-ArgumentCompleter -Native -CommandName leynet -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = @('create','invite','join','status','rename','remove','send','transfers','resume','cancel','pipe','up','relay','doctor','config','leave','grants','services','profiles','key','service','completions')
    $tokens = $commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text }
    $cmd = $tokens | Where-Object { $_ -in $commands } | Select-Object -First 1
    $candidates = switch ($cmd) {
        $null { $commands + @('--home','--profile','--help','--version') }
        'create' { @('--meeting','--lan','--stun','--backup-relay','--port-map','--offline-hours','--protect') }
        'invite' { @('--name','--yes','--qr','--link','--ttl','--only') }
        'join' { @('--stun','--backup-relay','--port-map','--protect') }
        'status' { @('--json','--wait') }
        'services' { @('--json','--wait') }
        'grants' { @('--json') }
        'doctor' { @('--json') }
        'config' { @('show','set','--json','--port-map','--stun','--no-stun','--offline-hours','--backup-relay','--no-backup-relay') }
        'remove' { @('--yes') }
        'leave' { @('--yes') }
        'pipe' { @('--listen','--name','--allow') }
        'up' { @('--inbox','--max-file-mib','--max-pending-mib','--share','--forward','--sync','--share-proxy','--proxy-egress','--socks','--http','--allow') }
        'relay' { @('--none') }
        'profiles' { @('--json') }
        'key' { @('protect','rotate','status') }
        'service' { @('print','install','uninstall','status','--target','--no-start','--inbox','--share','--forward','--sync','--share-proxy','--proxy-egress','--socks','--http','--allow') }
        'completions' { @('bash','zsh','fish','powershell') }
        default { @('--home','--profile','--help') }
    }
    $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    const COMMANDS: &str = "create invite join status rename remove send transfers resume cancel pipe up relay doctor config leave grants services profiles key service completions";

    #[test]
    fn generates_completions_for_every_shell_and_command() {
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::Powershell] {
            let script = generate(shell);
            assert!(!script.is_empty());
            for cmd in COMMANDS.split_whitespace() {
                assert!(script.contains(cmd), "{shell:?} missing {cmd}");
            }
        }
    }

    /// zsh ends a description at the first closing bracket. It refuses an option
    /// with more behind it, and then completes nothing for the whole command.
    #[test]
    fn zsh_accepts_every_description() {
        let specs = ZSH
            .lines()
            .flat_map(|line| line.split('\'').skip(1).step_by(2));
        let described: Vec<_> = specs.filter_map(|spec| spec.split_once('[')).collect();
        assert!(described.len() > 40, "{}", described.len());
        for (option, rest) in described {
            let (text, action) = rest.split_once(']').unwrap();
            let ended = action.is_empty() || action.starts_with(':');
            assert!(ended && !text.contains('['), "{option}[{rest}");
        }
    }
}
