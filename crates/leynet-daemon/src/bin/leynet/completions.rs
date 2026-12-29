//! Generate every shell script from the same parser that handles the command.
use std::any::TypeId;
use std::collections::BTreeSet;
use std::io::{self, Write};

use clap::{CommandFactory, ValueEnum, ValueHint};
use clap_complete::{Generator, shells};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

// Zsh _arguments uses colons as field separators. Clap's display names
// (for example IP[:PORT]) are inserted verbatim into that field. Remove
// those placeholders so zsh can still read the completion action.
fn zsh_labels(command: clap::Command) -> clap::Command {
    command
        .mut_args(|arg| {
            if arg
                .get_value_names()
                .is_some_and(|names| names.iter().any(|name| name.contains(':')))
            {
                arg.value_name(None)
            } else {
                arg
            }
        })
        .mut_subcommands(zsh_labels)
}

fn option_names(arg: &clap::Arg) -> impl Iterator<Item = String> {
    let longs = arg.get_long_and_visible_aliases().unwrap_or_default();
    let shorts = arg.get_short_and_visible_aliases().unwrap_or_default();
    longs
        .into_iter()
        .map(|name| format!("--{name}"))
        .chain(shorts.into_iter().map(|name| format!("-{name}")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueArity {
    Flag,
    Optional,
    Required,
}

enum Candidates {
    Choices(Vec<clap::builder::PossibleValue>),
    NamedDirectory,
    Directories,
    Paths,
    Default,
}

struct Argument<'a> {
    arg: &'a clap::Arg,
    arity: ValueArity,
    max_values: usize,
    candidates: Candidates,
}

impl<'a> Argument<'a> {
    fn new(arg: &'a clap::Arg) -> Self {
        let (min_values, max_values) = arg
            .get_num_args()
            .map_or((0, 0), |range| (range.min_values(), range.max_values()));
        let arity = match (min_values, max_values) {
            (_, 0) => ValueArity::Flag,
            (0, _) => ValueArity::Optional,
            _ => ValueArity::Required,
        };
        let choices = arg
            .get_possible_values()
            .into_iter()
            .filter(|value| !value.is_hide_set())
            .collect::<Vec<_>>();
        let candidates = match arg.get_value_hint() {
            // SyncSpec parses NAME=DIR. Completing the whole value as a path
            // would look for an entry whose name starts with NAME=.
            _ if arg.get_value_parser().type_id() == TypeId::of::<super::sync::SyncSpec>() => {
                Candidates::NamedDirectory
            }
            _ if !choices.is_empty() => Candidates::Choices(choices),
            ValueHint::DirPath => Candidates::Directories,
            ValueHint::AnyPath | ValueHint::FilePath => Candidates::Paths,
            _ => Candidates::Default,
        };
        Self {
            arg,
            arity,
            max_values,
            candidates,
        }
    }
}

struct CompletionCommand<'a> {
    command: &'a clap::Command,
    arguments: Vec<Argument<'a>>,
    children: Vec<Self>,
}

impl<'a> CompletionCommand<'a> {
    fn new(command: &'a clap::Command) -> Self {
        Self {
            command,
            arguments: command.get_arguments().map(Argument::new).collect(),
            children: command.get_subcommands().map(Self::new).collect(),
        }
    }

    fn positionals(&self) -> impl Iterator<Item = (&Argument<'a>, usize)> {
        self.arguments
            .iter()
            .filter_map(|argument| argument.arg.get_index().map(|index| (argument, index)))
    }

    fn named_directory_options(&self, options: &mut BTreeSet<String>) {
        for arg in &self.arguments {
            if matches!(arg.candidates, Candidates::NamedDirectory) {
                options.extend(option_names(arg.arg));
            }
        }
        for child in &self.children {
            child.named_directory_options(options);
        }
    }

    fn positional_limit(&self) -> Option<usize> {
        if !self.positionals().any(|(arg, _)| {
            !arg.arg.is_hide_set() && matches!(arg.candidates, Candidates::Choices(_))
        }) {
            return None;
        }
        self.positionals()
            .try_fold(0usize, |limit, (arg, _)| limit.checked_add(arg.max_values))
            .filter(|&limit| limit < usize::MAX)
    }
}

fn generated(generator: impl Generator, command: &clap::Command) -> io::Result<String> {
    let mut bytes = Vec::new();
    generator.try_generate(command, &mut bytes)?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

fn split_template<'a>(script: &'a str, marker: &str) -> io::Result<(&'a str, &'a str)> {
    script
        .split_once(marker)
        .ok_or_else(|| io::Error::other("Unexpected clap_complete script format"))
}

fn bash_value(candidates: &Candidates) -> String {
    match candidates {
        Candidates::Choices(choices) => format!(
            r#"COMPREPLY=($(compgen -W "{}" -- "$prefix"))"#,
            choices
                .iter()
                .map(|choice| choice.get_name())
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Candidates::NamedDirectory => r#"_leynet_named_directory "$prefix""#.into(),
        Candidates::Directories => r#"_leynet_paths -d "$prefix""#.into(),
        Candidates::Paths | Candidates::Default => r#"_leynet_paths -f "$prefix""#.into(),
    }
}

#[derive(Default)]
struct BashMetadata {
    required: Vec<String>,
    optional: Vec<String>,
    transitions: Vec<String>,
    candidates: Vec<String>,
    option_values: Vec<String>,
    positionals: Vec<String>,
}

impl BashMetadata {
    fn add(&mut self, command: &CompletionCommand<'_>, path: &str) {
        let mut names = Vec::new();
        for argument in command
            .arguments
            .iter()
            .filter(|arg| !arg.arg.is_positional())
        {
            let options = option_names(argument.arg).collect::<Vec<_>>();
            if argument.arity != ValueArity::Flag && !options.is_empty() {
                let keys = options
                    .iter()
                    .map(|option| format!("{path},{option}"))
                    .collect::<Vec<_>>();
                let action = bash_value(&argument.candidates);
                self.option_values
                    .push(format!("        {}) {action} ;;", keys.join("|")));
                match argument.arity {
                    ValueArity::Optional => self.optional.extend(keys),
                    ValueArity::Required => self.required.extend(keys),
                    ValueArity::Flag => {}
                }
            }
            if !argument.arg.is_hide_set() {
                names.extend(options);
            }
        }
        for child in &command.children {
            let child_path = format!("{path}/{}", child.command.get_name());
            for name in child.command.get_name_and_visible_aliases() {
                if !child.command.is_hide_set() {
                    names.push(name.to_owned());
                }
                self.transitions
                    .push(format!("            {path},{name}) cmd='{child_path}' ;;"));
            }
            self.add(child, &child_path);
        }
        self.candidates.push(format!(
            "        {path}) candidates='{}' ;;",
            names.join(" ")
        ));
        let mut actions = Vec::new();
        for (arg, index) in command
            .positionals()
            .filter(|(arg, _)| !arg.arg.is_hide_set())
        {
            if matches!(arg.candidates, Candidates::Default) {
                continue;
            }
            let comparison = if arg.max_values == usize::MAX {
                "-ge"
            } else {
                "-eq"
            };
            let action = bash_value(&arg.candidates);
            actions.push(format!(
                "            if [[ $2 {comparison} {index} ]]; then\n                {action}\n                return 0\n            fi"
            ));
        }
        if let Some(limit) = command.positional_limit() {
            actions.push(format!("            [[ $2 -gt {limit} ]] && return 0"));
        }
        if !actions.is_empty() {
            self.positionals.push(format!(
                "        {path})\n{}\n            ;;",
                actions.join("\n")
            ));
        }
    }
}

fn bash(command: &CompletionCommand<'_>, out: &mut dyn Write) -> io::Result<()> {
    let mut metadata = BashMetadata::default();
    metadata.add(command, "leynet");
    let required = metadata.required.join("|");
    let optional = metadata.optional.join("|");
    let transitions = metadata.transitions.join("\n");
    let candidates = metadata.candidates.join("\n");
    let option_values = metadata.option_values.join("\n");
    let positionals = metadata.positionals.join("\n");
    write!(
        out,
        r#"_leynet() {{
    local cmd=leynet prefix="$2" previous="$3" candidates insertion='' candidate
    local word token last_cmd takes_value position=1 attached=0 pending=0 options_enabled=1
    COMPREPLY=()
    case "${{COMP_WORDS[COMP_CWORD]}}" in
        --*=*)
            previous="${{COMP_WORDS[COMP_CWORD]%%=*}}"
            attached=1
            # Readline can replace either the full argument or just its value.
            if [[ "$prefix" == "$previous="* ]]; then
                insertion="$previous="
                prefix="${{prefix#*=}}"
            fi
            ;;
        =)
            if [[ -z "${{COMP_LINE-}}" ]]; then
                previous="${{COMP_WORDS[COMP_CWORD-1]}}"
                attached=1
            fi
            ;;
        *)
            if [[ -z "${{COMP_LINE-}}" && $COMP_CWORD -ge 2 && "${{COMP_WORDS[COMP_CWORD-1]}}" == = ]]; then
                previous="${{COMP_WORDS[COMP_CWORD-2]}}"
                attached=1
            fi
            ;;
    esac

    for ((word = 1; word < COMP_CWORD; word++)); do
        token="${{COMP_WORDS[word]}}"
        if [[ $options_enabled -eq 0 ]]; then
            ((position += 1))
            continue
        fi
        case "$token" in
            --) options_enabled=0; continue ;;
            --*=*) continue ;;
        esac
        takes_value=0
        case "$cmd,$token" in
            {required}) takes_value=1 ;;
            {optional})
                if [[ "${{COMP_WORDS[word+1]}}" != -* ]]; then
                    takes_value=1
                fi
                ;;
        esac
        if [[ $takes_value -eq 1 ]]; then
            ((word += 1))
            # Readline can split --flag=value into three words.
            if [[ -z "${{COMP_LINE-}}" && "${{COMP_WORDS[word]}}" == = ]]; then
                ((word += 1))
            fi
            if [[ $word -ge $COMP_CWORD ]]; then
                pending=1
            fi
            continue
        fi
        [[ "$token" == -* ]] && continue
        last_cmd="$cmd"
        if [[ $position -eq 1 ]]; then
            case "$cmd,$token" in
{transitions}
            esac
        fi
        if [[ "$cmd" != "$last_cmd" ]]; then
            position=1
        else
            ((position += 1))
        fi
    done

    if [[ $options_enabled -eq 0 ]]; then
        _leynet_positionals "$cmd" "$position" || :
        return 0
    fi
    if [[ $attached -eq 1 || ( $pending -eq 1 && "$prefix" != -* ) ]]; then
        case "$cmd,$previous" in
{option_values}
        esac
        if [[ -n "$insertion" ]]; then
            for candidate in "${{!COMPREPLY[@]}}"; do
                COMPREPLY[candidate]="$insertion${{COMPREPLY[candidate]}}"
            done
        fi
        return 0
    fi
    if [[ "$prefix" != -* ]] && _leynet_positionals "$cmd" "$position"; then
        return 0
    fi
    case "$cmd" in
{candidates}
    esac
    COMPREPLY=($(compgen -W "$candidates" -- "$prefix"))
}}

_leynet_positionals() {{
    case "$1" in
{positionals}
    esac
    return 1
}}

_leynet_named_directory() {{
    local name="${{1%%=*}}" index
    [[ "$1" == *=* && "$name" != '' && "$name" != *[!abcdefghijklmnopqrstuvwxyz0123456789-]* && ${{#name}} -le 32 ]] || return 0
    _leynet_paths -d "${{1#*=}}"
    for index in "${{!COMPREPLY[@]}}"; do
        COMPREPLY[index]="$name=${{COMPREPLY[index]}}"
    done
}}

_leynet_paths() {{
    local match lookup="$2" lookup_prefix='' candidate_prefix='' home
    COMPREPLY=()
    case "$lookup" in
        "~"|"~/"*)
            # LeyNet resolves a leading ~/ even when Bash passes it literally.
            home=~
            [[ "$home" == /* ]] || return 0
            if [[ "$lookup" == "~" ]]; then
                [[ -d "$home" ]] && COMPREPLY=('~/')
                return 0
            fi
            lookup_prefix="$home/"
            candidate_prefix='~/'
            lookup="$lookup_prefix${{lookup#"$candidate_prefix"}}"
            ;;
    esac
    while IFS= read -r -d '' match; do
        if [[ -d "$match" ]]; then
            [[ "$match" == */ ]] || match="$match/"
        elif [[ "$1" == -d ]]; then
            continue
        fi
        COMPREPLY+=("$candidate_prefix${{match#"$lookup_prefix"}}")
    done < <(
        # compgen separates results with newlines, which are valid in paths.
        # Confine the glob settings to this subprocess.
        set +f
        unset -v GLOBIGNORE 2>/dev/null || :
        shopt -u failglob nocaseglob
        shopt -u globskipdots 2>/dev/null || :
        shopt -s dotglob nullglob
        for match in "$lookup"*; do
            printf '%s\0' "$match"
        done
    )
}}

# Join only adjacent COMP_WORDS fragments. COMP_LINE retains the spaces
# that distinguish an attached value from a separate argument.
_leynet_words() {{
    # Bash 3 reports the cursor in bytes. Later versions use characters.
    if [[ "${{BASH_VERSINFO[0]}}" -eq 3 ]]; then
        local LC_ALL=C
    fi
    local line="${{COMP_LINE:0:COMP_POINT}}" token current='' i
    line="${{line#"${{line%%[![:space:]]*}}"}}"
    for ((i = 0; i <= COMP_CWORD; i++)); do
        if [[ "$line" == [[:space:]]* ]]; then
            words+=("$current")
            current=''
            line="${{line#"${{line%%[![:space:]]*}}"}}"
        fi
        if [[ $i -eq $COMP_CWORD ]]; then
            words+=("$current$line")
            return 0
        fi
        token="${{COMP_WORDS[i]}}"
        [[ "$line" == "$token"* ]] || return 1
        current+="$token"
        line="${{line#"$token"}}"
    done
}}

# Decode ordinary quotes and backslashes without evaluating the shell input.
_leynet_literal() {{
    local input="$1" boundary="${{2:--1}}" char next i quote='' escaped=0
    literal=''
    for ((i = 0; i <= ${{#input}}; i++)); do
        if [[ $i -eq $boundary ]]; then
            kept="$literal"
            active_quote="$quote"
        fi
        [[ $i -lt ${{#input}} ]] || break
        char="${{input:i:1}}"
        if [[ $escaped -eq 1 ]]; then
            escaped=0
            [[ "$char" == $'\n' ]] && continue
        elif [[ "$char" == "$quote" ]]; then
            quote=''
            continue
        else
            case "$quote,$char" in
                ,\"|,\') quote="$char"; continue ;;
                ,\\|\",\\)
                    next="${{input:i+1:1}}"
                    if [[ -z "$quote" || "$next" == [\\\"\$\`$'\n'] ]]; then
                        escaped=1
                        continue
                    fi
                    ;;
            esac
        fi
        literal+="$char"
    done
}}

# Match the complete argument, then replace only the suffix Readline selected.
_leynet_readline() {{
    local -a words=() matches=()
    local current kept='' active_quote='' literal candidate quoted
    local i boundary bare_home=0 append_space=0 home_prefix
    local apostrophe="'\"'\"'" bang='"\!"'
    COMPREPLY=()
    if [[ -n "${{COMP_LINE-}}" ]]; then
        _leynet_words || return 0
        [[ ${{#words[@]}} -gt 1 ]] || return 0
        local -a COMP_WORDS=()
        local COMP_CWORD=$((${{#words[@]}} - 1))
        current="${{words[COMP_CWORD]}}"
        [[ "$current" == *"$2" ]] || return 0
        [[ "$current" == "~" || "$current" == "~/"* ]] && bare_home=1
        for ((i = 0; i < COMP_CWORD; i++)); do
            _leynet_literal "${{words[i]}}"
            COMP_WORDS+=("$literal")
        done
        boundary=$((${{#current}} - ${{#2}}))
        _leynet_literal "$current" "$boundary"
        COMP_WORDS+=("$literal")
        _leynet "$1" "$literal" "${{COMP_WORDS[COMP_CWORD-1]}}"
    else
        _leynet "$@"
    fi
    for candidate in "${{COMPREPLY[@]}}"; do
        [[ "$candidate" == "$kept"* ]] || continue
        candidate="${{candidate#"$kept"}}"
        [[ "$candidate" != */ ]] && append_space=1
        case "$active_quote" in
            \')
                # Readline escapes backslashes in active quotes. Use a
                # double-quoted apostrophe between single-quoted fragments.
                quoted="${{candidate//\'/$apostrophe}}"
                ;;
            \")
                quoted="${{candidate//\\/\\\\}}"
                quoted="${{quoted//\"/\\\"}}"
                quoted="${{quoted//\$/\\\$}}"
                quoted="${{quoted//\`/\\\`}}"
                # Escape ! between double-quoted fragments. Bash would
                # keep the backslash if it were inside the quotes.
                quoted="${{quoted//!/$bang}}"
                ;;
            *)
                home_prefix=''
                if [[ $bare_home -eq 1 && -z "$kept" && "$candidate" == "~/"* ]]; then
                    home_prefix='~/'
                    candidate="${{candidate:2}}"
                fi
                if [[ -n "$home_prefix" && -z "$candidate" ]]; then
                    quoted=''
                else
                    printf -v quoted '%q' "$candidate"
                    case "$quoted" in
                        "\$'"*)
                            # Preserve the bytes in ordinary quotes so
                            # _leynet_literal can read them on the next tab.
                            quoted="'${{candidate//\'/$apostrophe}}'"
                            ;;
                        # Bash 3's %q leaves a leading tilde unescaped.
                        "~"*) quoted="\\$quoted" ;;
                    esac
                fi
                quoted="$home_prefix$quoted"
                ;;
        esac
        matches+=("$quoted")
    done
    COMPREPLY=("${{matches[@]}}")
    # Readline closes an active quote itself.
    if [[ -z "$active_quote" && ${{#COMPREPLY[@]}} -eq 1 && $append_space -eq 1 ]]; then
        COMPREPLY[0]+=' '
    fi
}}

if [[ "${{BASH_VERSINFO[0]}}" -eq 4 && "${{BASH_VERSINFO[1]}}" -ge 4 || "${{BASH_VERSINFO[0]}}" -gt 4 ]]; then
    complete -F _leynet_readline -o nosort -o nospace leynet
else
    complete -F _leynet_readline -o nospace leynet
fi
"#
    )
}

fn fish(command: &CompletionCommand<'_>, out: &mut dyn Write) -> io::Result<()> {
    let script = generated(shells::Fish, command.command)?;
    let (_, completions) = split_template(&script, "\ncomplete -c leynet ")?;
    let global_opts = fish_optspecs(command);
    let mut named_directories = BTreeSet::new();
    command.named_directory_options(&mut named_directories);
    write!(
        out,
        r#"function __fish_leynet_command_words
    set -l words (commandline -opc)
    set -e words[1]
    # Keep a missing global value at the cursor from invalidating the
    # command context. An unconsumed empty word cannot be a subcommand.
    argparse -i {global_opts} -- $words '' 2>/dev/null
    or return 1
    printf '%s\n' $argv
end

function __fish_leynet_needs_command
    set -l words (__fish_leynet_command_words)
    test -z "$words[1]"
end

function __fish_leynet_using_subcommand
    set -l parent $argv[1]
    set -l children $argv[2..-1]
    set -l words (__fish_leynet_command_words)
    test "$words[1]" = "$parent"
    or return 1
    if set -q children[1]
        contains -- "$words[2]" $children
    end
end

# Clap emits named option values but omits positional values for Fish.
function __fish_leynet_positional --argument-names comparison offset
    set -e argv[1..2]
    set -l words (commandline -opc)
    set -e words[1]
    argparse $argv -- $words 2>/dev/null
    and test (count $argv) "$comparison" "$offset"
end

function __fish_leynet_named_directory
    set -l token (commandline -ct | string replace -r -- '^--[^=]*=' '')
    set -l fields (string unescape -- "$token" | string split -m 1 =)
    set -q fields[2]; or return
    string match -rq '^[a-z0-9-]{{1,32}}$' -- "$fields[1]"; or return

    set -l prefix "$fields[2]"
    set -l lookup ''
    set -l restore ''
    switch "$prefix"
        case '~'
            string match -q '/*' -- "$HOME"; and test -d "$HOME"; and printf '%s\n' "$fields[1]=~/"
            return
        case '~/*'
            string match -q '/*' -- "$HOME"; or return
            set lookup "$HOME/"
            set restore '~/'
            set prefix "$lookup"(string sub -s 3 -- "$prefix")
        case '~*'
            set lookup './'
            set prefix "./$prefix"
    end
    set -l escaped (string escape -- "$prefix")
    set -l trim (math (string length -- "$lookup") + 1)
    for dir in (complete -C "'' $escaped" | string match -r '.*/$')
        printf '%s\n' "$fields[1]=$restore"(string sub -s $trim -- "$dir")
    end
end

complete -c leynet "#
    )?;
    for line in completions.split_inclusive('\n') {
        if let Some(option) = line.strip_suffix(" -r\n").filter(|option| {
            named_directories
                .iter()
                .any(|name| match name.strip_prefix("--") {
                    Some(long) => option.contains(&format!(" -l {long} ")),
                    None => option.contains(&format!(" -s {} ", &name[1..])),
                })
        }) {
            writeln!(out, "{option} -r -f -a '(__fish_leynet_named_directory)'")?;
        } else if let Some((parent, children)) =
            line.split_once("; and not __fish_seen_subcommand_from ")
        {
            let parent_name = parent.rsplit(' ').next().unwrap_or_default();
            writeln!(
                out,
                "{parent}; and not __fish_leynet_using_subcommand {parent_name} {}",
                children.trim_end_matches('\n')
            )?;
        } else if let Some((parent, child)) = line.split_once("; and __fish_seen_subcommand_from ")
        {
            write!(out, "{parent} {child}")?;
        } else {
            write!(out, "{line}")?;
        }
    }
    fish_positionals(command, &[], out)
}

fn fish_quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn fish_optspecs(command: &CompletionCommand<'_>) -> String {
    command
        .arguments
        .iter()
        .filter(|arg| !arg.arg.is_positional())
        .flat_map(|arg| {
            let suffix = match arg.arity {
                ValueArity::Flag => "",
                ValueArity::Optional => "=?",
                ValueArity::Required => "=",
            };
            option_names(arg.arg)
                .map(move |name| fish_quote(&format!("{}{suffix}", name.trim_start_matches('-'))))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn fish_positionals(
    command: &CompletionCommand<'_>,
    path: &[&str],
    out: &mut dyn Write,
) -> io::Result<()> {
    let context = format!("__fish_leynet_using_subcommand {}", path.join(" "));
    let opts = fish_optspecs(command);
    let condition = |comparison, offset| {
        let position = format!("__fish_leynet_positional {comparison} {offset} {opts}");
        if path.is_empty() {
            position
        } else {
            format!("{context}; and {position}")
        }
    };
    for (arg, index) in command
        .positionals()
        .filter(|(arg, _)| !arg.arg.is_hide_set())
    {
        let action = match &arg.candidates {
            Candidates::Choices(choices) => {
                let candidates = choices
                    .iter()
                    .map(|value| fish_quote(value.get_name()))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("-f -a {}", fish_quote(&candidates))
            }
            Candidates::NamedDirectory | Candidates::Default => continue,
            Candidates::Directories => "-f -a '(__fish_complete_directories)'".into(),
            Candidates::Paths => "-F".into(),
        };
        let offset = path.len() + index - 1;
        let comparison = if arg.max_values == usize::MAX {
            "-ge"
        } else {
            "-eq"
        };
        writeln!(
            out,
            "complete -c leynet -n {} {action}",
            fish_quote(&condition(comparison, offset)),
        )?;
    }
    if let Some(limit) = command.positional_limit() {
        writeln!(
            out,
            "complete -c leynet -n {} -f",
            fish_quote(&condition("-ge", path.len() + limit))
        )?;
    }
    for subcommand in command
        .children
        .iter()
        .filter(|sub| !sub.command.is_hide_set())
    {
        for name in subcommand.command.get_name_and_visible_aliases() {
            let mut path = path.to_vec();
            path.push(name);
            fish_positionals(subcommand, &path, out)?;
        }
    }
    Ok(())
}

fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn powershell_metadata(
    command: &CompletionCommand<'_>,
    path: &str,
    options: &mut Vec<String>,
    values: &mut Vec<String>,
    limits: &mut Vec<String>,
) {
    let mut value_options = Vec::new();
    for argument in &command.arguments {
        let keys = match argument.arg.get_index() {
            Some(index) => vec![index.to_string()],
            None => {
                let arity = match argument.arity {
                    ValueArity::Flag => continue,
                    ValueArity::Optional => "optional",
                    ValueArity::Required => "required",
                };
                let names = option_names(argument.arg).collect::<Vec<_>>();
                value_options.extend(
                    names
                        .iter()
                        .map(|name| format!("{} = '{arity}'", powershell_quote(name))),
                );
                names
            }
        };
        if argument.arg.is_hide_set() {
            continue;
        }
        let candidates = match &argument.candidates {
            Candidates::Choices(choices) => format!(
                "@({})",
                choices
                    .iter()
                    .map(|value| powershell_quote(value.get_name()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Candidates::Directories => "'directories'".into(),
            Candidates::NamedDirectory => "'namedDirectory'".into(),
            Candidates::Paths => "'paths'".into(),
            Candidates::Default => continue,
        };
        for key in keys {
            let key = powershell_quote(&format!("{path};{key}"));
            values.push(format!("        {key} = {candidates}"));
        }
    }
    options.push(format!(
        "        {} = @{{{}}}",
        powershell_quote(path),
        value_options.join("; ")
    ));
    if let Some(limit) = command.positional_limit() {
        limits.push(format!("        {} = {limit}", powershell_quote(path)));
    }
    for subcommand in &command.children {
        for name in subcommand.command.get_name_and_visible_aliases() {
            powershell_metadata(
                subcommand,
                &format!("{path};{name}"),
                options,
                values,
                limits,
            );
        }
    }
}

fn powershell(command: &CompletionCommand<'_>, out: &mut dyn Write) -> io::Result<()> {
    let script = generated(shells::PowerShell, command.command)?;
    let (preamble, _) = split_template(&script, "    $commandElements =")?;
    let (_, completions) = split_template(&script, "    $completions =")?;
    let mut options = Vec::new();
    let mut values = Vec::new();
    let mut limits = Vec::new();
    powershell_metadata(command, "leynet", &mut options, &mut values, &mut limits);
    let options = options.join("\n");
    let values = values.join("\n");
    let limits = limits.join("\n");
    write!(
        out,
        r#"{preamble}    $command = 'leynet'
    $valueOptions = @{{
{options}
    }}
    $valueCompletions = @{{
{values}
    }}
    $positionalLimits = @{{
{limits}
    }}
    $pending = $null
    $position = 1
    $optionsEnabled = $true
    $elements = $commandAst.CommandElements
    for ($i = 1; $i -lt $elements.Count; $i++) {{
        $element = $elements[$i]
        if ($element.Extent.EndOffset -gt ($cursorPosition - $wordToComplete.Length)) {{
            break
        }}
        $token = $element.Extent.Text
        if ($element -is [StringConstantExpressionAst]) {{
            $token = $element.Value
        }}
        if ($pending) {{
            $arity = $valueOptions[$command][$pending]
            $pending = $null
            if ($arity -eq 'required' -or -not $token.StartsWith('-')) {{
                continue
            }}
        }}
        if ($optionsEnabled -and $token -ceq '--') {{
            $optionsEnabled = $false
            continue
        }}
        if ($optionsEnabled -and $token.StartsWith('-')) {{
            if ($valueOptions[$command].Keys -ccontains $token) {{
                $pending = $token
            }}
            continue
        }}
        $next = "$command;$token"
        if ($optionsEnabled -and $position -eq 1 -and $valueOptions.Keys -ccontains $next) {{
            $command = $next
        }} else {{
            $position++
        }}
    }}

    $prefix = $wordToComplete
    $literalPrefix = $prefix
    $current = $elements[-1]
    if ($current -is [StringConstantExpressionAst] -and $current.Extent.EndOffset -eq $cursorPosition) {{
        $literalPrefix = $current.Value
    }}
    $insert = ''
    $key = "$command;$position"
    if ($pending -and $valueOptions[$command][$pending] -eq 'optional' -and $prefix.StartsWith('-')) {{
        $pending = $null
    }}
    if ($pending) {{
        $key = "$command;$pending"
    }} elseif ($optionsEnabled -and $literalPrefix.StartsWith('-')) {{
        $option, $value = $literalPrefix -csplit '=', 2
        $key = "$command;$option"
        if ($null -eq $value) {{
            $key = ''
        }} else {{
            $insert = "$option="
            $prefix = $value
        }}
    }}
    $candidates = $valueCompletions[$key]
    $found = $false
    if ($candidates -eq 'namedDirectory') {{
        $value = if ($pending) {{ $literalPrefix }} else {{ $value }}
        $name, $path = $value -csplit '=', 2
        $candidates = $null
        if ($null -ne $path -and $name -cmatch '\A[a-z0-9-]{{1,32}}\z') {{
            $insert += "$name="
            if ($path -ceq '~') {{
                if ([IO.Directory]::Exists($HOME)) {{
                    [CompletionResult]::new("'$insert~/'", '~/',
                        [CompletionResultType]::ProviderContainer, $HOME)
                    return
                }}
            }} else {{
                # A sync path is a filesystem path. Provider completion treats
                # colons as drive qualifiers and brackets as wildcard syntax.
                $cut = $path.LastIndexOfAny([char[]]@([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)) + 1
                $parent = $path.Substring(0, $cut)
                $leaf = $path.Substring($cut)
                $root = $PWD.ProviderPath
                $relative = $parent
                if ($parent.StartsWith('~/') -or ([IO.Path]::DirectorySeparatorChar -eq '\' -and $parent.StartsWith('~\'))) {{
                    $root = $HOME
                    $relative = $parent.Substring(2)
                }}
                try {{
                    $directory = [IO.DirectoryInfo]::new([IO.Path]::Combine($root, $relative))
                    foreach ($entry in $directory.EnumerateDirectories()) {{
                        if (-not $entry.Name.StartsWith($leaf, [StringComparison]::OrdinalIgnoreCase)) {{ continue }}
                        if ($entry.Name.StartsWith('.') -and -not $leaf.StartsWith('.')) {{ continue }}
                        $text = ($insert + $parent + $entry.Name).Replace("'", "''")
                        [CompletionResult]::new("'$text'", $entry.Name, [CompletionResultType]::ProviderContainer, $entry.FullName)
                        $found = $true
                    }}
                }} catch [IO.IOException], [UnauthorizedAccessException], [ArgumentException], [NotSupportedException] {{
                    # Missing, unreadable or incomplete paths have no candidates.
                }}
            }}
        }}
    }}
    if ($candidates -is [array]) {{
        foreach ($candidate in $candidates) {{
            if ($candidate.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {{
                [CompletionResult]::new("$insert$candidate", $candidate, [CompletionResultType]::ParameterValue, $candidate)
                $found = $true
            }}
        }}
    }} elseif ($candidates) {{
        foreach ($candidate in [CompletionCompleters]::CompleteFilename($prefix)) {{
            if ($candidates -eq 'paths' -or $candidate.ResultType -eq [CompletionResultType]::ProviderContainer) {{
                [CompletionResult]::new("$insert$($candidate.CompletionText)", $candidate.ListItemText, $candidate.ResultType, $candidate.ToolTip)
                $found = $true
            }}
        }}
    }}
    if ($found) {{
        return
    }}
    if ($valueCompletions.ContainsKey($key) -or ($key -ceq "$command;$position" -and $positionalLimits.ContainsKey($command) -and $position -gt $positionalLimits[$command])) {{
        # An empty native result lets PowerShell try filenames. Return the
        # current word unchanged when the parser has no matching value.
        $unchanged = if ($wordToComplete.Length -gt 0) {{ $wordToComplete }} else {{ ' ' }}
        [CompletionResult]::new($unchanged, $unchanged, [CompletionResultType]::Text, 'No matching LeyNet values')
        return
    }}
    if ($pending -or -not $optionsEnabled) {{
        return
    }}

    $completions ={completions}"#
    )
}

fn zsh(command: &CompletionCommand<'_>, out: &mut dyn Write) -> io::Result<()> {
    let mut named_directories = BTreeSet::new();
    command.named_directory_options(&mut named_directories);
    let script = generated(shells::Zsh, command.command)?;
    let (header, completion) = split_template(&script, "\n_leynet()")?;
    write!(
        out,
        r#"{header}
_leynet_named_directory() {{
    local name="${{PREFIX%%=*}}"
    [[ "$PREFIX" == *=* && $name == [a-z0-9-](#c1,32) ]] || return 0
    compset -P "$name="
    case "$PREFIX" in
        '~')
            [[ "$HOME" == /* && -d "$HOME" ]] && compadd -S / -- '~'
            ;;
        '~/'*)
            [[ "$HOME" == /* ]] || return 0
            compset -p 2
            _path_files -/ -W "$HOME"
            ;;
        '~'*) PREFIX="\\$PREFIX"; _path_files -/ ;;
        *) _path_files -/ ;;
    esac
}}

_leynet()"#
    )?;
    for line in completion.split_inclusive('\n') {
        if let Some((option, _)) = line.split_once("=[")
            && named_directories.contains(
                option
                    .rsplit(')')
                    .next()
                    .unwrap_or(option)
                    .trim_start_matches(['\'', '*']),
            )
            && let Some(spec) = line.strip_suffix(":_default' \\\n")
        {
            writeln!(out, "{spec}:_leynet_named_directory' \\")?;
        } else {
            // _files falls back to all files when its directory pattern has no matches.
            out.write_all(line.replace(":_files -/'", ":_path_files -/'").as_bytes())?;
        }
    }
    Ok(())
}

pub fn write(shell: Shell, out: &mut dyn Write) -> io::Result<()> {
    let mut command = super::Cli::command().bin_name("leynet");
    if shell == Shell::Zsh {
        command = zsh_labels(command);
    }
    command.build();
    let metadata = CompletionCommand::new(&command);
    match shell {
        Shell::Bash => bash(&metadata, out),
        Shell::Zsh => zsh(&metadata, out),
        Shell::Fish => fish(&metadata, out),
        Shell::Powershell => powershell(&metadata, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_options(command: &clap::Command, shell: Shell, script: &str) {
        for arg in command.get_arguments().filter(|arg| !arg.is_hide_set()) {
            if let Some(name) = arg.get_long() {
                let flag = match shell {
                    Shell::Fish => format!("-l {name}"),
                    _ => format!("--{name}"),
                };
                assert!(
                    script.contains(&flag),
                    "{shell:?} missing {flag} for {}",
                    command.get_name()
                );
            }
        }
        for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            assert!(
                script.contains(sub.get_name()),
                "{shell:?} missing {}",
                sub.get_name()
            );
            check_options(sub, shell, script);
        }
    }

    #[test]
    fn completions_follow_the_parser() {
        let mut command = super::super::Cli::command();
        command.build();
        for &shell in Shell::value_variants() {
            let mut bytes = Vec::new();
            write(shell, &mut bytes).unwrap();
            check_options(&command, shell, &String::from_utf8(bytes).unwrap());
        }
    }

    #[test]
    fn zsh_keeps_the_action_after_each_argument_label() {
        let mut bytes = Vec::new();
        write(Shell::Zsh, &mut bytes).unwrap();
        let script = String::from_utf8(bytes).unwrap();
        for option in [
            "--lan=",
            "--http=",
            "--stun=",
            "--forward=",
            "--socks=",
            "--share=",
        ] {
            let line = script.lines().find(|s| s.contains(option)).unwrap();
            let (_, fields) = line.split_once("]:").unwrap();
            let (label, action) = fields.trim_start_matches(':').split_once(':').unwrap();
            assert!(
                !label.contains(['[', ']']) && action.starts_with("_default"),
                "{line}"
            );
        }
    }

    #[test]
    fn zsh_completions_preserve_value_arity_and_paths() {
        let mut bytes = Vec::new();
        write(Shell::Zsh, &mut bytes).unwrap();
        let script = String::from_utf8(bytes).unwrap();
        for (name, fields) in [
            ("--lan=", ":: :_default"),
            ("--home=", ":HOME:_path_files -/"),
            ("--inbox=", ":INBOX:_path_files -/"),
            ("--meeting-pass=", ":FILE:_files"),
        ] {
            let specifications = script
                .lines()
                .filter(|line| line.contains(name))
                .collect::<Vec<_>>();
            assert!(!specifications.is_empty(), "{name}");
            for spec in specifications {
                let (_, action) = spec.split_once("]:").unwrap();
                assert_eq!(format!(":{action}"), format!("{fields}' \\"), "{spec}");
            }
        }
    }
}
