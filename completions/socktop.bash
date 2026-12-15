# bash completion for socktop
# Install: copy to /usr/share/bash-completion/completions/socktop
# (or ~/.local/share/bash-completion/completions/socktop).

_socktop() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    case "$prev" in
        --proto)
            mapfile -t COMPREPLY < <(compgen -W "all tcp udp raw unix" -- "$cur")
            return
            ;;
        --state)
            mapfile -t COMPREPLY < <(compgen -W "all established connected listen close-wait time-wait unconn" -- "$cur")
            return
            ;;
        --search | --interval-ms | -d | --delay)
            # Free text or a number: nothing to suggest.
            return
            ;;
    esac

    mapfile -t COMPREPLY < <(compgen -W "--once --json --group --numeric --resolve --proto --state --search --delay --interval-ms --version --help -n -r -d -V -h" -- "$cur")
}

complete -F _socktop socktop
