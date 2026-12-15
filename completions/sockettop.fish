# fish completion for sockettop
# Install: copy to /usr/share/fish/vendor_completions.d/sockettop.fish
# (or ~/.config/fish/completions/sockettop.fish).

complete -c sockettop -f
complete -c sockettop -l once -d 'Print one plain-text snapshot and exit'
complete -c sockettop -l json -d 'Print one snapshot as JSON and exit'
complete -c sockettop -l group -d 'One row per process with its socket counts'
complete -c sockettop -s n -l numeric -d 'Show port numbers instead of service names'
complete -c sockettop -s r -l resolve -d 'Show host names for remote addresses'
complete -c sockettop -l no-color -d 'Draw the interactive view without colour'
complete -c sockettop -l proto -x -a 'all tcp udp raw unix' -d 'Show only these sockets'
complete -c sockettop -l state -x -a 'all established connected listen close-wait time-wait unconn' -d 'Show only sockets in this state'
complete -c sockettop -l search -x -d 'Show only sockets matching text'
complete -c sockettop -s d -l delay -x -d 'Refresh interval in seconds, such as 0.5'
complete -c sockettop -l interval-ms -x -d 'Refresh interval in milliseconds'
complete -c sockettop -s V -l version -d 'Show the version'
complete -c sockettop -s h -l help -d 'Show the help'
