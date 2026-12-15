# fish completion for socktop
# Install: copy to /usr/share/fish/vendor_completions.d/socktop.fish
# (or ~/.config/fish/completions/socktop.fish).

complete -c socktop -f
complete -c socktop -l once -d 'Print one plain-text snapshot and exit'
complete -c socktop -l json -d 'Print one snapshot as JSON and exit'
complete -c socktop -l group -d 'One row per process with its socket counts'
complete -c socktop -s n -l numeric -d 'Show port numbers instead of service names'
complete -c socktop -s r -l resolve -d 'Show host names for remote addresses'
complete -c socktop -l proto -x -a 'all tcp udp raw unix' -d 'Show only these sockets'
complete -c socktop -l state -x -a 'all established connected listen close-wait time-wait unconn' -d 'Show only sockets in this state'
complete -c socktop -l search -x -d 'Show only sockets matching text'
complete -c socktop -s d -l delay -x -d 'Refresh interval in seconds, such as 0.5'
complete -c socktop -l interval-ms -x -d 'Refresh interval in milliseconds'
complete -c socktop -s V -l version -d 'Show the version'
complete -c socktop -s h -l help -d 'Show the help'
