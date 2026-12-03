#!/bin/sh
set -eu
go_bin="${1:-go}"
printf '# Go standard library\n\n'
cat "$("$go_bin" env GOROOT)/LICENSE"
printf '\n'
"$go_bin" list -deps -f '{{with .Module}}{{if not .Main}}{{.Dir}}{{end}}{{end}}' . | sort -u | while IFS= read -r module; do
    [ -n "$module" ] || continue
    for file in "$module"/LICENSE* "$module"/COPYING* "$module"/NOTICE*; do
        [ -f "$file" ] || continue
        printf '\n# %s · %s\n\n' "$(basename "$module")" "$(basename "$file")"
        cat "$file"
        printf '\n'
    done
done
