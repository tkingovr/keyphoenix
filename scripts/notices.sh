#!/bin/sh
# Rewrites THIRD_PARTY_NOTICES.md from the exact versions in use, and fails if a
# license is not on the list of ones that suit an Apache-2.0 project.
set -eu
cd "$(dirname "$0")/.."
out=THIRD_PARTY_NOTICES.md
{
  echo "# Third-party notices"
  echo
  echo "Keyphoenix includes the software below. Created by scripts/notices.sh."
} > $out
add() { # name version folder
  file=$(find "$3" -maxdepth 1 -iname 'licen[sc]e*' | sort | head -1)
  [ -n "$file" ] || { echo "no license file: $1" >&2; exit 1; }
  if ! grep -qiE 'MIT License|Permission is hereby granted, free of charge|Redistribution and use in source and binary forms|Apache License|SIL OPEN FONT LICENSE|Permission to use, copy, modify, and/or distribute' "$file" ||
    grep -qE 'GNU (AFFERO |LESSER )?GENERAL PUBLIC|Business Source|Elastic License' "$file"; then
    echo "check the license of $1: $file" >&2; exit 1
  fi
  printf '\n## %s %s\n\n```text\n' "$1" "$2" >> $out
  cat "$file" >> $out
  printf '\n```\n' >> $out
  if [ -f "$3/NOTICE" ]; then
    { printf '\n```text\n'; cat "$3/NOTICE"; printf '\n```\n'; } >> $out
  fi
}
go mod download
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/keyphoenix | sort -u > /tmp/kp-deps
(cd web && npm ls --omit=dev --all --parseable --long) | sed 1d | awk -F: '{n=$2; sub(/@[^@]*$/, "", n); v=$2; sub(/.*@/, "", v); print n, v, $1}' | sort -u >> /tmp/kp-deps
echo "Go $(go env GOVERSION) $(go env GOROOT)" >> /tmp/kp-deps
while read -r name version dir; do add "$name" "$version" "$dir"; done < /tmp/kp-deps
rm /tmp/kp-deps
