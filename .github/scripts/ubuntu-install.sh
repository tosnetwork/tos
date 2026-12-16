#!/usr/bin/env bash
# Restrict both operations to the distro sources. Leave other jobs' indexes intact.
set -euo pipefail
sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$sources" ]]; then sources=/etc/apt/sources.list; fi
options=(-o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=-)
sudo apt-get "${options[@]}" update --no-list-cleanup
sudo apt-get "${options[@]}" install -y "$@"
