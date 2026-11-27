#!/bin/sh
# Run a program with this checkout's or release's own Python and .venv/bin first
# on PATH, found by its physical path.
#
# farm-tracker and farm-tracker-sync start through /opt/farm/tracker/current
# (farm build tracker). Python keeps the paths it was started with, so a process
# started through the link would import later modules from whatever release
# `current` names by then. Resolving the physical folder ties the process to its
# release.
#
# Usage: live_python.sh -m tracker[.sync]   (the unit's WorkingDirectory sets cwd)
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
PATH="$root/.venv/bin:$PATH"
export PATH
exec "$root/.venv/bin/python" "$@"
