#!/bin/bash
# What has to pass before a commit. All three run, so that one run shows every fault.
# The runner of GitHub leaves files open in every program it starts, and a test counts open files.
for file in /proc/$$/fd/*; do
    number=${file##*/}
    # bash reads this script from 255.
    [ "$number" -le 2 ] || [ "$number" = 255 ] || exec {number}>&-
done
failed=0
cargo fmt --all --check || failed=1
cargo clippy --workspace --all-targets --quiet -- -D warnings || failed=1
cargo test --workspace --quiet --no-fail-fast || failed=1
exit $failed
