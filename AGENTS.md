# Froot agent entry point

Before doing anything in this repository, read `docs/FROOT_BRAIN.md`.

It is the single shared brain for the Froot Rust project: project goal,
constraints, current phase, completed work, roadmap, decisions, deferred
issues, verification status, and session history.

At the end of every session (or when a task is completed), update
`docs/FROOT_BRAIN.md` with:

1. Current state / exact next task
2. Completion status and commit hashes
3. Verification results
4. An appended session-log entry

Keep the brain focused on the Froot Rust rewrite only. Do not mix in the
Python/AD tree.
