# Stillwatch pull requests

- Use Claude Opus 5.5 at Medium effort for implementation and PR writing.
  Have a separate reviewer check correctness and scope.
- Before merging a nontrivial change, run Claude Code's built-in
  `/simplify` on the full PR diff after addressing review findings.
  If the skill is unavailable, report that and do not claim it ran.
- Keep changes small. Prefer removing duplication and unnecessary work.
  Preserve safety checks and tests that catch realistic regressions.
  Avoid expanding scope for hypothetical edge cases.
- Review the cleanup independently. Run `cargo fmt --check`,
  `cargo clippy --locked --all-targets -- -D warnings`,
  `cargo test --locked` and `cargo build --release --locked`.
  For changes to event processing, compare resource usage with the
  previous build and disclose any measurements that could not be repeated.
- Leave the PR open until the user explicitly approves merging.
