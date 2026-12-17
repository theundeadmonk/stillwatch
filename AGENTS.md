# Stillwatch development workflow

Read this file at the start of a task. Keep it as the single source of
project instructions across tools. When resuming, check the working tree,
branch, base and current PR head. Distinguish completed work from pending
reviews. Never infer merge approval from an earlier PR.

## Roles and scope

- The project owner sets priorities, agrees on scope and approves merges.
- Use Claude Opus 5.5 at Medium effort for code, tests, fixes and PR writing.
  Codex coordinates, reviews independently and verifies the result.
  If the requested model is unavailable, say so before substituting another.
- Agree on one small, testable outcome per branch. Start from current main
  for independent work. Keep unrelated changes out of the diff.
- Favor simple Rust, narrow interfaces and few dependencies. Protect privacy,
  safety and low idle resource usage. Keep inventory offline and local.
  Treat paths and metadata as untrusted. Never execute files to identify them.

## Before publishing

1. Implement and prove the intended behavior locally. Keep permanent tests
   for realistic regressions and consequential risks. Avoid redundant cases.
2. Have a separate reviewer inspect the full diff and relevant callers for
   correctness, scope, unsafe Rust, resource use and unnecessary complexity.
   Validate findings. Ask Opus for the smallest justified fixes. Stop when
   only nits remain.
3. For nontrivial changes, run Claude Code's built-in `/simplify` on the
   full branch diff. Review its edits independently for behavior changes.
4. Run Claude Code's `/security-review` against the full branch diff before
   publication. Check privilege boundaries, untrusted inputs, memory safety,
   data exposure and resource exhaustion. Validate findings and recheck fixes.
5. On the final candidate run the Windows CI commands locally with stable Rust.
   Check toolchain versions when local and hosted results differ.

   ```powershell
   cargo fmt --check
   cargo clippy --locked --all-targets -- -D warnings
   cargo test --locked
   cargo build --release --locked
   ```

6. For event processing changes, test actual launches on Windows and compare
   CPU, private memory, working set and handles against the previous build.
   Coordinate elevation with the user. Keep test logs under ignored
   `target/` and out of commits and PRs. Report unverified behavior.
7. Finish local verification before pushing or opening the PR. If a required
   tool or check is unavailable, explain the gap to the user. Never describe
   a skipped check or substitute review as completed.

## GitHub review and merge

- Have Opus open a focused PR against main with behavior, limits and evidence.
  Keep private machine details out of public descriptions and comments.
- Check Windows CI, Codex Code Review and Codex Security Review separately
  against the latest commit. If needed, request `@codex review` and
  `@codex security review` on the PR. Check review status and the security
  report when available. Silence alone does not confirm a clean review.
- Validate findings independently. Block on confirmed critical or high risks.
  Assess medium risks before merging. Keep sensitive details private.
  Repeat affected checks and reviews after changes.
- Report readiness and wait for explicit user approval. Never auto-merge.
  Squash merge the approved, reviewed commit only. Sync local main by
  fast-forward and verify the resulting commit and post-merge CI.
