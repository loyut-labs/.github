# Contributing to LOYUT (`loyut-labs`)

1. Create a branch from `main` matching `<type>/<slug>` or `<type>/<issue>-<slug>` (`feat`, `fix`, `ops`, `docs`, `chore`, `refactor`, `ci`, `test`).
2. Keep changes focused and verify locally before opening a PR:
   - Rust repos: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
   - WordPress PHP repos: `php -l` on all changed `.php` files
   - Frontend repos: `pnpm` + Biome + TypeScript
3. Open a Pull Request targeting `main`. All repositories merge via **Squash Merge** only once `verify` CI passes.
