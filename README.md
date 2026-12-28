# loyut-labs/.github

Public engineering foundation for **`loyut-labs` (LOYUT)** — the Rust strongly-typed semantic storefront framework and standard WordPress + WooCommerce FSE kit.

Provides org-wide inherited defaults and `@v1` reusable CI workflows for all repositories in `loyut-labs`:

- **Community health & templates**: `CONTRIBUTING.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/*`, `.github/pull_request_template.md`
- **Deterministic guard scripts** (`scripts/`): branch naming, forbidden files, secret scanning, and frontend toolchain checks
- **Reusable CI workflows (`@v1`)**:
  - `reusable-repo-guard.yml`: branch naming + forbidden files + secret scan + frontend stack guard
  - `reusable-rust-quality.yml`: `cargo fmt --check` + `cargo clippy -- -D warnings` + `cargo test`
  - `reusable-wp-php-quality.yml`: PHP 8.3 `php -l` syntax gate for tracked `.php` files
  - `reusable-frontend-quality.yml`: `pnpm` + Biome / TypeScript / build gate when `package.json` is present

## Storefront delivery checks

The existing `@v1` workflows support repository and source checks. Each consuming repository still aggregates its required checks in `verify`. An installation, checkout or payment claim requires evidence from the matching artifact and environment.

The planned verification interface should retain quick pull-request checks and distinguish an FSE theme from a separately hosted browsing package. Each result should identify the target, immutable artifact digest, compatible dependencies, declared task set and test environment. Reject missing cases, reused evidence from another artifact and unexpected skips. Keep store configuration, detailed transactions and private captures in the authorized downstream environment.

Keep homepage behavior, shopping correctness and UI maintenance costs in separate results. In the planned pilot, 48 of 96 shopping sessions start on a native Woo variation URL and bypass the home view. Verify the requested homepage interaction before navigating away. Check the resulting Woo line separately. An author may replace every shared UI control and still pass the same task checks. Reject a verifier that overlooks a wrong target, a one-cent visible price change or a filter that always returns all variants.

This roadmap adds no workflow inputs or release jobs to `@v1`. Organization-internal RFCs, architecture charter and governance specs live in `loyut-labs/.github-private`.
