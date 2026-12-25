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

> Organization-internal RFCs, architecture charter, and governance specs live in `loyut-labs/.github-private`. This public repository contains no private business data or credentials.
