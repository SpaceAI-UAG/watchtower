# Repository Guidelines

## Project Structure & Module Organization

`watchtower/` is currently empty: no source code, tests, assets, dependency manifests, or Git metadata are present. The parent `spaceAI/` directory contains independent projects; keep Watchtower work within this directory and consult the parent `AGENTS.md` for workspace guidance.

When adding the first implementation, establish a clear layout, such as `src/` for application code, `tests/` for automated tests, and `docs/` for architecture and setup notes. Add asset directories only when needed. Document the actual layout in this guide as it evolves.

## Build, Test, and Development Commands

No build, test, or development commands are configured yet. Do not assume that `npm test`, `make build`, or another ecosystem-specific command applies.

When choosing the project toolchain, add a dependency manifest and a `README.md` with exact installation, local startup, build, and test commands. Prefer reproducible commands and commit the appropriate lockfile. Run commands from `watchtower/`, rather than a neighboring component.

## Coding Style & Naming Conventions

No language, formatter, or linter has been selected. Introduce the relevant formatting and lint configuration with the first source files, and use it consistently. Follow the selected language's standard indentation and naming conventions. Choose descriptive module and function names, and keep configuration alongside the code it governs.

## Testing Guidelines

No testing framework or coverage threshold exists. Select a framework appropriate to the implementation and document how to run it. Use its standard test naming convention. Cover new behavior and bug fixes with focused tests; keep fixtures small and exclude secrets or production data.

## Commit & Pull Request Guidelines

No local Git history is available to establish commit conventions. Until conventions are adopted, use concise, imperative subjects such as `Add initial service configuration`, and keep commits focused.

PR descriptions should explain the change, reference relevant issues, and list validation commands and results. Include screenshots for visual changes and describe any configuration requirements. Keep credentials and local environment files out of version control; provide sanitized examples when configuration is required.
