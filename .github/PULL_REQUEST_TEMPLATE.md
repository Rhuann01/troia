## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Link the issue this PR addresses (e.g., Fixes #12, Relates to #15). -->

## Type of Change

- [ ] Bug fix (`fix`)
- [ ] New feature or security check (`feat`)
- [ ] Documentation (`docs`)
- [ ] Tests (`test`)
- [ ] Refactoring / Maintenance (`refactor` / `chore`)

## Security & Scope Checklist

- [ ] Changes respect the `Asset` domain `whitelist` guardrail in `troia-core`.
- [ ] Intrusive checks are gated behind `active_local` (not `passive_prod`).
- [ ] Any new secret/credential detection masks sensitive values before storage/export.

## Verification

- [ ] `cargo test --workspace` passes
- [ ] `cargo clippy --workspace --all-targets` passes
- [ ] `npm run build` (`tsc && vite build`) passes
