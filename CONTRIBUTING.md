# Contributing

Thanks for your interest. Bug reports, kernel compatibility reports and
small fixes are very welcome.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree
  on the approach.
- Security problems go through [SECURITY.md](./SECURITY.md), not issues.

## Development

You need Linux to build the eBPF program (a VM is fine). See
[Building from source](./README.md#building-from-source).

Before opening a pull request:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask build
```

If you touch the shields, run `shields/jvm/test.sh` or `shields/php/test.sh`.

## Pull requests

- Keep each pull request to one change, with a description of what it
  changes and how you tested it, including kernel versions for eBPF changes.
- New kernel hooks need a fallback, or a clear log line, for kernels where
  they can't attach. The agent must keep running when a hook fails.
- By contributing you agree your work is licensed under this repository's
  licenses (see [README.md](./README.md#license)).
