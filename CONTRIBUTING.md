# Contributing

Source contributions are by arrangement with Zyvor AI Labs. Write to [sales@zyvor.dev](mailto:sales@zyvor.dev) before starting work so we can agree the terms.

## Development

```sh
go version        # 1.27.5 or newer (go.mod)
make vet          # go vet and gofmt check
make test         # go test -race
make build        # bin/setura
make social       # re-render PNG images from assets/src (needs rsvg-convert)
```

CI runs on GitHub-hosted runners; do not attach a self-hosted runner to this public repository. What CI runs and how
to run it yourself: [docs/CI_RUNNERS.md](docs/CI_RUNNERS.md).

- Keep the probe on the Go standard library only.
- New lint rules need a stable `SETnnn` ID, an entry in `Rules`, a row in `docs/lint-rules.md` and a test in `internal/setura/features_test.go`.
- Exit codes are part of the interface: `0` passed, `1` observed failure, `2` usage or setup error.
