# Contributing to sendready

## Branch protection

The `main` branch is protected:

- All changes land via pull request.
- At least **1 approving review** is required before merge.
- CI must pass (lint + tests on Go 1.22 and 1.23, linux + macos).
- Direct pushes to `main` are blocked.

## Development

```sh
git clone git@github.com:pypes-dev/sendready.git
cd sendready
go test ./...
```

### Linting

We use [golangci-lint](https://golangci-lint.run/):

```sh
golangci-lint run ./...
```

### Coverage

The DNS check package has a hard floor of **80%** unit-test coverage; CI fails below that:

```sh
go test -cover ./internal/dns/...
```

### Live DNS integration tests

Live DNS checks run under the `integration` build tag and are excluded from CI:

```sh
go test -tags=integration ./internal/dns/...
```

## Pull requests

1. Branch from `main` with a descriptive name (e.g. `feat/spf-include-loop-detection`).
2. Add or update tests for any behavior change.
3. Run `go test ./...` and `golangci-lint run ./...` locally before pushing.
4. Open a PR; one of the maintainers will review.
5. Squash-merge when approved.
