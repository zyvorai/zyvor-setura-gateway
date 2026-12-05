# CI runners

Where this repository's workflows run, and how to run the same checks on your own machine. For using Setura inside
your own CI, see [CI integrations](ci.md).

## GitHub-hosted runners only

Every job in `.github/workflows/` runs on a GitHub-hosted runner. The workflows have **no self-hosted runner support**:
there is no runner variable or label switch.

| Workflow | When | Runners |
| --- | --- | --- |
| `ci.yml` | pushes to `main`, pull requests | `ubuntu-latest` and `macos-latest` (`host`), `ubuntu-latest` (`stress`, `k3s`) |
| `conformance.yml` | weekly, manual | `ubuntu-latest` |
| `release.yml`, `image.yml` | `v*` tags | `ubuntu-latest` |
| `pages.yml` | pushes to `main` that touch the site, manual | `ubuntu-latest` |

## Do not attach a self-hosted runner to this repository

This is a public repository. A self-hosted runner attached to it can be made to **run code from a stranger's pull
request** on that machine: a pull request can change the workflow files to target the runner. That code can read what the
runner user can read, reach the machine's network, and leave something behind for later jobs. GitHub's approval setting
for workflows from forks is not a sufficient protection. It is not recommended, and this project does not support it.

If you need Actions on your own hardware, use a private copy of the repository that you control, with a disposable,
isolated machine. That requires changing `runs-on` in the copy.

## Running the checks yourself

With Go and `make` ([CONTRIBUTING.md](../CONTRIBUTING.md) lists the versions; CI uses the current stable Go):

```sh
make vet                 # go vet and gofmt
make test                # go test -race, then scripts/test-install.sh
make build && bin/setura version
make test-ipv6           # fails, instead of skipping, if the host cannot run the IPv6 and dual-stack tests
go test -race -count=3 ./internal/gateway
go test -count=1 -run '^Fuzz' ./internal/gateway ./internal/setura
make e2e                 # end-to-end feature test on 127.0.0.1; not part of ci.yml
```

`ci.yml` also does the following, which the commands above do not cover. Copy the steps from the workflow to reproduce
them:

- package install tests in Rocky Linux and Fedora containers (Linux, Docker);
- the built-in gateway smoke and the Compose demo stack (Docker);
- the benchmark and load generator smoke runs;
- the `k3s` job: a privileged K3s container, Envoy Gateway and cluster smoke tests (Docker, `kubectl`, `helm`). Run it
  only on a disposable machine; it writes `~/.kube/config`.

## Limits

- A Linux machine does not cover the macOS leg of `ci.yml`, and a Mac does not cover the Linux-only steps.
- Release signing, provenance and the multi-arch image depend on GitHub Actions identity and come only from the tag
  workflows. Signing and notarising the macOS `.pkg` files is a separate manual maintainer step: see
  [Release process](release-process.md).
