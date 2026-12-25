<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/social/setura-banner-dark.png">
  <img src="docs/social/setura-banner-light.png" width="840" alt="Setura: know what actually answers. A Gateway API gateway and verifier in one binary.">
</picture>

[![CI](https://github.com/zyvorai/zyvor-setura-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-setura-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-setura-gateway?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-setura-gateway/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Guide](docs/guide.md) &nbsp;·&nbsp; [Operators](docs/operators.md) &nbsp;·&nbsp; [Route map](docs/map-ai.md)

</div>

![Setura checks DNS, TCP, TLS, HTTP and backend identity in order and stops at the first failure.](assets/pipeline.png)

A route can be **Accepted**, **Programmed**, and still send your users to the wrong application. Setura is one static Go binary for macOS and Linux with a Gateway API data plane of its own (no Envoy required) and a verifier that sends a real request down the client path of any gateway.

## Quickstart

Install a release binary (all options, including `go install`, packages and the container image: [docs/install.md](docs/install.md)):

```sh
curl -fsSLO https://raw.githubusercontent.com/zyvorai/zyvor-setura-gateway/main/install.sh
sh install.sh --dry-run                    # checksum-verified installer, shows its plan first
sh install.sh                              # into ~/.local/bin; add that to PATH if it is not there
```

Run a gateway and verify it, with no Kubernetes and no Envoy:

```sh
curl -fsSL --create-dirs -o examples/builtin-demo.json https://raw.githubusercontent.com/zyvorai/zyvor-setura-gateway/main/examples/builtin-demo.json   # not needed in a checkout
setura gateway up examples/builtin-demo.json
```

In another terminal (the demo is a 90/10 canary):

```sh
setura explain http://orders.mactra.test:8080/checkout --address 127.0.0.1
setura bench   http://orders.mactra.test:8080/checkout --address 127.0.0.1 --requests 400 --concurrency 10
```

`main` is ahead of the latest release; what a release binary lacks is listed under [Unreleased](CHANGELOG.md#unreleased) and in the [guide](docs/guide.md#release-and-main).

## What you get

<a id="commands"></a>
<a id="lint-your-routes-before-traffic-does"></a>
<a id="change-it-without-guessing"></a>
<a id="dependencies"></a>

| Feature | What it does |
|---|---|
| **Built-in gateway** | HTTP and HTTPS listeners, weighted routing, matching, redirects, rewrites, TLS with SNI, hot reload, status. [Guide](docs/guide.md#a-gateway-of-its-own) |
| **Client-side verifier** | `explain` shows which hop broke and who answered; `check` and `gate` turn it into CI and rollout gates. |
| **Offline lint** | Static analysis of Gateway and route specs with stable rule IDs, as text, JSON or SARIF. [Rules](docs/lint-rules.md) |
| **Change safely** | `why`, `replay`, `gateway rollout`, `shadow` and `migrate check`. [Guide](docs/guide.md#change-it-without-guessing) |
| **Observe** | `watch` with Prometheus metrics, `split` for canary shares, `certs`, `top` and a read-only `ui`. |
| **Honest exit codes** | `0` passed, `1` an observed failure, `2` a setup or usage error. |

## Maturity

Not implemented: HTTP/3 and ExtensionRef filters. The gateway has not passed the upstream Gateway API conformance suite and has been load tested only on a shared Mac. The full list of limits: [docs/guide.md](docs/guide.md#a-gateway-of-its-own). What has and has not been run on a live cluster: [docs/verification.md](docs/verification.md).

## Documentation

| Topic | Pages |
|---|---|
| Start | [Guide](docs/guide.md) · [Dependencies](docs/guide.md#dependencies) · [Install](docs/install.md) · [All docs](docs/README.md) |
| Operate | [Operators](docs/operators.md) · [Runbooks](docs/runbooks.md) · [Restarts](docs/restarts.md) |
| Reference | [Built-in gateway](docs/builtin-gateway.md) · [Commands](docs/guide.md#commands) · [Telecom](docs/telecom.md) |
| Project | [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## Donate

If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Zyvor Enterprise (supported releases, SLAs, a named contact and enterprise features) is separate: [sales@zyvor.dev](mailto:sales@zyvor.dev).

<a id="pricing-and-licensing"></a>

## License

**Free, with no order** ([Setura Gateway Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Zyvor Setura is **source-available** under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt); see [NOTICE](NOTICE)). Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed.

| Plan | Price | For |
| --- | --- | --- |
| **Evaluate** | 30-day trial on request from sales@zyvor.dev | Trying it out |
| **Production** | **USD 101** / cluster / year · INR 9,999 incl. 18% GST in India | Each cluster you gate, probe and lint in production |
| **Team** | **USD 505** / year for up to 10 clusters · INR 49,999 incl. 18% GST in India | Platform teams running several clusters |
| **Enterprise** | Custom | More than 10 clusters, supported releases, an SLA and a named contact |

Prices: INR includes 18% GST in India; US dollars are for customers outside India and exclude tax.

Buy or get a quote at [zyvor.dev/buy](https://zyvor.dev/buy?utm_source=github&utm_medium=setura&utm_campaign=readme_license) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=setura&utm_campaign=readme_license) · [sales@zyvor.dev](mailto:sales@zyvor.dev). A 30-day trial key is available at [zyvor.dev/trial/start](https://zyvor.dev/trial/start).

Copyright © 2026 Zyvor AI Labs Private Limited · [zyvor.dev](https://zyvor.dev)
