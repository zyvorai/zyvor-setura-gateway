<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="Setura: know what actually answers. A Gateway API gateway and verifier in one binary.">

[![CI](https://github.com/zyvorai/zyvor-setura-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-setura-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-setura-gateway?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-setura-gateway/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Guide](docs/guide.md) &nbsp;·&nbsp; [Operators](docs/operators.md) &nbsp;·&nbsp; [Route map](docs/map-ai.md)

</div>

<p align="center"><b>Accepted and Programmed is not the same as correct. Prove who answered.</b></p>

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

These docs describe `main`, which can move ahead of the latest release: anything a release binary lacks is listed under [Unreleased](CHANGELOG.md#unreleased) ([release and main](docs/guide.md#release-and-main)).

## What you get

<a id="commands"></a>
<a id="lint-your-routes-before-traffic-does"></a>
<a id="change-it-without-guessing"></a>
<a id="dependencies"></a>

<table>
<tr>
<td width="33%" valign="top">

**Built-in gateway**

HTTP and HTTPS listeners, weighted routing, matching, redirects, rewrites, TLS with SNI, hot reload, status. [Guide](docs/guide.md#a-gateway-of-its-own)

</td>
<td width="33%" valign="top">

**Client-side verifier**

`explain` shows which hop broke and who answered; `check` and `gate` turn it into CI and rollout gates.

</td>
<td width="33%" valign="top">

**Offline lint**

Static analysis of Gateway and route specs with stable rule IDs, as text, JSON or SARIF. [Rules](docs/lint-rules.md)

</td>
</tr>
<tr>
<td width="33%" valign="top">

**Change safely**

`why`, `replay`, `gateway rollout`, `shadow` and `migrate check`. [Guide](docs/guide.md#change-it-without-guessing)

</td>
<td width="33%" valign="top">

**Observe**

`watch` with Prometheus metrics, `split` for canary shares, `certs`, `top`, and a read-only `ui` whose route map shows live traffic on the built-in gateway. [Dashboard](docs/ui.md)

</td>
<td width="33%" valign="top">

**Honest exit codes**

`0` passed, `1` an observed failure, `2` a setup or usage error.

</td>
</tr>
</table>

## Maturity

Not implemented: HTTP/3 and ExtensionRef filters. The gateway has not passed the upstream Gateway API conformance suite and has been load tested only on a shared Mac. The full list of limits: [docs/guide.md](docs/guide.md#a-gateway-of-its-own). What has and has not been run on a live cluster: [docs/verification.md](docs/verification.md).

## Documentation

| Topic | Pages |
|---|---|
| Start | [Guide](docs/guide.md) · [Dependencies](docs/guide.md#dependencies) · [Install](docs/install.md) · [All docs](docs/README.md) |
| Operate | [Operators](docs/operators.md) · [Runbooks](docs/runbooks.md) · [Restarts](docs/restarts.md) · [Dashboard](docs/ui.md) |
| Reference | [Built-in gateway](docs/builtin-gateway.md) · [Commands](docs/guide.md#commands) · [Telecom](docs/telecom.md) |
| Project | [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

<a id="pricing-and-licensing"></a>

## Licence

**Free** on up to 3 nodes for your own use, production included.\
**Free to evaluate** for 60 days on any number of nodes (not for production).\
**Anything else** needs a paid order: [pricing](https://zyvor.dev/pricing) · sales@zyvor.dev

Source-available under the [Zyvor Production Licence v2.0](LICENSE) with the
[Free Use Addendum](FREE-USE-ADDENDUM.md). Those files are the terms; this is a summary.
Earlier releases keep the licence they shipped with.

No key or Order is needed for the free 60-day evaluation or the 3-node free tier.

Copyright © 2026 Zyvor AI Labs Private Limited · [zyvor.dev](https://zyvor.dev)
