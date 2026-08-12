# api-proxy

This repo is to host the api proxy container.

A multi-tenant API proxy that constrains what an autonomous workload can do with a third-party
API credential. The workload calls the proxy instead of the upstream; the proxy authenticates
the workload, evaluates the request against policy, injects the upstream credential, and records
an auditable event. The workload never holds the upstream credential.

## Documentation

- [Architectural design](docs/architecture.md) — reference architecture, threat model, tenancy
  and isolation model, credential custody, policy lifecycle, deployment topology, and control
  framework mapping.

## Status

Design phase. No implementation yet — see
[the delivery roadmap](docs/architecture.md#17-delivery-roadmap) for sequencing and
[decisions required](docs/architecture.md#18-decisions-required) for open questions.
