# Security Policy

## Supported Versions

OpenTSM is pre-release (0.1.0) and under active development. Only the latest commit on `main` receives security fixes. Future release tags will anchor audited baselines.

| Version | Supported |
|---|---|
| `main` (pre-release) | Yes |
| Older commits | No |

## Reporting a Vulnerability

Please do not report security vulnerabilities in public issues or pull requests. Report them privately through GitHub Security Advisories on the repository's Security tab, or by email to `heruoqing@iscas.ac.cn`. Include the affected commit, a description of the impact, and steps to reproduce. We aim to acknowledge reports within 7 days.

## Security Model Scope

OpenTSM provides `no_std` traits, CoVE v0.7 wire types, and page, fence, and TVM-registry state machines. The Kani harnesses, TLA+ model, and tests check the core state machines within bounded configurations (page ownership, conversion and invalidation fence ordering, and TVM teardown permits).

The TSM integrator remains responsible for platform isolation (PMP/MPT and IOMMU configuration), G-stage page tables and TLB shootdowns, wiping reclaimed pages, host memory access in `HostMemory` implementations, attestation cryptography, and trap handling. Bugs in those layers or in a TSM built on OpenTSM should be reported to that TSM's maintainers unless the root cause is in OpenTSM itself.
