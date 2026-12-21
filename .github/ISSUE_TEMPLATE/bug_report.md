---
name: Bug report
about: Report a defect or unexpected behaviour in TirBase
title: "[Bug] <short description>"
labels: bug
assignees: ''

---

## Description

<!-- A clear, concise description of the bug. -->

## Steps to Reproduce

<!-- Provide the minimal sequence of steps needed to reproduce the issue. -->

1.
2.
3.

## Expected Behaviour

<!-- What did you expect to happen? -->

## Actual Behaviour

<!-- What actually happened? Include any error messages, panic output, or log lines. -->

```text
<paste output here>
```text

## Environment

| Field | Value |
| --- | --- |
| Operating System | <!-- e.g. Ubuntu 22.04 aarch64, Alpine 3.19 armv7 --> |
| Rust version | <!-- output of `rustc --version` --> |
| TirBase version / commit | <!-- output of `tirbase --version` or `git rev-parse --short HEAD` --> |
| Target architecture | <!-- e.g. x86_64, aarch64, armv7 --> |
| Deployment mode | <!-- e.g. gateway binary, tirbase-sim, SDK --> |

## Additional Context

<!-- Any other relevant information: config snippets (redact secrets), related issues,
 suspected root cause, or reproduction rate (always / intermittent). -->
