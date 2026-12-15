# TirBase — Claude guidance

Read [`AGENTS.md`](AGENTS.md) first, then [`docs/programs/northstar.md`](docs/programs/northstar.md).

`docs/programs/northstar.md` is the product and engineering doctrine. Do not reintroduce
Backend-as-a-Service or generic sync-engine positioning, do not add customer-stack
dependencies to the core crates, and answer the §10 evaluation questions for any
architectural change. Run `bash scripts/check-northstar.sh` alongside the existing claim
gates.
