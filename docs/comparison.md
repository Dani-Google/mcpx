# How mcpx compares

Most MCP gateways need a Kubernetes cluster, Docker Desktop or a full API gateway stack. mcpx is a single binary with a single YAML file, so it suits developers and small teams who want auth, policy and an audit trail without running more infrastructure.

The other columns are our summary of each project's public documentation and may be out of date. If you see a mistake, please [open an issue](https://github.com/rohitgollarahalli/mcpx/issues/new/choose).

| | mcpx | Microsoft MCP Gateway | Docker MCP Gateway | Kong AI MCP Proxy |
|---|---|---|---|---|
| **Setup time** | 5 minutes | Hours (K8s required) | Docker Desktop | Kong cluster |
| **Dependencies** | Single static binary | Kubernetes, Azure | Docker | Kong, Lua runtime |
| **Config** | One YAML file | CRDs + Helm charts | UI + profiles | kong.yaml + plugins |
| **Binary size** | About 16 MB | Cluster | Docker image | Full gateway |
| **Target users** | Devs & small teams | Enterprise Azure | Docker users | Existing Kong users |
| **Prometheus metrics** | Built-in | Via adapter | Via Docker | Via plugin |
| **Deep health checks** | Per-backend | No | No | Via plugin |
| **License** | MIT | MIT | Apache 2.0 | Apache 2.0 |
