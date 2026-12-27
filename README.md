# KubeGuard x402 · Kubernetes Manifest, RBAC & Cloud-Bill Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-kubeguard-x402-079f1dde/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-kubeguard-x402-079f1dde)

Deterministic sub-5ms scanner for Kubernetes YAML (`Deployment`, `StatefulSet`, `DaemonSet`, `CronJob`, `Pod`, `ClusterRole`, `ClusterRoleBinding`, `Ingress`), Helm rendered manifests, and AI-generated `kubectl apply` payloads over REST, Base USDC `x402`, Streamable HTTP MCP, and zero-network `stdio` CLI.

## Links

- **Live Portal:** [kubeguard.psyverse.fun](https://kubeguard.psyverse.fun)
- **Remote MCP (`streamable-http`):** `https://kubeguard.psyverse.fun/mcp`
- **Glama Connector:** [glama.ai/mcp/connectors/io.github.gewenbo01-debug/kubeguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/kubeguard-x402)
- **GitHub:** [github.com/gewenbo01-debug/kubeguard-x402](https://github.com/gewenbo01-debug/kubeguard-x402)
- **Sovereign AI Hub (All-85-Kit Bundle):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)

## Paid x402 Endpoints (Base USDC `eip155:8453`)

| Endpoint | Price | Output |
| :--- | :--- | :--- |
| `POST /api/k8s/audit-manifest` | `$0.002` | Blocks `privileged: true`, `hostPath`, root UID 0, missing `limits`, inline secrets & `:latest` tags |
| `POST /api/k8s/audit-rbac` | `$0.002` | Catches wildcard RBAC `verbs: ["*"]`, `cluster-admin` bindings & cluster-wide secret read |
| `POST /api/k8s/harden-plan` | `$0.003` | Emits Pod Security Standards Restricted YAML patch + bounded `resources` + least-privilege RBAC |
| `GET /api/k8s/fixtures` | `$0.002` | Generates 5 calibrated Kubernetes & RBAC chaos fixtures |

## Zero-Network CLI & `stdio` MCP

```bash
npx -y github:gewenbo01-debug/kubeguard-x402 --audit --sample
npx -y github:gewenbo01-debug/kubeguard-x402 --scan-dir ./k8s
npx -y github:gewenbo01-debug/kubeguard-x402 --harden deployment.yaml
npx -y github:gewenbo01-debug/kubeguard-x402 --stdio
```

## License

MIT
