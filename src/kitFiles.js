import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_SRC = fs.readFileSync(path.join(__dirname, "k8sEngine.js"), "utf8");

export function buildSampleKitFiles() {
  return [
    {
      name: "README.txt",
      content: [
        "KubeGuard x402 Free Sample Kit",
        "Portal: https://kubeguard.psyverse.fun",
        "Full 6-file MIT K8s Hardening Kit ($19 USDC/USDT or PayPal): https://kubeguard.psyverse.fun/#kit",
        "Bundle All 85 Kits ($59): https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
    {
      name: "hardened-restricted-deployment.yaml",
      content: [
        "apiVersion: apps/v1",
        "kind: Deployment",
        "metadata:",
        "  name: hardened-api",
        "spec:",
        "  template:",
        "    spec:",
        "      automountServiceAccountToken: false",
        "      securityContext:",
        "        runAsNonRoot: true",
        "        runAsUser: 10001",
        "        seccompProfile:",
        "          type: RuntimeDefault",
        "      containers:",
        "        - name: api",
        "          image: ghcr.io/acme/api:1.4.2@sha256:c13b26e7e602ef2f1074aef304ce6e9b7dd284c419b35a89fcf3da5e4339cbf6",
        "          securityContext:",
        "            allowPrivilegeEscalation: false",
        "            readOnlyRootFilesystem: true",
        "            capabilities:",
        "              drop: [\"ALL\"]",
        "          resources:",
        "            requests: { cpu: \"100m\", memory: \"128Mi\" }",
        "            limits: { cpu: \"500m\", memory: \"256Mi\" }",
      ].join("\n"),
    },
  ];
}

export function buildKubeGuardKitFiles() {
  return [
    {
      name: "kubeguard-engine.mjs",
      content: ENGINE_SRC,
    },
    {
      name: "claude-k8s-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
// Wire into .claude/settings.json PreToolUse (Write|Edit) to block insecure Kubernetes YAML writes
import path from "node:path";
import { auditK8sManifest, auditK8sRbac } from "./kubeguard-engine.mjs";

let raw = "";
for await (const c of process.stdin) raw += c;
const payload = JSON.parse(raw || "{}");
const filePath = payload?.tool_input?.file_path || "";
const content = payload?.tool_input?.content || payload?.tool_input?.new_string || "";
const ext = path.extname(filePath).toLowerCase();

if ((ext === ".yaml" || ext === ".yml") && /apiVersion\\s*:/m.test(content) && /kind\\s*:/m.test(content)) {
  const isRbac = /kind\\s*:\\s*(Cluster)?Role(Binding)?\\b/i.test(content);
  const audit = isRbac ? auditK8sRbac({ rbac: content, filename: filePath }) : auditK8sManifest({ manifest: content, filename: filePath });
  if (audit.verdict === "BLOCK") {
    console.error(JSON.stringify({ decision: "block", reason: \`KubeGuard blocked \${filePath}: \${audit.findings.map((f) => f.ruleId + ":" + f.title).join("; ")}\` }));
    process.exit(2);
  }
}
`,
    },
    {
      name: "kubeguard-cli.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditK8sManifest, auditK8sRbac } from "./kubeguard-engine.mjs";

const dir = process.argv[2] || ".";
let blocked = false;
for (const name of fs.readdirSync(dir)) {
  const low = name.toLowerCase();
  if (!low.endsWith(".yaml") && !low.endsWith(".yml")) continue;
  const full = path.join(dir, name);
  const text = fs.readFileSync(full, "utf8");
  if (!/apiVersion\\s*:/m.test(text) || !/kind\\s*:/m.test(text)) continue;
  const isRbac = /kind\\s*:\\s*(Cluster)?Role(Binding)?\\b/i.test(text);
  const res = isRbac ? auditK8sRbac({ rbac: text, filename: full }) : auditK8sManifest({ manifest: text, filename: full });
  console.log(JSON.stringify(res, null, 2));
  if (res.verdict === "BLOCK") blocked = true;
}
if (blocked) process.exit(1);
`,
    },
    {
      name: "github-workflow-kubeguard.yml",
      content: `name: KubeGuard Kubernetes Firewall
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  kubeguard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
        with:
          node-version: 20
      - run: node ./kubeguard-cli.mjs ./k8s
`,
    },
    {
      name: "hardened-k8s-baselines.yaml",
      content: [
        "# Pod Security Standards: Restricted Deployment + Default-Deny NetworkPolicy",
        "apiVersion: v1",
        "kind: Namespace",
        "metadata:",
        "  name: production",
        "  labels:",
        "    pod-security.kubernetes.io/enforce: restricted",
        "    pod-security.kubernetes.io/audit: restricted",
        "    pod-security.kubernetes.io/warn: restricted",
        "---",
        "apiVersion: networking.k8s.io/v1",
        "kind: NetworkPolicy",
        "metadata:",
        "  name: default-deny-all",
        "  namespace: production",
        "spec:",
        "  podSelector: {}",
        "  policyTypes: [\"Ingress\", \"Egress\"]",
      ].join("\n"),
    },
    {
      name: "README.md",
      content: [
        "# KubeGuard Kubernetes Hardening Kit v1.0 (MIT)",
        "",
        "Zero-dependency Kubernetes YAML & RBAC firewall + Claude Code PreToolUse hook.",
        "Portal: https://kubeguard.psyverse.fun",
        "Bundle: https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
  ];
}
