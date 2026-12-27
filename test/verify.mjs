import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditK8sManifest,
  auditK8sRbac,
  generateK8sHardenPlan,
  getSampleManifestAudit,
  validateK8sInput,
} from "../src/k8sEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Engine deterministic checks
const badManifest = auditK8sManifest({
  manifest: [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: risky",
    "spec:",
    "  template:",
    "    spec:",
    "      hostNetwork: true",
    "      containers:",
    "        - name: app",
    "          image: node:latest",
    "          securityContext:",
    "            privileged: true",
    "            runAsUser: 0",
    "          env:",
    "            - name: OPENAI_API_KEY",
    "              value: \"sk-proj-secret1234567890\"",
    "      volumes:",
    "        - name: dockersock",
    "          hostPath:",
    "            path: /var/run/docker.sock",
  ].join("\n"),
});
assert.equal(badManifest.verdict, "BLOCK");
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-001"));
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-002"));
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-003"));
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-004"));
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-007"));
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-008"));
assert.ok(badManifest.findings.some((f) => f.ruleId === "KG-009"));

const cleanManifest = getSampleManifestAudit("hardened_restricted_pod");
assert.equal(cleanManifest.verdict, "ALLOW");
assert.equal(cleanManifest.riskScore, 0);

const badRbac = auditK8sRbac({
  rbac: [
    "apiVersion: rbac.authorization.k8s.io/v1",
    "kind: ClusterRoleBinding",
    "roleRef:",
    "  kind: ClusterRole",
    "  name: cluster-admin",
    "subjects:",
    "  - kind: ServiceAccount",
    "    name: default",
  ].join("\n"),
});
assert.equal(badRbac.verdict, "BLOCK");
assert.ok(badRbac.findings.some((f) => f.ruleId === "KG-005"));

const plan = generateK8sHardenPlan({
  manifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: node:20",
});
assert.ok(plan.patches.hardenedDeploymentYaml.includes("runAsNonRoot: true"));
assert.ok(plan.patches.defaultDenyNetworkPolicyYaml.includes("NetworkPolicy"));

assert.ok(validateK8sInput({ repo: "http://169.254.169.254" }));
assert.equal(validateK8sInput({ repo: "gewenbo01-debug/kubeguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt check
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "b".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x" + "0".repeat(24) + "240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19_000_000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/manifest",
    "/api/sample/rbac",
    "/api/sample/harden-plan",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/kubernetes-privileged-pod-and-hostpath-escape",
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed`);
  }

  for (const p of [
    "/api/k8s/audit-manifest",
    "/api/k8s/audit-rbac",
    "/api/k8s/harden-plan",
    "/api/k8s/fixtures",
  ]) {
    const r = await fetch(`${base}${p}`, { method: p.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `${p} expected 402`);
    const hdr = r.headers.get("payment-required");
    assert.ok(hdr && hdr.length <= 8192, `${p} PAYMENT-REQUIRED header missing or > 8KB (${hdr?.length})`);
  }

  const mcpRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpRes.result.tools.length, 4);
  for (const t of mcpRes.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.inputSchema.additionalProperties, false);
  }
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke check
const cliRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], { encoding: "utf8" });
assert.equal(cliRes.status, 0);
assert.ok(JSON.parse(cliRes.stdout).verdict === "BLOCK");

const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRes.status, 0);
assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

console.log("KubeGuard x402 verification passed (all checks OK).");
