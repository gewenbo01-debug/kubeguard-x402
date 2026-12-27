import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  KUBEGUARD_GUIDES,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  generateK8sFixtures,
  getSampleHardenPlan,
  getSampleManifestAudit,
  getSampleRbacAudit,
} from "./k8sEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/k8s/audit-manifest`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic Kubernetes manifest firewall: blocks privileged pods, hostPath docker.sock escapes, root UID 0, missing resource limits & inline env secrets ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditManifestAtomic,
        "Kubernetes manifest & Pod Security audit ($0.002 Base USDC)",
        `${baseUrl}/api/k8s/audit-manifest`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/k8s/audit-rbac`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic Kubernetes RBAC firewall: blocks verbs:[*], resources:[*], cluster-admin bindings & cluster-wide secret reads ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditRbacAtomic,
        "Kubernetes RBAC privilege-escalation audit ($0.002 Base USDC)",
        `${baseUrl}/api/k8s/audit-rbac`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/k8s/harden-plan`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Audit Kubernetes YAML and emit Pod Security Restricted Deployment, least-privilege Role & default-deny NetworkPolicy ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenPlanAtomic,
        "Kubernetes Pod Security Restricted hardening plan ($0.003 Base USDC)",
        `${baseUrl}/api/k8s/harden-plan`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/k8s/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated Kubernetes Deployment & RBAC security chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated Kubernetes security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/k8s/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Kubernetes Manifest, RBAC & Cloud-Bill Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/manifest`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Kubernetes YAML & RBAC firewall catching privileged pods, hostPath escapes, wildcard cluster-admin roles, missing CPU/memory limits & inline secrets.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/k8s/audit-manifest", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditManifestAtomic },
        { path: "/api/k8s/audit-rbac", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditRbacAtomic },
        { path: "/api/k8s/harden-plan", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenPlanAtomic },
        { path: "/api/k8s/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleManifest = getSampleManifestAudit("privileged_hostpath_deployment");
  const sampleRbac = getSampleRbacAudit("wildcard_cluster_admin_rbac");
  const sampleHarden = getSampleHardenPlan("privileged_hostpath_deployment");
  const sampleFixtures = generateK8sFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic Kubernetes manifest, Helm YAML & RBAC security, Pod Security Standards & cloud-bill firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/manifest, /api/sample/rbac, /api/sample/harden-plan, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 KubeGuard Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/manifest": {
        get: {
          operationId: "getSampleManifestAudit",
          summary: "Calibrated offline Kubernetes Deployment security audit sample",
          security: [],
          responses: {
            "200": { description: "Sample Kubernetes manifest audit JSON", content: { "application/json": { example: sampleManifest } } },
          },
        },
      },
      "/api/sample/rbac": {
        get: {
          operationId: "getSampleRbacAudit",
          summary: "Calibrated offline Kubernetes RBAC escalation sample",
          security: [],
          responses: {
            "200": { description: "Sample Kubernetes RBAC audit JSON", content: { "application/json": { example: sampleRbac } } },
          },
        },
      },
      "/api/sample/harden-plan": {
        get: {
          operationId: "getSampleHardenPlan",
          summary: "Calibrated Pod Security Restricted Deployment & least-privilege RBAC patch sample",
          security: [],
          responses: {
            "200": { description: "Sample harden plan JSON", content: { "application/json": { example: sampleHarden } } },
          },
        },
      },
      "/api/k8s/audit-manifest": {
        post: {
          operationId: "auditK8sManifest",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit Kubernetes Workload & Ingress YAML",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    manifest: { type: "string", description: "Raw Kubernetes YAML manifest" },
                    repo: { type: "string", description: "Optional public GitHub owner/repo" },
                    filename: { type: "string", default: "deployment.yaml" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  manifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
                  filename: "deployment.yaml",
                },
              },
            },
          },
          responses: {
            "200": { description: "Kubernetes manifest audit JSON", content: { "application/json": { example: sampleManifest } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/k8s/audit-rbac": {
        post: {
          operationId: "auditK8sRbac",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit Kubernetes ClusterRole / RoleBinding YAML",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    rbac: { type: "string", description: "Raw Kubernetes RBAC YAML" },
                    filename: { type: "string", default: "rbac.yaml" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  rbac: "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n  - verbs: [\"*\"]\n",
                  filename: "rbac.yaml",
                },
              },
            },
          },
          responses: {
            "200": { description: "RBAC audit JSON", content: { "application/json": { example: sampleRbac } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/k8s/harden-plan": {
        post: {
          operationId: "generateK8sHardenPlan",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to emit Pod Security Restricted YAML & least-privilege RBAC",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    manifest: { type: "string" },
                    rbac: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  manifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
                },
              },
            },
          },
          responses: {
            "200": { description: "Hardened Kubernetes patch plan JSON", content: { "application/json": { example: sampleHarden } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/k8s/fixtures": {
        get: {
          operationId: "getK8sFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 Kubernetes security chaos fixtures",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            "200": { description: "Kubernetes security fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    `> Deterministic sub-5ms Kubernetes manifest, Helm YAML & RBAC security, Pod Security Standards & autoscaler-bill firewall via Base USDC x402 ($0.002-$0.003), Remote/Stdio MCP, and $19 self-hosted MIT kit.`,
    "",
    "## Free Discovery & Preview Endpoints",
    `- Health & pricing: ${baseUrl}/api/health`,
    `- Sample Manifest audit: ${baseUrl}/api/sample/manifest`,
    `- Sample RBAC audit: ${baseUrl}/api/sample/rbac`,
    `- Sample Harden Plan: ${baseUrl}/api/sample/harden-plan`,
    `- Sample Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- MCP Streamable HTTP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base Mainnet USDC)",
    `- POST ${baseUrl}/api/k8s/audit-manifest ($0.002 USDC)`,
    `- POST ${baseUrl}/api/k8s/audit-rbac ($0.002 USDC)`,
    `- POST ${baseUrl}/api/k8s/harden-plan ($0.003 USDC)`,
    `- GET ${baseUrl}/api/k8s/fixtures ($0.002 USDC)`,
    "",
    "## Guides",
    ...KUBEGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
    "## Self-Hosted Kit & Bundle",
    `- $19 KubeGuard Hardening Kit (6 zero-dep files): ${baseUrl}/#kit`,
    `- Sovereign AI All-85-Kit Bundle ($59): ${HUB_URL}`,
    `- Unified Payment Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
