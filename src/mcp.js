import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditK8sManifest,
  auditK8sRbac,
  generateK8sHardenPlan,
  getSampleHardenPlan,
  getSampleManifestAudit,
  getSampleRbacAudit,
  validateK8sInput,
} from "./k8sEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_k8s_manifest",
    description:
      "Deterministic pre-apply Kubernetes YAML firewall: detects privileged: true, hostPath docker.sock mounts, hostNetwork/hostPID, root UID 0, missing CPU/memory limits, inline env secrets, and :latest image tags.",
    annotations: {
      title: "Kubernetes Manifest & Pod Security Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        manifest: { type: "string", maxLength: 131072, description: "Raw Kubernetes YAML manifest" },
        filename: { type: "string", description: "Optional path label (default deployment.yaml)" },
        sample: { type: "boolean", description: "Return calibrated privileged + hostPath sample audit" },
      },
    },
  },
  {
    name: "audit_k8s_rbac",
    description:
      "Deterministic Kubernetes RBAC firewall: catches wildcard verbs:[*] / resources:[*], cluster-admin ClusterRoleBindings, cluster-wide secret reads, and pods/exec grants.",
    annotations: {
      title: "Kubernetes RBAC Privilege-Escalation Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        rbac: { type: "string", maxLength: 131072, description: "Raw Kubernetes ClusterRole/Role/Binding YAML" },
        filename: { type: "string", description: "Optional path label (default rbac.yaml)" },
        sample: { type: "boolean", description: "Return calibrated cluster-admin RBAC sample audit" },
      },
    },
  },
  {
    name: "generate_k8s_harden_plan",
    description:
      "Audit Kubernetes YAML and emit deterministic Pod Security Standards Restricted Deployment, least-privilege Role, and default-deny NetworkPolicy YAML patches.",
    annotations: {
      title: "Kubernetes Restricted PSS & RBAC Harden Planner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        manifest: { type: "string", maxLength: 131072, description: "Raw Kubernetes workload YAML" },
        rbac: { type: "string", maxLength: 131072, description: "Optional Kubernetes RBAC YAML" },
        filename: { type: "string", description: "Optional path label" },
        sample: { type: "boolean", description: "Return calibrated hardening plan sample" },
      },
    },
  },
  {
    name: "get_kubeguard_health",
    description: "Check KubeGuard x402 service health, Base USDC treasury address, and deterministic Kubernetes rule engine status.",
    annotations: {
      title: "KubeGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_kubeguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_k8s_manifest") {
      const manifest = args.manifest;
      if (!args.sample && !manifest) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'manifest' YAML string or set sample: true" }],
        });
      }
      if (manifest) {
        const err = validateK8sInput({ manifest });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/k8s/audit-manifest",
        amountAtomic: PRICING.auditManifestAtomic,
        description: "Kubernetes manifest & Pod Security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !manifest
            ? getSampleManifestAudit("privileged_hostpath_deployment")
            : auditK8sManifest({ manifest, filename: args.filename || "deployment.yaml" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_k8s_rbac") {
      const rbac = args.rbac;
      if (!args.sample && !rbac) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'rbac' YAML string or set sample: true" }],
        });
      }
      if (rbac) {
        const err = validateK8sInput({ rbac });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/k8s/audit-rbac",
        amountAtomic: PRICING.auditRbacAtomic,
        description: "Kubernetes RBAC privilege-escalation audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !rbac
            ? getSampleRbacAudit("wildcard_cluster_admin_rbac")
            : auditK8sRbac({ rbac, filename: args.filename || "rbac.yaml" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "generate_k8s_harden_plan") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/k8s/harden-plan",
        amountAtomic: PRICING.hardenPlanAtomic,
        description: "Kubernetes Pod Security Restricted hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || (!args.manifest && !args.rbac)
            ? getSampleHardenPlan("privileged_hostpath_deployment")
            : generateK8sHardenPlan({
                manifest: args.manifest || null,
                rbac: args.rbac || null,
                filename: args.filename || "deployment.yaml",
              }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Unsupported method: ${method}`);
}
