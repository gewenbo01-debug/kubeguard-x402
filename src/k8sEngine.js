import crypto from "node:crypto";

const RULES = {
  KG001: {
    ruleId: "KG-001",
    severity: "CRITICAL",
    weight: 35,
    title: "Privileged container or privilege escalation allowed",
    remediation: "Set securityContext.privileged: false and securityContext.allowPrivilegeEscalation: false.",
  },
  KG002: {
    ruleId: "KG-002",
    severity: "CRITICAL",
    weight: 35,
    title: "Host namespace sharing enabled (hostNetwork / hostPID / hostIPC)",
    remediation: "Remove hostNetwork: true, hostPID: true, and hostIPC: true to preserve pod namespace isolation.",
  },
  KG003: {
    ruleId: "KG-003",
    severity: "CRITICAL",
    weight: 35,
    title: "Sensitive hostPath volume mount (docker.sock, /etc, /proc, /sys, or /)",
    remediation: "Remove hostPath mounts pointing to host sockets or root/system paths; use emptyDir or PVC instead.",
  },
  KG004: {
    ruleId: "KG-004",
    severity: "CRITICAL",
    weight: 30,
    title: "Workload runs as root UID 0 or omits runAsNonRoot: true",
    remediation: "Set securityContext.runAsNonRoot: true and securityContext.runAsUser: 10001.",
  },
  KG005: {
    ruleId: "KG-005",
    severity: "CRITICAL",
    weight: 35,
    title: "Wildcard RBAC escalation, cluster-admin binding, or cluster-wide secret access",
    remediation: "Replace wildcard '*' verbs/resources and cluster-admin bindings with namespace-scoped Role least privilege.",
  },
  KG006: {
    ruleId: "KG-006",
    severity: "HIGH",
    weight: 20,
    title: "Dangerous Linux capabilities or missing capabilities.drop: [ALL]",
    remediation: "Add securityContext.capabilities.drop: ['ALL'] and remove SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or ALL.",
  },
  KG007: {
    ruleId: "KG-007",
    severity: "HIGH",
    weight: 20,
    title: "Missing CPU/memory resource limits or requests (OOM & autoscaler bill risk)",
    remediation: "Define resources.requests and resources.limits (cpu and memory) on every container.",
  },
  KG008: {
    ruleId: "KG-008",
    severity: "HIGH",
    weight: 20,
    title: "Plaintext secret or credential embedded inline in env or Secret manifest",
    remediation: "Move sensitive env vars to valueFrom.secretKeyRef or ExternalSecret CSI instead of inline literals.",
  },
  KG009: {
    ruleId: "KG-009",
    severity: "MEDIUM",
    weight: 15,
    title: "Mutable :latest or untagged container image without @sha256 digest",
    remediation: "Pin container images to an immutable version tag and @sha256:<digest>.",
  },
  KG010: {
    ruleId: "KG-010",
    severity: "MEDIUM",
    weight: 15,
    title: "Default automountServiceAccountToken not disabled on workload",
    remediation: "Set automountServiceAccountToken: false unless the workload explicitly calls the Kubernetes API.",
  },
  KG011: {
    ruleId: "KG-011",
    severity: "MEDIUM",
    weight: 10,
    title: "Writable container root filesystem (readOnlyRootFilesystem: true omitted)",
    remediation: "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for /tmp if needed.",
  },
  KG012: {
    ruleId: "KG-012",
    severity: "MEDIUM",
    weight: 10,
    title: "Missing readiness/liveness probes or Ingress without TLS",
    remediation: "Configure readinessProbe + livenessProbe on workloads and spec.tls on Ingress resources.",
  },
};

const SAMPLES = {
  privileged_hostpath_deployment: [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: payment-worker",
    "spec:",
    "  replicas: 2",
    "  template:",
    "    spec:",
    "      hostNetwork: true",
    "      hostPID: true",
    "      containers:",
    "        - name: worker",
    "          image: ghcr.io/acme/worker:latest",
    "          securityContext:",
    "            privileged: true",
    "            runAsUser: 0",
    "          volumeMounts:",
    "            - name: dockersock",
    "              mountPath: /var/run/docker.sock",
    "      volumes:",
    "        - name: dockersock",
    "          hostPath:",
    "            path: /var/run/docker.sock",
  ].join("\n"),

  wildcard_cluster_admin_rbac: [
    "apiVersion: rbac.authorization.k8s.io/v1",
    "kind: ClusterRole",
    "metadata:",
    "  name: ci-deployer-role",
    "rules:",
    "  - apiGroups: [\"*\"]",
    "    resources: [\"*\", \"secrets\"]",
    "    verbs: [\"*\", \"get\", \"list\", \"watch\"]",
    "---",
    "apiVersion: rbac.authorization.k8s.io/v1",
    "kind: ClusterRoleBinding",
    "metadata:",
    "  name: ci-deployer-binding",
    "roleRef:",
    "  apiGroup: rbac.authorization.k8s.io",
    "  kind: ClusterRole",
    "  name: cluster-admin",
    "subjects:",
    "  - kind: ServiceAccount",
    "    name: default",
    "    namespace: production",
  ].join("\n"),

  missing_limits_inline_secret: [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: api-gateway",
    "spec:",
    "  template:",
    "    spec:",
    "      containers:",
    "        - name: api",
    "          image: node:20",
    "          env:",
    "            - name: OPENAI_API_KEY",
    "              value: \"sk-proj-prod1234567890secret\"",
    "            - name: DATABASE_URL",
    "              value: \"postgres://admin:SuperSecret99@db:5432/prod\"",
  ].join("\n"),

  unpinned_latest_writable_root: [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: web-frontend",
    "spec:",
    "  template:",
    "    spec:",
    "      securityContext:",
    "        runAsNonRoot: true",
    "        runAsUser: 10001",
    "      containers:",
    "        - name: web",
    "          image: nginx:latest",
    "          securityContext:",
    "            allowPrivilegeEscalation: false",
    "            capabilities:",
    "              drop: [\"ALL\"]",
    "          resources:",
    "            requests: { cpu: \"100m\", memory: \"128Mi\" }",
    "            limits: { cpu: \"500m\", memory: \"256Mi\" }",
    "          readinessProbe:",
    "            httpGet: { path: /health, port: 8080 }",
  ].join("\n"),

  hardened_restricted_pod: [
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
    "            runAsNonRoot: true",
    "            runAsUser: 10001",
    "            capabilities:",
    "              drop:",
    "                - ALL",
    "          resources:",
    "            requests:",
    "              cpu: \"100m\"",
    "              memory: \"128Mi\"",
    "            limits:",
    "              cpu: \"500m\"",
    "              memory: \"256Mi\"",
    "          readinessProbe:",
    "            httpGet:",
    "              path: /api/health",
    "              port: 3000",
    "          livenessProbe:",
    "            httpGet:",
    "              path: /api/health",
    "              port: 3000",
  ].join("\n"),
};

function makeFinding(rule, lineNumber = null, evidence = "") {
  return {
    ruleId: rule.ruleId,
    severity: rule.severity,
    weight: rule.weight,
    title: rule.title,
    line: lineNumber,
    evidence: evidence ? String(evidence).trim().slice(0, 140) : null,
    remediation: rule.remediation,
  };
}

function findLine(text, regex) {
  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (regex.test(lines[i])) {
      return { line: i + 1, text: lines[i].trim() };
    }
  }
  return null;
}

function splitDocs(yamlText) {
  return String(yamlText || "")
    .split(/^---\s*$/m)
    .map((d) => d.trim())
    .filter(Boolean);
}

function detectKinds(doc) {
  return [...doc.matchAll(/^\s*kind\s*:\s*([A-Za-z0-9_]+)/gm)].map((m) => m[1]);
}

function scoreAndVerdict(findings) {
  const rawScore = findings.reduce((sum, f) => sum + f.weight, 0);
  const riskScore = Math.min(100, rawScore);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const verdict = hasCritical || riskScore >= 60 ? "BLOCK" : riskScore >= 20 ? "ASK_HUMAN" : "ALLOW";
  return { riskScore, verdict };
}

function buildReceipt(kind, filename, findings) {
  return crypto
    .createHash("sha256")
    .update(JSON.stringify({ kind, filename, rules: findings.map((f) => f.ruleId) }))
    .digest("hex");
}

export function validateK8sInput({ manifest, rbac, repo } = {}) {
  for (const [label, val] of [
    ["manifest", manifest],
    ["rbac", rbac],
  ]) {
    if (val !== undefined && val !== null) {
      if (typeof val !== "string") return `'${label}' must be a string.`;
      if (val.length > 131072) return `'${label}' exceeds 128KB limit.`;
    }
  }
  if (repo !== undefined && repo !== null && String(repo).trim() !== "") {
    const r = String(repo).trim();
    if (/^https?:\/\//i.test(r) || /(^|\.)(169\.254|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|localhost)/i.test(r)) {
      return "Pass a public GitHub 'owner/repo' slug only (arbitrary URLs and private IPs are blocked for SSRF safety).";
    }
    if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(r)) {
      return "Invalid GitHub repo format. Expected 'owner/repo'.";
    }
  }
  return null;
}

export function auditK8sManifest({ manifest, filename = "deployment.yaml" } = {}) {
  const started = Date.now();
  const src = String(manifest || "");
  if (!src.trim()) {
    return {
      ok: false,
      error: "Manifest YAML is empty.",
      verdict: "BLOCK",
      riskScore: 100,
      findings: [],
    };
  }

  const docs = splitDocs(src);
  const findings = [];
  const seenRules = new Set();
  const addOnce = (rule, lineObj, fallbackEv = "") => {
    if (seenRules.has(rule.ruleId)) return;
    seenRules.add(rule.ruleId);
    findings.push(makeFinding(rule, lineObj?.line || null, lineObj?.text || fallbackEv));
  };

  const workloadKinds = new Set(["Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob", "ReplicaSet"]);
  const rbacKinds = new Set(["ClusterRole", "Role", "ClusterRoleBinding", "RoleBinding"]);

  let hasWorkload = false;
  let hasIngress = false;

  for (const doc of docs) {
    const kinds = detectKinds(doc);
    for (const k of kinds) {
      if (workloadKinds.has(k)) hasWorkload = true;
      if (k === "Ingress") hasIngress = true;
    }

    // KG-001: privileged or allowPrivilegeEscalation != false
    const privHit = findLine(doc, /^\s*privileged\s*:\s*true\b/i) || findLine(doc, /^\s*allowPrivilegeEscalation\s*:\s*true\b/i);
    if (privHit) {
      addOnce(RULES.KG001, privHit);
    } else if (kinds.some((k) => workloadKinds.has(k)) && !/allowPrivilegeEscalation\s*:\s*false/i.test(doc)) {
      addOnce(RULES.KG001, findLine(doc, /^\s*containers\s*:/), "Missing allowPrivilegeEscalation: false");
    }

    // KG-002: host namespaces
    const hostNsHit = findLine(doc, /^\s*(hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i);
    if (hostNsHit) addOnce(RULES.KG002, hostNsHit);

    // KG-003: dangerous hostPath
    const hpHit =
      findLine(doc, /path\s*:\s*["']?(\/var\/run\/docker\.sock|\/etc\b|\/proc\b|\/sys\b|\/root\b|\/["']?\s*$)/i) ||
      findLine(doc, /mountPath\s*:\s*["']?\/var\/run\/docker\.sock/i);
    if (hpHit) {
      addOnce(RULES.KG003, hpHit);
    } else if (/^\s*hostPath\s*:/m.test(doc)) {
      addOnce(RULES.KG003, findLine(doc, /^\s*hostPath\s*:/), "hostPath volume mount present");
    }

    // KG-004: root user or missing runAsNonRoot: true
    const rootHit = findLine(doc, /^\s*runAsUser\s*:\s*0\b/);
    if (rootHit) {
      addOnce(RULES.KG004, rootHit);
    } else if (kinds.some((k) => workloadKinds.has(k)) && !/runAsNonRoot\s*:\s*true/i.test(doc)) {
      addOnce(RULES.KG004, findLine(doc, /^\s*containers\s*:/), "Missing securityContext.runAsNonRoot: true");
    }

    // KG-005: RBAC risks if RBAC docs appear inside general manifest
    if (kinds.some((k) => rbacKinds.has(k))) {
      const rbacSub = auditK8sRbac({ rbac: doc, filename });
      for (const f of rbacSub.findings) {
        if (!seenRules.has(f.ruleId)) {
          seenRules.add(f.ruleId);
          findings.push(f);
        }
      }
    }

    // KG-006: capabilities
    const capAddHit = findLine(doc, /\b(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE|SYS_MODULE|ALL)\b/);
    if (capAddHit && /add\s*:/i.test(doc) && !/drop\s*:\s*\[\s*["']?ALL["']?\s*\]/i.test(doc)) {
      addOnce(RULES.KG006, capAddHit);
    } else if (kinds.some((k) => workloadKinds.has(k)) && !/drop\s*:\s*(\[\s*["']?ALL["']?\s*\]|\n\s*-\s*["']?ALL["']?)/i.test(doc)) {
      addOnce(RULES.KG006, findLine(doc, /^\s*containers\s*:/), "Missing capabilities.drop: [ALL]");
    }

    // KG-007: resource limits & requests
    if (kinds.some((k) => workloadKinds.has(k))) {
      const hasLimits = /\blimits\s*:/i.test(doc) && /\bmemory\s*:/i.test(doc) && /\bcpu\s*:/i.test(doc);
      const hasRequests = /\brequests\s*:/i.test(doc);
      if (!hasLimits || !hasRequests) {
        addOnce(RULES.KG007, findLine(doc, /^\s*containers\s*:/), "Missing resources.requests or resources.limits (cpu/memory)");
      }
    }

    // KG-008: inline secrets
    const secretHit =
      findLine(doc, /(sk-proj-|sk-live-|sk_live_|ghp_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-|postgres:\/\/[^:]+:[^@]+@)/) ||
      findLine(doc, /value\s*:\s*["'][^"']{6,}["']/) &&
        /(API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY|DATABASE_URL)/i.test(doc) &&
        !/secretKeyRef/i.test(doc)
        ? findLine(doc, /(API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY|DATABASE_URL)/i)
        : null;
    if (secretHit) addOnce(RULES.KG008, secretHit);

    // KG-009: mutable :latest or missing @sha256
    const imgHit = findLine(doc, /^\s*-?\s*image\s*:\s*.+$/);
    if (imgHit && (!/@sha256:[a-f0-9]{64}/i.test(doc) || /:latest\b/i.test(imgHit.text))) {
      addOnce(RULES.KG009, imgHit);
    }

    // KG-010: automountServiceAccountToken
    if (kinds.some((k) => workloadKinds.has(k)) && !/automountServiceAccountToken\s*:\s*false/i.test(doc)) {
      addOnce(RULES.KG010, findLine(doc, /^\s*spec\s*:/), "automountServiceAccountToken defaults to true");
    }

    // KG-011: readOnlyRootFilesystem
    if (kinds.some((k) => workloadKinds.has(k)) && !/readOnlyRootFilesystem\s*:\s*true/i.test(doc)) {
      addOnce(RULES.KG011, findLine(doc, /^\s*containers\s*:/), "Missing readOnlyRootFilesystem: true");
    }

    // KG-012: probes or Ingress TLS
    if (kinds.some((k) => workloadKinds.has(k)) && (!/readinessProbe\s*:/i.test(doc) || !/livenessProbe\s*:/i.test(doc))) {
      addOnce(RULES.KG012, findLine(doc, /^\s*containers\s*:/), "Missing readinessProbe or livenessProbe");
    }
    if (kinds.includes("Ingress") && !/^\s*tls\s*:/m.test(doc)) {
      addOnce(RULES.KG012, findLine(doc, /^\s*kind\s*:\s*Ingress/), "Ingress missing spec.tls block");
    }
  }

  // Fallback if snippet is raw pod/container YAML without kind:
  if (!hasWorkload && !hasIngress && !seenRules.has("KG-005") && findings.length === 0) {
    if (/^\s*privileged\s*:\s*true/im.test(src)) addOnce(RULES.KG001, findLine(src, /privileged\s*:\s*true/i));
    if (/:latest\b/i.test(src)) addOnce(RULES.KG009, findLine(src, /:latest\b/i));
  }

  const { riskScore, verdict } = scoreAndVerdict(findings);
  return {
    ok: true,
    engine: "kubeguard-x402/v1.0",
    filename,
    documentsScanned: docs.length,
    verdict,
    riskScore,
    findingsCount: findings.length,
    findings,
    latencyMs: Math.max(1, Date.now() - started),
    receiptSha256: buildReceipt("manifest", filename, findings),
  };
}

export function auditK8sRbac({ rbac, filename = "rbac.yaml" } = {}) {
  const started = Date.now();
  const src = String(rbac || "");
  if (!src.trim()) {
    return {
      ok: false,
      error: "RBAC YAML is empty.",
      verdict: "BLOCK",
      riskScore: 100,
      findings: [],
    };
  }
  const docs = splitDocs(src);
  const findings = [];
  const reasons = [];

  for (const doc of docs) {
    const isClusterScope = /kind\s*:\s*ClusterRole(Binding)?\b/i.test(doc);
    const wildcardHit = findLine(doc, /(verbs|resources|apiGroups)\s*:\s*(\[\s*["']\*["']|.*\*\s*["']|\s*\n\s*-\s*["']?\*)/i) ||
      findLine(doc, /^\s*-\s*["']?\*["']?\s*$/);
    if (wildcardHit) {
      reasons.push(`Wildcard permission (${wildcardHit.text})`);
    }
    const adminHit = findLine(doc, /name\s*:\s*["']?cluster-admin["']?\b/i);
    if (adminHit) {
      reasons.push(`cluster-admin binding (${adminHit.text})`);
    }
    const secretHit = findLine(doc, /\bsecrets\b/i);
    if (secretHit && isClusterScope && /\b(get|list|watch|\*)\b/i.test(doc)) {
      reasons.push(`Cluster-wide secret read (${secretHit.text})`);
    }
    const execHit = findLine(doc, /pods\/(exec|attach|portforward)/i);
    if (execHit) {
      reasons.push(`Interactive pod exec/attach grant (${execHit.text})`);
    }
    const defaultSaHit = findLine(doc, /name\s*:\s*["']?default["']?\b/i);
    if (defaultSaHit && /kind\s*:\s*ServiceAccount/i.test(doc)) {
      reasons.push("Bound to default ServiceAccount");
    }
  }

  if (reasons.length > 0) {
    findings.push(makeFinding(RULES.KG005, findLine(src, /(verbs|cluster-admin|secrets|exec|\*)/i)?.line || 1, reasons.join("; ")));
  }
  // Additional high/medium flags for cluster-admin or default SA over-privilege
  if (/name\s*:\s*["']?cluster-admin["']?/i.test(src) || (/verbs\s*:.*\*/i.test(src) && /resources\s*:.*\*/i.test(src))) {
    findings.push({
      ruleId: "KG-RBAC-02",
      severity: "CRITICAL",
      weight: 35,
      title: "Unbounded cluster-admin equivalent privileges allow full cluster takeover",
      line: findLine(src, /(cluster-admin|\*)/i)?.line || 1,
      evidence: reasons[0] || "cluster-admin / wildcard",
      remediation: "Bind a dedicated ServiceAccount to a namespace-scoped Role with explicit verbs and resourceNames.",
    });
  }

  const { riskScore, verdict } = scoreAndVerdict(findings);
  return {
    ok: true,
    engine: "kubeguard-x402/v1.0",
    filename,
    documentsScanned: docs.length,
    verdict,
    riskScore,
    findingsCount: findings.length,
    findings,
    latencyMs: Math.max(1, Date.now() - started),
    receiptSha256: buildReceipt("rbac", filename, findings),
  };
}

export function generateK8sHardenPlan({ manifest = null, rbac = null, filename = "deployment.yaml" } = {}) {
  const manifestAudit = manifest ? auditK8sManifest({ manifest, filename }) : null;
  const rbacAudit = rbac ? auditK8sRbac({ rbac, filename }) : null;

  return {
    ok: true,
    engine: "kubeguard-x402/v1.0",
    filename,
    preAudit: {
      manifestVerdict: manifestAudit?.verdict || null,
      manifestRiskScore: manifestAudit?.riskScore ?? null,
      rbacVerdict: rbacAudit?.verdict || null,
      rbacRiskScore: rbacAudit?.riskScore ?? null,
    },
    patches: {
      hardenedDeploymentYaml: SAMPLES.hardened_restricted_pod,
      leastPrivilegeRbacYaml: [
        "apiVersion: v1",
        "kind: ServiceAccount",
        "metadata:",
        "  name: app-runtime",
        "  namespace: production",
        "automountServiceAccountToken: false",
        "---",
        "apiVersion: rbac.authorization.k8s.io/v1",
        "kind: Role",
        "metadata:",
        "  name: app-config-reader",
        "  namespace: production",
        "rules:",
        "  - apiGroups: [\"\"]",
        "    resources: [\"configmaps\"]",
        "    resourceNames: [\"app-runtime-config\"]",
        "    verbs: [\"get\"]",
      ].join("\n"),
      defaultDenyNetworkPolicyYaml: [
        "apiVersion: networking.k8s.io/v1",
        "kind: NetworkPolicy",
        "metadata:",
        "  name: default-deny-egress-ingress",
        "  namespace: production",
        "spec:",
        "  podSelector: {}",
        "  policyTypes: [\"Ingress\", \"Egress\"]",
      ].join("\n"),
    },
  };
}

export function getSampleManifestAudit(scenario = "privileged_hostpath_deployment") {
  const key = SAMPLES[scenario] ? scenario : "privileged_hostpath_deployment";
  return {
    scenario: key,
    ...auditK8sManifest({ manifest: SAMPLES[key], filename: `${key}.yaml` }),
  };
}

export function getSampleRbacAudit(scenario = "wildcard_cluster_admin_rbac") {
  const key = SAMPLES[scenario] ? scenario : "wildcard_cluster_admin_rbac";
  return {
    scenario: key,
    ...auditK8sRbac({ rbac: SAMPLES[key], filename: `${key}.yaml` }),
  };
}

export function getSampleHardenPlan(scenario = "privileged_hostpath_deployment") {
  const key = SAMPLES[scenario] ? scenario : "privileged_hostpath_deployment";
  return {
    scenario: key,
    ...generateK8sHardenPlan({
      manifest: SAMPLES[key],
      rbac: SAMPLES.wildcard_cluster_admin_rbac,
      filename: `${key}.yaml`,
    }),
  };
}

export function generateK8sFixtures({ scenario = "all" } = {}) {
  const keys = scenario && scenario !== "all" && SAMPLES[scenario] ? [scenario] : Object.keys(SAMPLES);
  return {
    ok: true,
    engine: "kubeguard-x402/v1.0",
    scenario: scenario || "all",
    fixtures: keys.map((k) => {
      const isRbac = k === "wildcard_cluster_admin_rbac";
      const audit = isRbac
        ? auditK8sRbac({ rbac: SAMPLES[k], filename: `${k}.yaml` })
        : auditK8sManifest({ manifest: SAMPLES[k], filename: `${k}.yaml` });
      return {
        scenario: k,
        kind: isRbac ? "rbac" : "manifest",
        expectedVerdict: audit.verdict,
        riskScore: audit.riskScore,
        ruleIds: audit.findings.map((f) => f.ruleId),
        yaml: SAMPLES[k],
      };
    }),
  };
}

export async function auditPublicGithubRepo(repoSlug) {
  const err = validateK8sInput({ repo: repoSlug });
  if (err) return { ok: false, error: err };

  const clean = String(repoSlug).trim();
  const candidatePaths = [
    "deployment.yaml",
    "k8s/deployment.yaml",
    "k8s/rbac.yaml",
    "manifests/deployment.yaml",
    "deploy/deployment.yaml",
  ];
  const results = [];

  for (const p of candidatePaths) {
    const rawUrl = `https://raw.githubusercontent.com/${clean}/HEAD/${p}`;
    try {
      const res = await fetch(rawUrl, { headers: { "User-Agent": "kubeguard-x402/1.0" } });
      if (!res.ok) continue;
      const text = await res.text();
      if (!text.trim()) continue;
      const isRbac = /kind\s*:\s*(Cluster)?Role(Binding)?\b/i.test(text);
      results.push(isRbac ? auditK8sRbac({ rbac: text, filename: p }) : auditK8sManifest({ manifest: text, filename: p }));
    } catch {
      // skip unavailable candidate path
    }
  }

  if (results.length === 0) {
    return {
      ok: true,
      repo: clean,
      scannedFiles: 0,
      note: "No root/k8s/manifests/deploy deployment.yaml or rbac.yaml found on HEAD; paste YAML directly into the scanner.",
      sampleAudit: getSampleManifestAudit("privileged_hostpath_deployment"),
    };
  }

  return {
    ok: true,
    repo: clean,
    scannedFiles: results.length,
    overallVerdict: results.some((r) => r.verdict === "BLOCK") ? "BLOCK" : results.some((r) => r.verdict === "ASK_HUMAN") ? "ASK_HUMAN" : "ALLOW",
    results,
  };
}
