export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/kubeguard-x402";
export const SERVICE_NAME = "KubeGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://kubeguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/kubeguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/kubeguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/kubeguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "kubeguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditManifestUsd: 0.002,
  auditManifestAtomic: "2000",
  auditRbacUsd: 0.002,
  auditRbacAtomic: "2000",
  hardenPlanUsd: 0.003,
  hardenPlanAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "manifest", scenario: "privileged_hostpath_deployment", label: "Privileged Pod + hostPath /var/run/docker.sock + hostNetwork (BLOCK)" },
  { mode: "rbac", scenario: "wildcard_cluster_admin_rbac", label: "Wildcard RBAC verbs:[*] + cluster-admin Binding + Secrets Read (BLOCK)" },
  { mode: "manifest", scenario: "missing_limits_inline_secret", label: "Missing CPU/Memory Limits + Inline Plaintext API Key in env (BLOCK)" },
  { mode: "manifest", scenario: "unpinned_latest_writable_root", label: ":latest Image + Writable RootFS + automountToken (ASK_HUMAN)" },
  { mode: "manifest", scenario: "hardened_restricted_pod", label: "Pod Security Restricted + Digest-Pinned + Bounded Limits (ALLOW)" },
  { mode: "harden", scenario: "privileged_hostpath_deployment", label: "Generate Pod Security Restricted Harden Plan" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 Kubernetes Security Chaos Fixtures" },
];

export const KUBEGUARD_GUIDES = [
  {
    slug: "kubernetes-privileged-pod-and-hostpath-escape",
    title: "Block Kubernetes privileged: true, hostNetwork & docker.sock hostPath Escapes",
    description:
      "Deterministic sub-5ms manifest firewall catching privileged pods, hostPID/hostNetwork breakout, and /var/run/docker.sock mounts before kubectl apply.",
    summary:
      "AI coding assistants generate Kubernetes Deployments that pass kubectl dry-run cleanly while granting privileged: true, hostNetwork: true, or /var/run/docker.sock hostPath access to every replica on the node.",
    competitor: "kubectl apply --dry-run=client or manual YAML review",
    competitorRule:
      "kubectl apply --dry-run=client validates schema syntax only and exits 0 even when privileged: true and /var/run/docker.sock give every pod root node takeover.",
    pitfalls: [
      "Setting privileged: true or omitting allowPrivilegeEscalation: false lets compromised container processes escape to the underlying Kubernetes worker node.",
      "Mounting hostPath /var/run/docker.sock, /etc, or /root allows pods to spawn privileged host containers or steal kubelet node credentials.",
      "Enabling hostNetwork, hostPID, or hostIPC exposes node metadata endpoints (169.254.169.254) and sibling pod processes across namespaces.",
    ],
    rows: [
      ["Audit Latency", "< 5ms stateless rule check", "30s-5m cluster admission webhook setup"],
      ["Pricing Model", "$0.002 Base USDC per API call or $19 kit", "$300+/mo enterprise KSPM SaaS"],
      ["Node Escape Detection", "Blocks privileged, hostPath, hostPID, SYS_ADMIN", "kubectl dry-run misses all 4 completely"],
      ["Claude Code PreToolUse Hook", "Included in $19 MIT self-host kit", "Not built for local agent loops"],
    ],
    takeaways: [
      "Always enforce allowPrivilegeEscalation: false, runAsNonRoot: true, and capabilities.drop: [ALL] on every workload container.",
      "Reject hostPath mounts referencing /var/run/docker.sock, /etc, /proc, /sys, or / before manifests enter Git main.",
      "Disable automountServiceAccountToken: false unless a pod explicitly calls the Kubernetes API.",
      "Pair pre-write Claude Code PreToolUse hooks with cluster Pod Security Admission Restricted labels.",
    ],
    faqs: [
      {
        q: "Does kubectl apply --dry-run catch privileged pods or hostPath escapes?",
        a: "No. Client and server dry-run validate Kubernetes API schema types, not security posture, unless a cluster-wide Pod Security Admission policy is enforced in Restricted mode.",
      },
      {
        q: "Can KubeGuard x402 audit multi-document YAML separated by ---?",
        a: "Yes. KubeGuard parses multi-document Kubernetes manifests, flags every offending workload or RBAC object, and computes a deterministic SHA-256 audit receipt.",
      },
    ],
  },
  {
    slug: "kubernetes-rbac-wildcard-cluster-admin-audit",
    title: "Stop Wildcard Kubernetes RBAC (verbs: [*], cluster-admin & Secret Reads)",
    description:
      "Pre-apply RBAC security auditor blocking verbs:[*], resources:[*], cluster-admin ClusterRoleBindings, and cluster-wide secret read grants.",
    summary:
      "Over-permissive ClusterRole and ClusterRoleBinding manifests copied from tutorials silently grant service accounts full cluster-admin control or cluster-wide secret read privileges.",
    competitor: "Manual kubectl auth can-i probing",
    competitorRule:
      "Manual kubectl auth can-i checks one verb at a time after deployment instead of blocking wildcard RBAC manifests before merge.",
    pitfalls: [
      "Using verbs: ['*'] or resources: ['*'] on a ClusterRole gives any compromised pod full cluster takeover or pod/exec pivoting across namespaces.",
      "Binding any application ServiceAccount to ClusterRole/cluster-admin turns a single SSRF or RCE into total cluster compromise.",
      "Granting cluster-wide get/list/watch on secrets exposes database credentials, TLS keys, and cloud tokens across every tenant namespace.",
    ],
    rows: [
      ["Wildcard RBAC Check", "Flags verbs:[*], resources:[*], apiGroups:[*]", "Requires manual YAML inspection"],
      ["Secret Escalation Check", "Catches ClusterRole secrets get/list/watch", "Invisible in basic schema linters"],
      ["Cost", "$0.002 Base USDC / call or $19 kit", "Enterprise RBAC platforms start at $250+/mo"],
      ["Zero-Network CLI", "npx github:gewenbo01-debug/kubeguard-x402", "Requires live kubeconfig cluster access"],
    ],
    takeaways: [
      "Replace ClusterRole/ClusterRoleBinding with namespace-scoped Role and RoleBinding whenever workloads do not manage cluster-wide nodes.",
      "Enumerate explicit verbs (get, list) and explicit resourceNames instead of wildcard '*' permissions.",
      "Never grant pods/exec, pods/attach, or secrets list at cluster scope to application ServiceAccounts.",
      "Set automountServiceAccountToken: false on Deployments that do not talk to the Kubernetes API.",
    ],
    faqs: [
      {
        q: "Why is ClusterRole secrets list dangerous even without write access?",
        a: "Reading secrets cluster-wide returns bearer tokens for other ServiceAccounts, database passwords, and TLS private keys, enabling instant privilege escalation.",
      },
      {
        q: "Does KubeGuard x402 work offline without a live Kubernetes cluster?",
        a: "Yes. Both the REST API and local CLI analyze raw YAML deterministically with zero kubeconfig or cluster connectivity required.",
      },
    ],
  },
  {
    slug: "kubernetes-missing-resource-limits-cloud-bill-bomb",
    title: "Prevent Kubernetes OOM Node Crashes & Autoscaler Cloud-Bill Bombs",
    description:
      "Detect missing resources.limits, unbound CPU/memory requests, and plaintext inline env secrets in Kubernetes Deployments and CronJobs.",
    summary:
      "Leaving resources.limits and resources.requests out of Kubernetes manifests causes single memory-leaking pods to OOM-kill sibling services and triggers runaway HorizontalPodAutoscaler node scaling.",
    competitor: "Default EKS/GKE scheduling without LimitRange",
    competitorRule:
      "Kubernetes schedules pods with zero CPU/memory requests or limits by default, letting one runaway pod starve a node or stall autoscaling.",
    pitfalls: [
      "Omitting resources.limits.memory allows one leaking container to trigger kernel OOM kills across unrelated workloads on the same node.",
      "Omitting resources.requests causes bin-packing overcommitment and misleading CPU utilization percentages on HPA autoscalers.",
      "Hardcoding API keys or database URLs directly under env[].value stores secrets in plaintext inside Git history and etcd snapshots.",
    ],
    rows: [
      ["Limits & Requests Gate", "Flags missing limits.memory, limits.cpu & requests", "Default scheduler accepts unbounded pods"],
      ["Inline Secret Detection", "Flags plaintext API keys & passwords in env:", "yaml linters ignore secret values"],
      ["Harden Patch Output", "Emits bounded CPU/MiB & secretKeyRef patch", "Manual rewriting per container"],
      ["API Price", "$0.002-$0.003 Base USDC (free CLI preview)", "Cloud FinOps suites charge % of spend"],
    ],
    takeaways: [
      "Set explicit resources.requests and resources.limits on every container and initContainer.",
      "Reference credentials exclusively via valueFrom.secretKeyRef or external secret CSI mounts rather than plaintext env.value.",
      "Include readinessProbe and livenessProbe so rolling updates never route traffic to unready or deadlocked pods.",
      "Enforce resource checks in CI pull requests and Claude Code PreToolUse hooks.",
    ],
    faqs: [
      {
        q: "Does KubeGuard check initContainers for missing resource limits too?",
        a: "Yes. KubeGuard inspects container spec blocks across Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, and bare Pods.",
      },
      {
        q: "What secret patterns does KG-008 catch in Kubernetes env blocks?",
        a: "It detects inline Stripe, OpenAI, Anthropic, AWS, GitHub, and generic PASSWORD/SECRET/TOKEN/DATABASE_URL assignments missing secretKeyRef.",
      },
    ],
  },
  {
    slug: "pod-security-standards-restricted-yaml-patch",
    title: "Auto-Generate Pod Security Standards (Restricted) Patches for AI Agents",
    description:
      "Convert permissive AI-generated Kubernetes YAML into Pod Security Standards Restricted baselines with readOnlyRootFilesystem and cap_drop ALL.",
    summary:
      "Migrating legacy Kubernetes workloads to Pod Security Admission Restricted mode requires exact securityContext fields across Pod and Container specs; KubeGuard emits the exact YAML patch in under 5ms.",
    competitor: "Trial-and-error kubectl apply against admission errors",
    competitorRule:
      "Waiting for cluster admission webhooks rejects deploys late in CI and gives AI coding agents vague multi-line schema errors.",
    pitfalls: [
      "Setting runAsNonRoot: true at container level while leaving allowPrivilegeEscalation unset still fails Pod Security Restricted admission.",
      "Leaving readOnlyRootFilesystem unset allows runtime webshells and malicious binary drops inside /tmp or /app.",
      "Using mutable :latest image tags breaks rollback determinism and lets compromised registry pushes silently enter production.",
    ],
    rows: [
      ["Restricted PSS Compliance", "Emits Pod + Container securityContext patch", "Manual debugging against admission webhook"],
      ["Digest Pinning Check", "Flags :latest and untagged images", "Kubernetes pulls :latest silently"],
      ["Token Mount Guard", "Enforces automountServiceAccountToken: false", "Kubernetes mounts SA token by default"],
      ["Integration", "REST x402 + Remote MCP + stdio CLI", "Cluster-only admission webhook"],
    ],
    takeaways: [
      "Set seccompProfile.type: RuntimeDefault, runAsNonRoot: true, and runAsUser: 10001 at Pod or Container level.",
      "Drop ALL Linux capabilities and enable readOnlyRootFilesystem: true with bounded emptyDir mounts where needed.",
      "Pin container images by immutable @sha256: digest instead of mutable :latest or floating minor tags.",
      "Use KubeGuard /api/k8s/harden-plan to generate deterministic Restricted YAML patches before commit.",
    ],
    faqs: [
      {
        q: "Which Pod Security Standards level does KubeGuard harden-plan target?",
        a: "It targets Kubernetes Pod Security Standards Restricted mode plus bounded CPU/memory limits and automountServiceAccountToken: false.",
      },
      {
        q: "Can I run KubeGuard inside GitHub Actions without Base USDC?",
        a: "Yes. The $19 self-hosted MIT kit and local CLI (--audit, --scan-dir) run 100% locally with zero network calls or per-call fees.",
      },
    ],
  },
  {
    slug: "kubernetes-ingress-tls-and-claude-code-hook",
    title: "Gate Claude Code & Cursor Kubernetes Manifest Edits with PreToolUse Hooks",
    description:
      "Stop AI coding agents from writing insecure Kubernetes YAML, plaintext Ingress routes, and privileged manifests using a local PreToolUse hook.",
    summary:
      "When Claude Code or Cursor edits k8s/*.yaml or Helm templates, a lightweight Node.js PreToolUse hook blocks privileged containers, wildcard RBAC, and exposed Ingress routes before disk writes succeed.",
    competitor: "Post-deploy cluster admission or monthly audit reports",
    competitorRule:
      "Monthly cluster audits notify teams weeks after an AI agent committed privileged YAML or plaintext secrets into Git history.",
    pitfalls: [
      "Ingress manifests without a tls: block serve unencrypted HTTP traffic and leak session cookies or bearer tokens in transit.",
      "Once an inline API key or password is written into k8s/secret.yaml or deployment.yaml and committed, Git history permanently retains it.",
      "Unreviewed AI agent edits frequently disable securityContext fields to silence local permission errors.",
    ],
    rows: [
      ["Trigger Point", "Pre-write PreToolUse hook (<5ms)", "Post-merge or post-deploy alert"],
      ["Secret Protection", "Blocks inline secrets before git commit", "Requires git filter-repo + key rotation"],
      ["Zero Dependencies", "Pure Node 20 standard library", "Heavy Go/Python binaries or SaaS agents"],
      ["MCP + CLI Support", "Streamable HTTP /mcp + npx --stdio", "IDE plugins without agent protocol"],
    ],
    takeaways: [
      "Wire claude-k8s-pretooluse-hook.mjs into .claude/settings.json to audit *.yaml/*.yml Kubernetes writes automatically.",
      "Require tls: hosts and secretName entries on every external Ingress resource.",
      "Combine local PreToolUse hooks with GitHub Actions pull_request checks for defense in depth.",
      "Keep all Kubernetes audits stateless and local so proprietary cluster topologies never leave your CI runner.",
    ],
    faqs: [
      {
        q: "How fast does the Claude Code KubeGuard PreToolUse hook execute?",
        a: "It runs in pure Node.js 20 memory with zero external dependencies and typically exits in under 5 milliseconds.",
      },
      {
        q: "What exit code does the PreToolUse hook return when blocking a manifest?",
        a: "It prints a structured JSON block reason to stderr and exits with code 2 so Claude Code halts the file write immediately.",
      },
    ],
  },
];
