export type NetworkAction = "Allow" | "Deny";
export type NetworkDirection = "Ingress" | "Egress";
export type NetworkMode = "airgapped" | "tap";

/** Abstract ADR-014 isolation tiers ordered from lightest (`isolate`) to strongest (`micro_vm`). */
export type IsolationClass = "isolate" | "container" | "user_kernel" | "micro_vm";
export type IsolationUpgradePolicy = "auto_upgrade" | "pin_exact";
export type RuntimeCapability =
  | "invoke_http"
  | "posix_exec"
  | "filesystem_rpc"
  | "pty"
  | "memory_checkpoint"
  | "cross_sandbox_fork"
  | "gpu_nvidia"
  | "sub_core_cpu"
  | "tap_networking";

export interface IsolationRequirementWire {
  min_class: IsolationClass;
  max_class?: IsolationClass;
  upgrade_policy?: IsolationUpgradePolicy;
  required_capabilities?: RuntimeCapability[];
  allow_shared_kernel?: boolean;
}

export interface NetworkRule {
  direction: NetworkDirection;
  action: NetworkAction;
  cidr: string;
  port_start: number;
  port_end: number;
  protocol: string;
}

export interface NetworkPolicyWire {
  default_ingress: NetworkAction;
  default_egress: NetworkAction;
  rules?: NetworkRule[];
  allowed_hosts?: string[];
  blocked_hosts?: string[];
  allow_private_ips?: boolean;
  mode?: NetworkMode;
}

export interface SecretBindingWire {
  env_name: string;
  placeholder?: string;
  allowed_hosts: string[];
  secret_ref: string;
}

export type MountKind = "host_path" | "memory" | "shadow" | "volume";
export type MountWriteMode = "read_write" | "read_only" | "ephemeral";

export interface MountSpecWire {
  name: string;
  source: string;
  mount_path: string;
  read_only: boolean;
  kind?: MountKind;
  write_mode?: MountWriteMode;
  hide_paths?: string[];
  volume_size_mib?: number;
  volume_digest?: string;
}

export interface AutopausePolicyWire {
  enabled: boolean;
  idle_ttl_ms: number;
  grace_period_ms: number;
}

export interface VaultRefWire {
  name: string;
  secret_ref: string;
  mount_path: string;
  read_only: boolean;
}

export type CheckpointDurability = "remote" | "local_only";
export type RestoreMode = "memory" | "disk" | "auto";

export interface RestoreOutcomeWire {
  mode: RestoreMode;
  fallback_reason?: string;
}

export type DisruptionPolicy =
  | "migrate_when_idle"
  | "wait_until_expiry"
  | "immediate_checkpoint"
  | "destroy_on_shutdown";

export interface SandboxPolicyWire {
  profile?: string;
  pool?: string;
  disk_size_mib?: number;
  template?: string;
  template_snapshot?: { source_sandbox: string; checkpoint_id: string };
  template_env?: Record<string, string>;
  template_workdir?: string;
  template_init_path?: string;
  autopause?: AutopausePolicyWire;
  network?: NetworkPolicyWire;
  secrets?: SecretBindingWire[];
  vaults?: VaultRefWire[];
  mounts?: MountSpecWire[];
  disruption?: DisruptionPolicy;
  ephemeral?: boolean;
  checkpoint_durability?: CheckpointDurability;
  restore_mode?: RestoreMode;
  required_compat_class?: string;
  affinity_key?: string;
  labels?: Record<string, string>;
  isolation?: IsolationRequirementWire;
  cpu_millicores?: number;
  gpu_count?: number;
  lazy_compute?: boolean;
  dormant_idle_ms?: number;
}

export interface SecretConfig {
  /** Destination hostnames or `*.domain` wildcards permitted to receive the real secret. */
  hosts: string[];
  /** Worker-resolved secret reference (e.g. `env://GITHUB_TOKEN`, `file:///run/secrets/gh`). */
  secretRef: string;
  /** Optional explicit non-secret placeholder injected into the guest environment. */
  placeholder?: string;
}

export interface MountConfig {
  readonly kind: MountKind;
  readonly source: string;
  readonly readOnly: boolean;
  readonly writeMode: MountWriteMode;
  readonly hidePaths: string[];
}

/**
 * Restricts sandbox outbound traffic to an explicit allowlist of domains
 * (exact hostnames or `*.domain` wildcards). Private/metadata IPs stay blocked
 * by default after DNS resolution to defeat SSRF and DNS rebinding.
 */
export function allowHosts(
  hosts: string | readonly string[],
  options?: {
    blockedHosts?: readonly string[];
    allowPrivateIps?: boolean;
    defaultIngress?: NetworkAction;
  },
): NetworkPolicyWire {
  const allowed = typeof hosts === "string" ? [hosts] : [...hosts];
  return {
    default_ingress: options?.defaultIngress ?? "Deny",
    default_egress: "Deny",
    rules: [],
    allowed_hosts: allowed,
    ...(options?.blockedHosts?.length ? { blocked_hosts: [...options.blockedHosts] } : {}),
    ...(options?.allowPrivateIps ? { allow_private_ips: true } : {}),
  };
}

/** Blocks all outbound and inbound network access for the sandbox. */
export function denyAllNetwork(): NetworkPolicyWire {
  return {
    default_ingress: "Deny",
    default_egress: "Deny",
    rules: [],
    allowed_hosts: [],
  };
}

/** Permits outbound HTTP/HTTPS access except explicitly blocked hosts and private/metadata IPs. */
export function allowAllNetwork(options?: {
  blockedHosts?: readonly string[];
  allowPrivateIps?: boolean;
}): NetworkPolicyWire {
  return {
    default_ingress: "Deny",
    default_egress: "Allow",
    rules: [],
    ...(options?.blockedHosts?.length ? { blocked_hosts: [...options.blockedHosts] } : {}),
    ...(options?.allowPrivateIps ? { allow_private_ips: true } : {}),
  };
}

/** Builds a validated L3 CIDR firewall rule for built-in `virtio-net`/TAP networking. */
export function netRule(input: {
  direction?: NetworkDirection;
  action?: NetworkAction;
  cidr: string;
  protocol?: "tcp" | "udp" | "icmp" | "icmpv6" | "any";
  port?: number;
  portStart?: number;
  portEnd?: number;
}): NetworkRule {
  const portStart = input.port ?? input.portStart ?? 0;
  const portEnd = input.port ?? input.portEnd ?? portStart;
  return {
    direction: input.direction ?? "Egress",
    action: input.action ?? "Allow",
    cidr: input.cidr,
    port_start: portStart,
    port_end: portEnd,
    protocol: input.protocol ?? "any",
  };
}

/**
 * Enables built-in Firecracker `virtio-net`/TAP L3 networking with native
 * `nftables` CIDR/port firewalling and anti-SSRF private-IP protection.
 * Can be combined with `allowedHosts`/`blockedHosts` and `secrets` to run L7
 * `mabox-proxy` TLS MITM secret injection concurrently.
 */
export function tapNetwork(options?: {
  defaultEgress?: NetworkAction;
  defaultIngress?: NetworkAction;
  rules?: readonly NetworkRule[];
  allowedHosts?: readonly string[];
  blockedHosts?: readonly string[];
  allowPrivateIps?: boolean;
}): NetworkPolicyWire {
  const rules = options?.rules ? [...options.rules] : [];
  const defaultEgress = options?.defaultEgress ?? (rules.length > 0 ? "Deny" : "Allow");
  return {
    default_ingress: options?.defaultIngress ?? "Deny",
    default_egress: defaultEgress,
    mode: "tap",
    rules,
    ...(options?.allowedHosts?.length ? { allowed_hosts: [...options.allowedHosts] } : {}),
    ...(options?.blockedHosts?.length ? { blocked_hosts: [...options.blockedHosts] } : {}),
    ...(options?.allowPrivateIps ? { allow_private_ips: true } : {}),
  };
}

/** Declarative Gondolin-style filesystem mount builders. */
export const Mount = {
  /** Pure ephemeral tmpfs/memory workspace discarded on sandbox destroy. */
  memory(): MountConfig {
    return {
      kind: "memory",
      source: "",
      readOnly: false,
      writeMode: "ephemeral",
      hidePaths: [],
    };
  },

  /** Strictly read-only mount backed by a host artifact or volume reference. */
  readonly(source: string): MountConfig {
    return {
      kind: "host_path",
      source,
      readOnly: true,
      writeMode: "read_only",
      hidePaths: [],
    };
  },

  /** Read-write host or storage reference mount. */
  hostPath(source: string, options?: { readOnly?: boolean }): MountConfig {
    const readOnly = options?.readOnly ?? false;
    return {
      kind: "host_path",
      source,
      readOnly,
      writeMode: readOnly ? "read_only" : "read_write",
      hidePaths: [],
    };
  },

  /**
   * Shadow overlay mount that hides sensitive subpaths (such as `.env` or
   * `.git/hooks`) and isolates writes into an ephemeral or read-only layer.
   */
  shadow(
    source: string,
    options?: {
      hide?: readonly string[];
      writeMode?: "ephemeral" | "read_only";
    },
  ): MountConfig {
    const writeMode = options?.writeMode ?? "ephemeral";
    return {
      kind: "shadow",
      source,
      readOnly: writeMode === "read_only",
      writeMode,
      hidePaths: options?.hide ? [...options.hide] : [],
    };
  },

  /**
   * Durable persistent volume managed by the control plane (`/v1/volumes`)
   * that survives sandbox destroy and re-attaches across sandboxes in the same pool.
   */
  volume(volumeId: string, options?: { readOnly?: boolean }): MountConfig {
    const readOnly = options?.readOnly ?? false;
    return {
      kind: "volume",
      source: volumeId,
      readOnly,
      writeMode: readOnly ? "read_only" : "read_write",
      hidePaths: [],
    };
  },
} as const;

/** Helper for defining placeholder-injected secrets bound to explicit hosts. */
export const Secret = {
  fromRef(
    secretRef: string,
    hosts: string | readonly string[],
    options?: { placeholder?: string },
  ): SecretConfig {
    return {
      secretRef,
      hosts: typeof hosts === "string" ? [hosts] : [...hosts],
      ...(options?.placeholder ? { placeholder: options.placeholder } : {}),
    };
  },
} as const;

export function buildPolicyWire(input: {
  profile?: string;
  pool?: string;
  diskSizeMib?: number;
  ephemeral?: boolean;
  checkpointDurability?: CheckpointDurability;
  restoreMode?: RestoreMode;
  disruption?: DisruptionPolicy;
  affinityKey?: string;
  network?: NetworkPolicyWire;
  secrets?: Record<string, SecretConfig>;
  mounts?: Record<string, MountConfig>;
  autopause?: { enabled: boolean; idleTtlMs: number; gracePeriodMs?: number };
  labels?: Record<string, string>;
  isolation?: IsolationRequirementWire;
  cpuMillicores?: number;
  gpuCount?: number;
  lazyCompute?: boolean;
  dormantIdleMs?: number;
}): SandboxPolicyWire {
  const policy: SandboxPolicyWire = {};
  if (input.profile) {
    policy.profile = input.profile;
  }
  if (input.pool) {
    policy.pool = input.pool;
  }
  if (input.diskSizeMib !== undefined) {
    policy.disk_size_mib = input.diskSizeMib;
  }
  if (input.ephemeral) {
    policy.ephemeral = true;
  }
  if (input.checkpointDurability && input.checkpointDurability !== "remote") {
    policy.checkpoint_durability = input.checkpointDurability;
  }
  if (input.restoreMode && input.restoreMode !== "memory") {
    policy.restore_mode = input.restoreMode;
  }
  if (input.disruption) {
    policy.disruption = input.disruption;
  }
  if (input.affinityKey) {
    policy.affinity_key = input.affinityKey;
  }
  if (input.autopause) {
    policy.autopause = {
      enabled: input.autopause.enabled,
      idle_ttl_ms: input.autopause.idleTtlMs,
      grace_period_ms: input.autopause.gracePeriodMs ?? 30_000,
    };
  }
  if (input.network) {
    policy.network = input.network;
  }
  if (input.secrets && Object.keys(input.secrets).length > 0) {
    policy.secrets = Object.entries(input.secrets).map(([envName, cfg]) => ({
      env_name: envName,
      allowed_hosts: [...cfg.hosts],
      secret_ref: cfg.secretRef,
      ...(cfg.placeholder ? { placeholder: cfg.placeholder } : {}),
    }));
  }
  if (input.mounts && Object.keys(input.mounts).length > 0) {
    policy.mounts = Object.entries(input.mounts).map(([mountPath, cfg], index) => ({
      name: `mount-${index}`,
      source: cfg.source,
      mount_path: mountPath,
      read_only: cfg.readOnly,
      kind: cfg.kind,
      write_mode: cfg.writeMode,
      ...(cfg.hidePaths.length > 0 ? { hide_paths: [...cfg.hidePaths] } : {}),
    }));
  }
  if (input.labels && Object.keys(input.labels).length > 0) {
    policy.labels = { ...input.labels };
  }
  if (input.isolation) {
    policy.isolation = { ...input.isolation };
  }
  if (input.cpuMillicores !== undefined) {
    policy.cpu_millicores = input.cpuMillicores;
  }
  if (input.gpuCount !== undefined) {
    policy.gpu_count = input.gpuCount;
  }
  if (input.lazyCompute !== undefined) {
    policy.lazy_compute = input.lazyCompute;
  }
  if (input.dormantIdleMs !== undefined) {
    policy.dormant_idle_ms = input.dormantIdleMs;
  }
  return policy;
}
