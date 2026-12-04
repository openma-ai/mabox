import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, SelectInput } from "@/components/ui/input";
import { Field } from "@/components/ConsoleSurface";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import type { NetworkPolicy, SandboxPolicy } from "@/lib/types";

type NetworkPreset = "deny" | "allowlist" | "allow_all" | "tap";

export function CreateSandboxDialog({
  open,
  onOpenChange,
  initialProfile,
  initialTemplate,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialProfile?: string;
  initialTemplate?: string;
}) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [sandboxId, setSandboxId] = useState("");
  const [tenant, setTenant] = useState(settings.tenant || "default");
  const [profile, setProfile] = useState(initialProfile ?? "");
  const [template, setTemplate] = useState(initialTemplate ?? "");
  const [imageRef, setImageRef] = useState("/rootfs.ext4");
  const [pool, setPool] = useState("default");
  const [nodeId, setNodeId] = useState("auto");
  const [vcpu, setVcpu] = useState("1");
  const [memoryMib, setMemoryMib] = useState("256");
  const [diskMib, setDiskMib] = useState("");
  const [hardTtlMins, setHardTtlMins] = useState("60");
  const [networkPreset, setNetworkPreset] = useState<NetworkPreset>("deny");
  const [allowedHosts, setAllowedHosts] = useState("api.github.com");
  const [autopauseEnabled, setAutopauseEnabled] = useState(false);
  const [autopauseIdleMins, setAutopauseIdleMins] = useState("10");
  const [autoAssign, setAutoAssign] = useState(true);

  const profilesQuery = useQuery({
    queryKey: ["profiles", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listProfiles(signal),
    enabled: open,
  });

  const templatesQuery = useQuery({
    queryKey: ["templates", settings.endpoint, settings.token, tenant],
    queryFn: ({ signal }) => maboxApi.listTemplates(tenant || undefined, signal),
    enabled: open,
  });

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    staleTime: 30_000,
    enabled: open,
  });
  const requireGeneratedId = versionQuery.data?.require_generated_sandbox_id === true;

  const nodesQuery = useQuery({
    queryKey: ["nodes", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listNodes(signal),
    enabled: open,
  });

  useEffect(() => {
    if (open) {
      setSandboxId("");
      setTenant(settings.tenant || "default");
      if (initialProfile !== undefined) setProfile(initialProfile);
      if (initialTemplate !== undefined) setTemplate(initialTemplate);
    }
  }, [open, settings.tenant, initialProfile, initialTemplate]);

  const handleProfileChange = (name: string) => {
    setProfile(name);
    const hit = profilesQuery.data?.find((p) => p.name === name);
    if (hit) {
      setVcpu(String(hit.default_vcpu_count));
      setMemoryMib(String(hit.default_memory_mib));
      if (hit.default_disk_size_mib) setDiskMib(String(hit.default_disk_size_mib));
      if (hit.rootfs_ref && !template) setImageRef(hit.rootfs_ref);
    }
  };

  const mutation = useMutation({
    mutationFn: async () => {
      let network: NetworkPolicy;
      if (networkPreset === "deny") {
        network = {
          default_ingress: "Deny",
          default_egress: "Deny",
          rules: [],
          allowed_hosts: [],
          mode: "airgapped",
        };
      } else if (networkPreset === "allowlist") {
        const hosts = allowedHosts
          .split(/[\s,]+/)
          .map((h) => h.trim())
          .filter(Boolean);
        network = {
          default_ingress: "Deny",
          default_egress: "Deny",
          rules: [],
          allowed_hosts: hosts,
          mode: "airgapped",
        };
      } else if (networkPreset === "tap") {
        network = {
          default_ingress: "Deny",
          default_egress: "Allow",
          rules: [],
          mode: "tap",
        };
      } else {
        network = {
          default_ingress: "Deny",
          default_egress: "Allow",
          rules: [],
          mode: "airgapped",
        };
      }

      const policy: SandboxPolicy = {
        network,
        ...(pool && pool !== "default" ? { pool } : {}),
        ...(diskMib.trim() ? { disk_size_mib: Number(diskMib) } : {}),
        ...(autopauseEnabled
          ? {
              autopause: {
                enabled: true,
                idle_ttl_ms: Math.max(1, Number(autopauseIdleMins) || 10) * 60_000,
                grace_period_ms: 30_000,
              },
            }
          : {}),
      };

      const hardMs = Math.max(1, Number(hardTtlMins) || 60) * 60_000;
      return maboxApi.createSandbox({
        tenant: showTenants ? tenant.trim() || undefined : undefined,
        sandbox: !requireGeneratedId && sandboxId.trim() ? sandboxId.trim() : undefined,
        imageRef: imageRef.trim() || "/rootfs.ext4",
        vcpuCount: Math.max(1, Number(vcpu) || 1),
        memoryMib: Math.max(64, Number(memoryMib) || 256),
        hardTtlMs: hardMs,
        leaseTtlMs: Math.min(hardMs, 30 * 60_000),
        profile: profile || undefined,
        template: template || undefined,
        pool: pool.trim() || undefined,
        policy,
        autoAssign,
        nodeId,
        queueIfUnavailable: true,
      });
    },
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["state"] });
      void queryClient.invalidateQueries({ queryKey: ["nodes"] });
      toast.success(`Sandbox ${res.sandbox.sandbox} launched`);
      onOpenChange(false);
      navigate(
        `/sandboxes/${encodeURIComponent(res.sandbox.tenant)}/${encodeURIComponent(res.sandbox.sandbox)}`,
      );
    },
    onError: (err: Error) => {
      toast.error(err.message);
    },
  });

  const readyTemplates = (templatesQuery.data ?? []).filter((t) => t.status === "ready");
  const nodes = nodesQuery.data ?? [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            mutation.mutate();
          }}
        >
          <DialogHeader>
            <DialogTitle>Launch microVM sandbox</DialogTitle>
            <DialogDescription>
              Create a strongly isolated sandbox with workload profile trimming and L7/L3 network
              policy.
            </DialogDescription>
          </DialogHeader>

          <DialogBody>
            {(!requireGeneratedId || showTenants) && (
              <div className={!requireGeneratedId && showTenants ? "grid grid-cols-2 gap-3" : ""}>
                {!requireGeneratedId && (
                  <Field
                    label="Sandbox ID (optional)"
                    hint="Leave empty for a server-generated unpredictable ID"
                  >
                    <Input
                      value={sandboxId}
                      onChange={(e) => setSandboxId(e.target.value)}
                      placeholder="Auto-generated (sb-…)"
                      className="font-mono text-xs"
                    />
                  </Field>
                )}
                {showTenants && (
                  <Field label="Tenant">
                    <Input
                      value={tenant}
                      onChange={(e) => setTenant(e.target.value)}
                      className="font-mono text-xs"
                    />
                  </Field>
                )}
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <Field label="Runtime profile">
                <SelectInput
                  value={profile}
                  onChange={(e) => handleProfileChange(e.target.value)}
                >
                  <option value="">Default (untrimmed)</option>
                  {(profilesQuery.data ?? []).map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name} ({p.default_vcpu_count} vCPU / {p.default_memory_mib} MiB)
                    </option>
                  ))}
                </SelectInput>
              </Field>

              <Field label="OCI Template (optional)">
                <SelectInput value={template} onChange={(e) => setTemplate(e.target.value)}>
                  <option value="">None (use rootfs artifact)</option>
                  {readyTemplates.map((tpl) => (
                    <option key={tpl.template_id} value={tpl.alias || tpl.template_id}>
                      {tpl.alias ? `${tpl.alias} (${tpl.template_id})` : tpl.template_id}
                    </option>
                  ))}
                </SelectInput>
              </Field>
            </div>

            {!template && (
              <Field label="Rootfs artifact path">
                <Input
                  value={imageRef}
                  onChange={(e) => setImageRef(e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
            )}

            <div className="grid grid-cols-4 gap-3">
              <Field label="vCPU">
                <Input
                  type="number"
                  min={1}
                  max={64}
                  value={vcpu}
                  onChange={(e) => setVcpu(e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
              <Field label="Memory (MiB)">
                <Input
                  type="number"
                  min={64}
                  step={64}
                  value={memoryMib}
                  onChange={(e) => setMemoryMib(e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
              <Field label="Disk (MiB)">
                <Input
                  type="number"
                  min={64}
                  step={256}
                  value={diskMib}
                  onChange={(e) => setDiskMib(e.target.value)}
                  placeholder="auto"
                  className="font-mono text-xs"
                />
              </Field>
              <Field label="Hard TTL (min)">
                <Input
                  type="number"
                  min={1}
                  value={hardTtlMins}
                  onChange={(e) => setHardTtlMins(e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <Field label="Worker pool">
                <Input
                  value={pool}
                  onChange={(e) => setPool(e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
              <Field label="Target node">
                <SelectInput value={nodeId} onChange={(e) => setNodeId(e.target.value)}>
                  <option value="auto">Auto-schedule (best headroom)</option>
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.id} ({n.available_cpu} vCPU / {n.available_memory_mib} MiB free)
                    </option>
                  ))}
                </SelectInput>
              </Field>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <Field label="Network policy">
                <SelectInput
                  value={networkPreset}
                  onChange={(e) => setNetworkPreset(e.target.value as NetworkPreset)}
                >
                  <option value="deny">Airgapped — Deny all egress</option>
                  <option value="allowlist">Airgapped — L7 host allowlist</option>
                  <option value="allow_all">Airgapped — Allow HTTP/HTTPS proxy</option>
                  <option value="tap">virtio-net / TAP (L3 TCP/UDP)</option>
                </SelectInput>
              </Field>

              {networkPreset === "allowlist" && (
                <Field label="Allowed hosts" hint="Comma or space separated">
                  <Input
                    value={allowedHosts}
                    onChange={(e) => setAllowedHosts(e.target.value)}
                    placeholder="api.github.com, pypi.org"
                    className="font-mono text-xs"
                  />
                </Field>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-5 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2.5 text-xs">
              <label className="flex cursor-pointer items-center gap-2 text-fg">
                <input
                  type="checkbox"
                  checked={autoAssign}
                  onChange={(e) => setAutoAssign(e.target.checked)}
                  className="accent-fg"
                />
                Start immediately (create + assign)
              </label>

              <label className="flex cursor-pointer items-center gap-2 text-fg">
                <input
                  type="checkbox"
                  checked={autopauseEnabled}
                  onChange={(e) => setAutopauseEnabled(e.target.checked)}
                  className="accent-fg"
                />
                Autopause on idle
              </label>

              {autopauseEnabled && (
                <div className="flex items-center gap-1.5">
                  <Input
                    type="number"
                    min={1}
                    value={autopauseIdleMins}
                    onChange={(e) => setAutopauseIdleMins(e.target.value)}
                    className="h-6 w-16 font-mono text-xs"
                  />
                  <span className="text-fg-subtle">min</span>
                </div>
              )}
            </div>
          </DialogBody>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" loading={mutation.isPending} loadingLabel="Launching…">
              Launch sandbox
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
