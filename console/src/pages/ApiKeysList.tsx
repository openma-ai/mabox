import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRoundIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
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
import { CopyChip, EmptyState, Field, Page } from "@/components/ConsoleSurface";
import { DataTable, type ColumnDef } from "@/components/DataTable";
import { SelectFilterChip } from "@/components/FilterChip";
import type { RowAction } from "@/components/RowContextMenu";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { MaboxApiError, maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import type { ApiKeyRecordView, ApiKeyRole } from "@/lib/types";

export function ApiKeysList() {
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const [createOpen, setCreateOpen] = useState(false);

  const [keyId, setKeyId] = useState("");
  const [tenant, setTenant] = useState(settings.tenant || "default");
  const [role, setRole] = useState<ApiKeyRole>("tenant");
  const [description, setDescription] = useState("");
  const [expiresHours, setExpiresHours] = useState("720");
  const [mintedToken, setMintedToken] = useState<string | null>(null);

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    staleTime: 30_000,
  });
  const tenantStoreExplicitlyDisabled = versionQuery.data?.tenant_store_enabled === false;

  const keysQuery = useQuery({
    queryKey: ["api-keys", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listApiKeys(settings.tenant || undefined, signal),
    enabled: !tenantStoreExplicitlyDisabled,
  });

  const createMutation = useMutation({
    mutationFn: () =>
      maboxApi.createApiKey({
        keyId: keyId.trim() || undefined,
        tenant: showTenants ? tenant.trim() || undefined : undefined,
        role,
        description: description.trim(),
        expiresInSecs: expiresHours.trim() ? Number(expiresHours) * 3600 : undefined,
      }),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
      setMintedToken(res.plaintext_token);
      toast.success(`Minted key ${res.key.key_id}`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => maboxApi.revokeApiKey(id),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
      toast.success(`Revoked key ${res.key.key_id}`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const tenantStoreDisabled =
    tenantStoreExplicitlyDisabled ||
    (keysQuery.error instanceof MaboxApiError && keysQuery.error.status === 501);
  const forbidden = keysQuery.error instanceof MaboxApiError && keysQuery.error.status === 403;

  const keys = keysQuery.data ?? [];

  const roleOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const k of keys) counts.set(k.role, (counts.get(k.role) ?? 0) + 1);
    return Array.from(counts.entries()).map(([value, count]) => ({ value, label: value, count }));
  }, [keys]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...keys]
      .filter((k) => {
        if (roleFilter && k.role !== roleFilter) return false;
        if (!q) return true;
        return (
          k.key_id.toLowerCase().includes(q) ||
          k.tenant.toLowerCase().includes(q) ||
          k.description.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => b.created_unix_ms - a.created_unix_ms);
  }, [keys, roleFilter, search]);

  const columns = useMemo<ColumnDef<ApiKeyRecordView, unknown>[]>(
    () => [
      {
        id: "key_id",
        header: "Key ID",
        size: 180,
        enableHiding: false,
        cell: ({ row }) => (
          <span className="truncate font-mono font-medium text-fg">{row.original.key_id}</span>
        ),
      },
      {
        id: "status",
        header: "Status",
        size: 100,
        cell: ({ row }) => (
          <StatusPill status={row.original.revoked ? "revoked" : "active"} />
        ),
      },
      {
        id: "role",
        header: "RBAC Role",
        size: 110,
        cell: ({ row }) => <TagPill mono>{row.original.role}</TagPill>,
      },
      ...(showTenants
        ? [
            {
              id: "tenant",
              header: "Bound Tenant",
              size: 110,
              cell: ({ row }: { row: { original: ApiKeyRecordView } }) => (
                <span className="truncate font-mono text-xs text-fg-muted">
                  {row.original.tenant}
                </span>
              ),
            } satisfies ColumnDef<ApiKeyRecordView, unknown>,
          ]
        : []),
      {
        id: "prefix",
        header: "Prefix",
        size: 155,
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-fg-subtle">
            {row.original.key_prefix}…
          </span>
        ),
      },
      {
        id: "description",
        header: "Description",
        size: 205,
        cell: ({ row }) => (
          <span className="truncate text-xs text-fg-muted">{row.original.description || "–"}</span>
        ),
      },
      {
        id: "expires",
        header: "Expires",
        size: 115,
        cell: ({ row }) => (
          <span
            className="text-xs text-fg-subtle"
            title={formatTimestamp(row.original.expires_at_unix_ms)}
          >
            {row.original.expires_at_unix_ms
              ? formatRelativeTime(row.original.expires_at_unix_ms)
              : "never"}
          </span>
        ),
      },
    ],
    [showTenants],
  );

  const rowActions = (key: ApiKeyRecordView): RowAction[] => [
    {
      label: "Revoke key",
      icon: <Trash2Icon />,
      destructive: true,
      disabled: key.revoked,
      onSelect: () => revokeMutation.mutate(key.key_id),
    },
  ];

  if (tenantStoreDisabled) {
    return (
      <Page>
        <EmptyState
          size="lg"
          icon={<KeyRoundIcon className="size-8 text-fg-subtle" />}
          title="Tenant key store is disabled"
          body="This control plane is running with MABOX_TENANT_STORE=disabled (single-tenant or external JWT/IdP authentication). Configure MABOX_TENANT_DATABASE_DSN or MABOX_TENANT_SQLITE_PATH to enable isolated tenant API keys."
        />
      </Page>
    );
  }

  if (forbidden) {
    return (
      <Page>
        <EmptyState
          size="lg"
          icon={<ShieldAlertIcon className="size-8 text-warning" />}
          title="Admin privileges required"
          body="Listing and minting scoped RBAC API keys requires an admin token."
        />
      </Page>
    );
  }

  return (
    <>
      <DataTable
        title="API Keys"
        createLabel="Mint API key"
        onCreate={() => {
          setMintedToken(null);
          setKeyId("");
          setDescription("");
          setTenant(settings.tenant || "default");
          setCreateOpen(true);
        }}
        searchPlaceholder="Search keys, tenants, descriptions…"
        searchValue={search}
        onSearchChange={setSearch}
        filters={
          <SelectFilterChip
            label="Role"
            value={roleFilter}
            options={roleOptions}
            onChange={setRoleFilter}
          />
        }
        columns={columns}
        data={filtered}
        getRowId={(k) => k.key_id}
        loading={keysQuery.isLoading}
        emptyTitle="No scoped API keys"
        emptySubtitle="Mint SHA-256 hashed multi-tenant keys bound to admin, tenant, builder, or read_only roles."
        emptyAction={<Button onClick={() => setCreateOpen(true)}>Mint API key</Button>}
        rowActions={rowActions}
      />

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-md">
          {mintedToken ? (
            <>
              <DialogHeader>
                <DialogTitle>Save your new API key</DialogTitle>
                <DialogDescription>
                  Only the SHA-256 hash is stored on the control plane. This plaintext token will
                  never be shown again.
                </DialogDescription>
              </DialogHeader>
              <DialogBody>
                <div className="rounded-md border border-success/30 bg-success-subtle p-3 space-y-2">
                  <div className="text-[11px] font-medium text-success">Plaintext Bearer Token</div>
                  <CopyChip value={mintedToken} className="w-full justify-between text-fg" />
                </div>
              </DialogBody>
              <DialogFooter>
                <Button onClick={() => setCreateOpen(false)}>Done</Button>
              </DialogFooter>
            </>
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                createMutation.mutate();
              }}
            >
              <DialogHeader>
                <DialogTitle>Mint scoped API key</DialogTitle>
                <DialogDescription>
                  Create a CSPRNG token bound to a specific tenant and RBAC role.
                </DialogDescription>
              </DialogHeader>
              <DialogBody>
                <div className={showTenants ? "grid grid-cols-2 gap-3" : ""}>
                  <Field label="RBAC role" required>
                    <SelectInput
                      value={role}
                      onChange={(e) => setRole(e.target.value as ApiKeyRole)}
                    >
                      <option value="tenant">tenant (full workload access)</option>
                      <option value="builder">builder (templates + quotas)</option>
                      <option value="read_only">read_only (GET inspection)</option>
                      <option value="admin">admin (cluster-wide)</option>
                    </SelectInput>
                  </Field>
                  {showTenants && (
                    <Field label="Tenant" required>
                      <Input
                        value={tenant}
                        onChange={(e) => setTenant(e.target.value)}
                        className="font-mono text-xs"
                        required
                      />
                    </Field>
                  )}
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Key ID (optional)">
                    <Input
                      value={keyId}
                      onChange={(e) => setKeyId(e.target.value)}
                      placeholder="auto-generated"
                      className="font-mono text-xs"
                    />
                  </Field>
                  <Field label="Expires in (hours)" hint="Empty = no expiration">
                    <Input
                      type="number"
                      min={1}
                      value={expiresHours}
                      onChange={(e) => setExpiresHours(e.target.value)}
                      className="font-mono text-xs"
                    />
                  </Field>
                </div>
                <Field label="Description">
                  <Input
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="CI template builder key"
                  />
                </Field>
              </DialogBody>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" loading={createMutation.isPending}>
                  Mint key
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}
