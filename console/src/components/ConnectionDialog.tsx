import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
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
import { useConnection, type TenantMode } from "@/lib/connection";
import { Field } from "./ConsoleSurface";
import { MaboxLogo } from "./MaboxLogo";

export function ConnectionDialog() {
  const { settings, updateSettings, resetSettings, configOpen, setConfigOpen, authRequired } =
    useConnection();
  const queryClient = useQueryClient();

  const [endpoint, setEndpoint] = useState(settings.endpoint);
  const [token, setToken] = useState(settings.token);
  const [tenant, setTenant] = useState(settings.tenant);
  const [tenantMode, setTenantMode] = useState<TenantMode>(settings.tenantMode);
  const [pollMs, setPollMs] = useState(String(settings.pollIntervalMs));

  const open = configOpen || authRequired;

  useEffect(() => {
    if (open) {
      setEndpoint(settings.endpoint);
      setToken(settings.token);
      setTenant(settings.tenant);
      setTenantMode(settings.tenantMode);
      setPollMs(String(settings.pollIntervalMs));
    }
  }, [open, settings]);

  const onSave = (e: React.FormEvent) => {
    e.preventDefault();
    updateSettings({
      endpoint,
      token,
      tenant: tenantMode === "off" ? "" : tenant,
      tenantMode,
      pollIntervalMs: Number(pollMs) || 0,
    });
    setConfigOpen(false);
    void queryClient.invalidateQueries();
    toast.success("Connection settings updated");
  };

  return (
    <Dialog open={open} onOpenChange={(next) => setConfigOpen(next)}>
      <DialogContent className="max-w-md">
        <form onSubmit={onSave}>
          <DialogHeader>
            <div className="flex items-center gap-2.5">
              <MaboxLogo size={22} variant="badge" />
              <div>
                <DialogTitle>
                  {authRequired ? "Authenticate to mabox" : "Cluster Connection"}
                </DialogTitle>
                <DialogDescription>
                  {authRequired
                    ? "This control plane requires a Bearer API token or scoped key."
                    : "Point the console at local mabox dev or a cloud control server."}
                </DialogDescription>
              </div>
            </div>
          </DialogHeader>

          <DialogBody>
            <Field
              label="Control Plane Endpoint"
              hint="Leave empty to use same-origin (recommended for mabox dev & Vite proxy)."
            >
              <Input
                value={endpoint}
                onChange={(e) => setEndpoint(e.target.value)}
                placeholder="http://127.0.0.1:8080"
                className="font-mono text-xs"
              />
            </Field>

            <Field
              label="Bearer Token / API Key"
              hint="MABOX_CONTROL_API_TOKEN, scoped mbx_* key, or HS256 JWT. Optional for local mabox dev."
            >
              <Input
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="mbx_..."
                className="font-mono text-xs"
                autoComplete="off"
              />
            </Field>

            <div className="grid grid-cols-2 gap-3">
              <Field
                label="Multi-tenant UI"
                hint="Auto hides tenant controls on single-tenant clusters."
              >
                <SelectInput
                  value={tenantMode}
                  onChange={(e) => setTenantMode(e.target.value as TenantMode)}
                >
                  <option value="auto">Auto (when &gt;1 tenant)</option>
                  <option value="on">Always show</option>
                  <option value="off">Off (single-tenant)</option>
                </SelectInput>
              </Field>

              <Field label="Live Polling">
                <SelectInput value={pollMs} onChange={(e) => setPollMs(e.target.value)}>
                  <option value="2000">Every 2s</option>
                  <option value="4000">Every 4s</option>
                  <option value="10000">Every 10s</option>
                  <option value="0">Manual only</option>
                </SelectInput>
              </Field>
            </div>

            {tenantMode !== "off" && (
              <Field
                label="Tenant Scope (optional)"
                hint="Leave empty for all tenants / default namespace."
              >
                <Input
                  value={tenant}
                  onChange={(e) => setTenant(e.target.value)}
                  placeholder="default"
                  className="font-mono text-xs"
                />
              </Field>
            )}
          </DialogBody>

          <DialogFooter className="justify-between">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                resetSettings();
                setConfigOpen(false);
                void queryClient.invalidateQueries();
              }}
            >
              Reset defaults
            </Button>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" onClick={() => setConfigOpen(false)}>
                Cancel
              </Button>
              <Button type="submit">Apply</Button>
            </div>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
