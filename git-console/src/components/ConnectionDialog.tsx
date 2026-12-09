import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { SparklesIcon } from "lucide-react";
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
import { Field, Input, SelectInput } from "@/components/ui/input";
import { DEFAULT_GIT_ENDPOINT, useConnection } from "@/lib/connection";
import { resetDemoState } from "@/lib/demo-data";
import { MaboxLogo } from "./MaboxLogo";

export function ConnectionDialog() {
  const { settings, updateSettings, resetSettings, configOpen, setConfigOpen } = useConnection();
  const queryClient = useQueryClient();

  const [endpoint, setEndpoint] = useState(settings.endpoint);
  const [token, setToken] = useState(settings.token);
  const [pollMs, setPollMs] = useState(String(settings.pollIntervalMs));
  const [demoMode, setDemoMode] = useState(settings.demoMode);

  useEffect(() => {
    if (configOpen) {
      setEndpoint(settings.endpoint);
      setToken(settings.token);
      setPollMs(String(settings.pollIntervalMs));
      setDemoMode(settings.demoMode);
    }
  }, [configOpen, settings]);

  const onSave = (e: React.FormEvent) => {
    e.preventDefault();
    updateSettings({
      endpoint,
      token,
      pollIntervalMs: Number(pollMs) || 0,
      demoMode,
    });
    setConfigOpen(false);
    void queryClient.invalidateQueries();
    toast.success(
      demoMode ? "Live Demo / Seed Preview Mode enabled" : "mabox-git-server connection updated",
    );
  };

  return (
    <Dialog open={configOpen} onOpenChange={setConfigOpen}>
      <DialogContent className="max-w-md">
        <form onSubmit={onSave}>
          <DialogHeader>
            <div className="flex items-center gap-2.5">
              <MaboxLogo size={22} variant="badge" />
              <div>
                <DialogTitle>mabox git Connection</DialogTitle>
                <DialogDescription>
                  Connect to a live mabox-git-server or toggle Live Demo / Seed Preview Mode.
                </DialogDescription>
              </div>
            </div>
          </DialogHeader>

          <DialogBody>
            <div className="flex items-start justify-between gap-3 rounded-lg border border-[var(--border-chrome)] bg-bg-sidebar p-3">
              <div className="space-y-0.5">
                <div className="flex items-center gap-1.5 text-xs font-medium text-fg">
                  <SparklesIcon className="size-3.5 text-info" />
                  Live Demo / Seed Preview Mode
                </div>
                <p className="text-[11px] text-fg-muted">
                  Explore all 6 views with interactive seeded repos, MRs, speculative queue, and
                  trajectories without running a backend.
                </p>
              </div>
              <input
                type="checkbox"
                aria-label="Live Demo Mode"
                checked={demoMode}
                onChange={(e) => setDemoMode(e.target.checked)}
                className="mt-1 size-4 accent-[var(--brand)] cursor-pointer"
              />
            </div>

            <Field
              label="mabox-git-server Endpoint"
              hint={`Leave empty for same-origin proxy, or enter ${DEFAULT_GIT_ENDPOINT}.`}
            >
              <Input
                value={endpoint}
                onChange={(e) => setEndpoint(e.target.value)}
                placeholder={DEFAULT_GIT_ENDPOINT}
                disabled={demoMode}
                className="font-mono text-xs"
              />
            </Field>

            <Field
              label="Bearer Token (optional)"
              hint="Passed as Authorization: Bearer <token> when authenticating to remote servers."
            >
              <Input
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="mbx_..."
                disabled={demoMode}
                className="font-mono text-xs"
                autoComplete="off"
              />
            </Field>

            <Field label="Live Polling">
              <SelectInput value={pollMs} onChange={(e) => setPollMs(e.target.value)}>
                <option value="2000">Every 2s</option>
                <option value="5000">Every 5s</option>
                <option value="10000">Every 10s</option>
                <option value="0">Manual only</option>
              </SelectInput>
            </Field>
          </DialogBody>

          <DialogFooter className="justify-between">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                resetSettings();
                resetDemoState();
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
