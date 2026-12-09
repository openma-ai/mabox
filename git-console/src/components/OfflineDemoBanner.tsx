import { SparklesIcon, WifiOffIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";

export function OfflineDemoBanner({ error }: { error: unknown }) {
  const { settings, updateSettings, setConfigOpen } = useConnection();
  const { t } = useI18n();
  if (settings.demoMode) return null;

  const message = error instanceof Error ? error.message : String(error);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning/30 bg-warning-subtle px-4 py-3 text-xs">
      <div className="flex items-start gap-2.5">
        <WifiOffIcon className="mt-0.5 size-4 shrink-0 text-warning" />
        <div>
          <div className="font-medium text-fg">
            Cannot reach <span className="font-mono">mabox-git-server</span> ({message})
          </div>
          <p className="mt-0.5 text-fg-muted">
            Start <code className="font-mono text-fg">mabox-git-server</code> on port 8090 or switch
            to Live Demo / Seed Preview Mode to inspect all 6 views immediately.
          </p>
        </div>
      </div>
      <div className="flex items-center gap-2">
        <Button size="sm" variant="outline" onClick={() => setConfigOpen(true)}>
          {t.common.connection}
        </Button>
        <Button size="sm" onClick={() => updateSettings({ demoMode: true })}>
          <SparklesIcon className="size-3.5" />
          {t.common.switchToDemo}
        </Button>
      </div>
    </div>
  );
}
