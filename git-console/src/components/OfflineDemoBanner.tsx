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
    <div className="my-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning/25 bg-warning-subtle px-3.5 py-2.5 text-xs">
      <div className="flex items-center gap-2.5">
        <WifiOffIcon className="size-3.5 shrink-0 text-warning" />
        <span className="text-fg-muted">
          <strong className="font-medium text-fg">mabox-git-server unreachable</strong> ({message}).
          Switch to Demo Preview or configure your server endpoint.
        </span>
      </div>
      <div className="flex items-center gap-2">
        <Button size="xs" variant="outline" onClick={() => setConfigOpen(true)}>
          {t.common.connection}
        </Button>
        <Button size="xs" onClick={() => updateSettings({ demoMode: true })}>
          <SparklesIcon className="size-3" />
          {t.common.switchToDemo}
        </Button>
      </div>
    </div>
  );
}
