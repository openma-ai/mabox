import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CpuIcon, PlayIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { EmptyState, Page, Skeleton } from "@/components/ConsoleSurface";
import { TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatDurationMs, formatMiB } from "@/lib/format";
import { CreateSandboxDialog } from "./sandboxes/CreateSandboxDialog";

export function ProfilesList() {
  const { settings } = useConnection();
  const [launchProfile, setLaunchProfile] = useState<string | null>(null);

  const profilesQuery = useQuery({
    queryKey: ["profiles", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listProfiles(signal),
  });

  const profiles = profilesQuery.data ?? [];

  return (
    <>
      <Page>
        <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-fg">Runtime profiles</h1>
            <p className="mt-1 text-sm text-fg-muted">
              Workload-aware VMM trimming profiles controlling CPU/memory ceilings, UFFD lazy
              paging, memory eviction on pause, io_uring, and core pinning.
            </p>
          </div>
          <TagPill mono>{profiles.length} active profile(s)</TagPill>
        </div>

        {profilesQuery.isLoading ? (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-52 w-full rounded-lg" />
            ))}
          </div>
        ) : profiles.length === 0 ? (
          <EmptyState
            size="lg"
            icon={<CpuIcon className="size-8" />}
            title="No profiles reported"
            body="GET /v1/profiles returned an empty catalog."
          />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {profiles.map((p) => (
              <article
                key={p.name}
                className="flex flex-col justify-between rounded-[var(--console-radius-card)] border border-[var(--border-chrome)] bg-[var(--data-row-bg)] p-4 transition-colors hover:border-[var(--pill-hover-border)]"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h2 className="font-mono text-sm font-semibold text-fg">{p.name}</h2>
                      <p className="mt-1 text-xs leading-relaxed text-fg-muted">
                        {p.description || "Custom runtime trimming profile."}
                      </p>
                    </div>
                    <Button
                      size="xs"
                      variant="outline"
                      onClick={() => setLaunchProfile(p.name)}
                    >
                      <PlayIcon className="size-3" />
                      Launch
                    </Button>
                  </div>

                  <dl className="grid grid-cols-2 gap-2 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar p-2.5 text-xs">
                    <div>
                      <dt className="text-[11px] text-fg-subtle">Default shape</dt>
                      <dd className="mt-0.5 font-mono text-fg">
                        {p.default_vcpu_count} vCPU · {formatMiB(p.default_memory_mib)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] text-fg-subtle">Ceiling</dt>
                      <dd className="mt-0.5 font-mono text-fg-muted">
                        {p.max_vcpu_count ?? "∞"} vCPU ·{" "}
                        {p.max_memory_mib ? formatMiB(p.max_memory_mib) : "∞"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] text-fg-subtle">Disk</dt>
                      <dd className="mt-0.5 font-mono text-fg-muted">
                        {p.default_disk_size_mib ? formatMiB(p.default_disk_size_mib) : "default"}
                        {p.max_disk_size_mib ? ` / max ${formatMiB(p.max_disk_size_mib)}` : ""}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] text-fg-subtle">Hard TTL / Idle</dt>
                      <dd className="mt-0.5 font-mono text-fg-muted">
                        {formatDurationMs(p.default_hard_ttl_ms)} /{" "}
                        {formatDurationMs(p.default_autopause_idle_ttl_ms)}
                      </dd>
                    </div>
                  </dl>

                  <div className="flex flex-wrap gap-1.5">
                    {p.prefer_uffd && <TagPill mono>uffd</TagPill>}
                    {p.evict_on_pause && <TagPill mono>evict-on-pause</TagPill>}
                    {p.track_dirty_pages && <TagPill mono>dirty-pages</TagPill>}
                    {p.free_page_reporting && <TagPill mono>free-page-rpt</TagPill>}
                    {p.balloon_mib ? <TagPill mono>balloon:{p.balloon_mib}M</TagPill> : null}
                    {p.drive_io_engine && <TagPill mono>io:{p.drive_io_engine}</TagPill>}
                    {p.rootfs_cache_type && <TagPill mono>cache:{p.rootfs_cache_type}</TagPill>}
                    {p.huge_pages && p.huge_pages !== "none" && (
                      <TagPill mono>huge:{p.huge_pages}</TagPill>
                    )}
                    {p.pin_physical_cores && <TagPill mono>core-pin</TagPill>}
                    {p.async_volume_sync && <TagPill mono>async-vol-sync</TagPill>}
                  </div>
                </div>

                {p.required_capabilities.length > 0 && (
                  <div className="mt-3 border-t border-[var(--border-chrome)] pt-2.5 text-[11px] text-fg-subtle">
                    Requires:{" "}
                    <span className="font-mono text-fg-muted">
                      {p.required_capabilities.join(", ")}
                    </span>
                  </div>
                )}
              </article>
            ))}
          </div>
        )}
      </Page>

      <CreateSandboxDialog
        open={launchProfile !== null}
        onOpenChange={(o) => !o && setLaunchProfile(null)}
        initialProfile={launchProfile ?? undefined}
      />
    </>
  );
}
