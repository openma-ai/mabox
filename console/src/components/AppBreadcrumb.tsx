import { Fragment } from "react";
import { Link, useMatches, type UIMatch } from "react-router";
import { ChevronRightIcon, RefreshCwIcon } from "lucide-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { StatusPill, TagPill } from "./StatusPill";

type CrumbValue = string | { label: string; to?: string };
type CrumbHandle = { crumb?: CrumbValue | ((m: UIMatch) => CrumbValue) };

export function AppTopbar() {
  const matches = useMatches();
  const queryClient = useQueryClient();
  const { settings, setConfigOpen } = useConnection();

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    refetchInterval: 30_000,
  });

  const readyQuery = useQuery({
    queryKey: ["readyz", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getReadyz(signal),
    refetchInterval: 15_000,
  });

  const crumbs = matches
    .map((m) => {
      const handle = (m.handle ?? {}) as CrumbHandle;
      const raw = typeof handle.crumb === "function" ? handle.crumb(m) : handle.crumb;
      if (!raw) return null;
      const c = typeof raw === "string" ? { label: raw } : raw;
      return { label: c.label, to: c.to ?? m.pathname };
    })
    .filter((c): c is { label: string; to: string } => c !== null);

  const version = versionQuery.data;
  const ready = readyQuery.data?.status === "ready";
  const draining = version?.draining || readyQuery.data?.draining;

  return (
    <div className="flex min-w-0 flex-1 items-center justify-between gap-3">
      <nav aria-label="Breadcrumb" className="min-w-0 flex-1">
        <ol className="flex min-w-0 items-center gap-1.5 overflow-hidden text-sm">
          {crumbs.map((crumb, idx) => {
            const isLast = idx === crumbs.length - 1;
            return (
              <Fragment key={`${crumb.to}-${idx}`}>
                {idx > 0 && <ChevronRightIcon className="size-3.5 shrink-0 text-fg-subtle" />}
                <li className={isLast ? "min-w-0 truncate font-medium text-fg" : "min-w-0 truncate text-fg-muted"}>
                  {isLast ? (
                    <span className="truncate" title={crumb.label}>
                      {crumb.label}
                    </span>
                  ) : (
                    <Link
                      to={crumb.to}
                      className="truncate transition-colors hover:text-fg"
                      title={crumb.label}
                    >
                      {crumb.label}
                    </Link>
                  )}
                </li>
              </Fragment>
            );
          })}
        </ol>
      </nav>

      <div className="flex shrink-0 items-center gap-2">
        {version && (
          <TagPill mono className="hidden md:inline-flex">
            v{version.version} · s{version.schema_version}
          </TagPill>
        )}
        <button
          type="button"
          onClick={() => setConfigOpen(true)}
          className="cursor-pointer"
          title="Cluster connection"
        >
          {draining ? (
            <StatusPill status="draining" label="Draining" />
          ) : ready ? (
            <StatusPill status="ready" label="Ready" />
          ) : (
            <StatusPill status="failed" label="Offline" />
          )}
        </button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Refresh all data"
          title="Refresh data"
          onClick={() => void queryClient.invalidateQueries()}
        >
          <RefreshCwIcon className="size-3.5" />
        </Button>
      </div>
    </div>
  );
}
