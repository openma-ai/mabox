import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { EyeIcon, EyeOffIcon, PlusIcon, SearchIcon, SlidersHorizontalIcon } from "lucide-react";
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
  type Table as TanstackTable,
  type VisibilityState,
} from "@tanstack/react-table";
import { useLocation } from "react-router";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/overlays";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { EmptyState, Skeleton } from "./ConsoleSurface";
import { RowContextMenu, type RowAction } from "./RowContextMenu";

export interface DataTableProps<T> {
  title?: string;
  createLabel?: string;
  onCreate?: () => void;
  headerActions?: ReactNode;
  searchPlaceholder?: string;
  searchValue?: string;
  onSearchChange?: (value: string) => void;
  filters?: ReactNode;
  columns: ColumnDef<T, unknown>[];
  data: T[];
  getRowId: (item: T) => string;
  loading?: boolean;
  emptyTitle?: string;
  emptySubtitle?: ReactNode;
  emptyAction?: ReactNode;
  onRowClick?: (item: T) => void;
  rowActions?: (item: T) => RowAction[];
  children?: ReactNode;
  footer?: ReactNode;
}

export function DataTable<T>({
  title,
  createLabel,
  onCreate,
  headerActions,
  searchPlaceholder,
  searchValue,
  onSearchChange,
  filters,
  columns,
  data,
  getRowId,
  loading,
  emptyTitle = "Nothing here yet",
  emptySubtitle,
  emptyAction,
  onRowClick,
  rowActions,
  children,
  footer,
}: DataTableProps<T>) {
  const { t } = useI18n();
  const { pathname } = useLocation();
  const storageKey = `mabox-dt-cols:${pathname}`;
  const [columnVisibility, setColumnVisibility] = useState<VisibilityState>(() => {
    try {
      const raw = localStorage.getItem(storageKey);
      return raw ? (JSON.parse(raw) as VisibilityState) : {};
    } catch {
      return {};
    }
  });
  const [gridScrolled, setGridScrolled] = useState(false);
  const headerScrollRef = useRef<HTMLDivElement>(null);
  const headerIdPrefix = useId();

  useEffect(() => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(columnVisibility));
    } catch {
      // ignore
    }
  }, [storageKey, columnVisibility]);

  const table = useReactTable({
    data,
    columns,
    state: { columnVisibility },
    onColumnVisibilityChange: setColumnVisibility,
    getRowId: (row) => getRowId(row),
    getCoreRowModel: getCoreRowModel(),
    defaultColumn: {
      cell: ({ getValue }) => {
        const value = getValue();
        return typeof value === "string" || typeof value === "number" ? (
          <span className="truncate">{value}</span>
        ) : null;
      },
    },
  });

  const rows = table.getRowModel().rows;
  const visibleColumns = table.getAllColumns().filter((c) => c.getIsVisible());
  const isEmpty = !loading && rows.length === 0;
  const showCreate = Boolean(onCreate && createLabel);
  const tableWidth = Math.max(table.getTotalSize(), 1);
  const tableMinWidth = `${tableWidth}px`;
  const trackMinWidth = `calc(${tableWidth}px + var(--list-content-inset) + var(--list-frame-inset))`;

  const renderColgroup = () => (
    <colgroup>
      {visibleColumns.map((column) => (
        <col key={column.id} style={{ width: `${column.getSize()}px` }} />
      ))}
    </colgroup>
  );

  return (
    <>
      <section className="console-list-root" aria-label={title}>
        <div
          className="console-list-fixed-header"
          data-scrolled={String(gridScrolled)}
        >
          <div
            className="console-list-toolbar"
            role="toolbar"
            aria-label={title ? `${title} controls` : "List controls"}
          >
            {showCreate && (
              <Button onClick={onCreate}>
                <PlusIcon className="size-3.5" />
                {createLabel}
              </Button>
            )}
            {headerActions}
            {filters}
            <div className="console-list-toolbar-spacer" />
            {onSearchChange && (
              <div className="console-list-search relative flex items-center">
                <SearchIcon className="pointer-events-none absolute left-2.5 size-3.5 text-fg-subtle" />
                <input
                  type="search"
                  value={searchValue ?? ""}
                  onChange={(e) => onSearchChange(e.target.value)}
                  placeholder={searchPlaceholder ?? t.common.search}
                  autoComplete="off"
                  className="h-[var(--control-h)] w-full rounded-md border border-[var(--pill-border)] bg-bg-sidebar pr-2.5 pl-8 text-sm text-fg placeholder:text-fg-subtle outline-none transition-colors focus:border-border-strong focus:bg-bg"
                />
              </div>
            )}
            <ColumnVisibilityMenu table={table} />
          </div>

          {!isEmpty && (
            <div ref={headerScrollRef} className="console-data-head-viewport">
              <div
                className="console-data-track console-data-header-cushion"
                style={{ minWidth: trackMinWidth }}
              >
                <table
                  className="console-data-table console-data-header-table"
                  style={{ minWidth: tableMinWidth }}
                >
                  {renderColgroup()}
                  <thead className="console-data-head">
                    {table.getHeaderGroups().map((hg) => (
                      <tr key={hg.id}>
                        {hg.headers.map((header) => (
                          <th
                            key={header.id}
                            id={`${headerIdPrefix}-${header.column.id}`}
                            scope="col"
                          >
                            <div className="console-data-cell-inner">
                              {header.isPlaceholder
                                ? null
                                : flexRender(header.column.columnDef.header, header.getContext())}
                            </div>
                          </th>
                        ))}
                      </tr>
                    ))}
                  </thead>
                </table>
              </div>
            </div>
          )}
        </div>

        <div
          className="console-data-grid-viewport"
          onScroll={(e) => {
            if (headerScrollRef.current) {
              headerScrollRef.current.scrollLeft = e.currentTarget.scrollLeft;
            }
            const next = e.currentTarget.scrollTop > 0;
            setGridScrolled((cur) => (cur === next ? cur : next));
          }}
        >
          {isEmpty ? (
            <div className="console-list-empty">
              <EmptyState
                title={emptyTitle}
                body={emptySubtitle}
                action={emptyAction}
                size="lg"
              />
            </div>
          ) : (
            <div
              className="console-data-track console-data-grid-cushion"
              style={{ minWidth: trackMinWidth }}
            >
              <table
                className="console-data-table console-data-body-table"
                style={{ minWidth: tableMinWidth }}
              >
                {renderColgroup()}
                <tbody>
                  {loading
                    ? Array.from({ length: 8 }).map((_, rowIdx) => (
                        <tr
                          key={`sk-${rowIdx}`}
                          className="console-data-row console-data-row-skeleton"
                        >
                          {visibleColumns.map((col, colIdx) => (
                            <td key={col.id}>
                              <div className="console-data-cell-inner">
                                <Skeleton
                                  className={cn(
                                    "h-3",
                                    colIdx === 0
                                      ? rowIdx % 2 === 0
                                        ? "w-[55%]"
                                        : "w-[40%]"
                                      : "w-[66%]",
                                  )}
                                />
                              </div>
                            </td>
                          ))}
                        </tr>
                      ))
                    : rows.map((row) => {
                        const actions = rowActions?.(row.original) ?? [];
                        const rowEl = (
                          <tr
                            key={row.id}
                            className={cn(
                              "console-data-row",
                              onRowClick && "is-interactive",
                            )}
                            tabIndex={onRowClick || actions.length > 0 ? 0 : undefined}
                            onClick={
                              onRowClick
                                ? (event) => {
                                    if (
                                      (event.target as Element).closest(
                                        "a, button, input, select, textarea, [role=button], [role=menuitem]",
                                      )
                                    ) {
                                      return;
                                    }
                                    onRowClick(row.original);
                                  }
                                : undefined
                            }
                            onKeyDown={
                              onRowClick
                                ? (event) => {
                                    if (
                                      event.target !== event.currentTarget ||
                                      event.defaultPrevented
                                    ) {
                                      return;
                                    }
                                    if (event.key === "Enter" || event.key === " ") {
                                      event.preventDefault();
                                      onRowClick(row.original);
                                    }
                                  }
                                : undefined
                            }
                          >
                            {row.getVisibleCells().map((cell) => (
                              <td key={cell.id} headers={`${headerIdPrefix}-${cell.column.id}`}>
                                <div className="console-data-cell-inner">
                                  {flexRender(cell.column.columnDef.cell, cell.getContext())}
                                </div>
                              </td>
                            ))}
                          </tr>
                        );

                        return actions.length > 0 ? (
                          <RowContextMenu key={row.id} actions={actions}>
                            {rowEl}
                          </RowContextMenu>
                        ) : (
                          rowEl
                        );
                      })}
                </tbody>
              </table>
            </div>
          )}
          {footer && <div className="console-list-footer">{footer}</div>}
        </div>
      </section>
      {children}
    </>
  );
}

function ColumnVisibilityMenu<T>({ table }: { table: TanstackTable<T> }) {
  const { t } = useI18n();
  const hideable = table.getAllColumns().filter((c) => c.getCanHide());
  if (hideable.length === 0) return null;

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" className="shrink-0">
          <SlidersHorizontalIcon className="size-3.5" />
          <span className="hidden sm:inline">{t.common.columns}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuLabel>{t.common.visibleColumns}</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {hideable.map((col) => (
          <DropdownMenuCheckboxItem
            key={col.id}
            checked={col.getIsVisible()}
            onCheckedChange={(v) => col.toggleVisibility(Boolean(v))}
            onSelect={(e) => e.preventDefault()}
            className="capitalize"
          >
            {col.getIsVisible() ? (
              <EyeIcon className="size-3.5 opacity-60" />
            ) : (
              <EyeOffIcon className="size-3.5 opacity-60" />
            )}
            {col.id.replace(/_/g, " ")}
          </DropdownMenuCheckboxItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export { type ColumnDef } from "@tanstack/react-table";
