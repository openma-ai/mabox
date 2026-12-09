import { useCallback, useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { PanelLeftOpenIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { useIsMobile } from "@/hooks/use-mobile";

const DEFAULT_SIDEBAR_WIDTH = 236;
const MIN_SIDEBAR_WIDTH = 216;
const MAX_SIDEBAR_WIDTH = 310;
const COLLAPSE_THRESHOLD = 165;

export function ConsoleShell({
  sidebar,
  topbar,
  children,
}: {
  sidebar: ReactNode;
  topbar: ReactNode;
  children: ReactNode;
}) {
  const isMobile = useIsMobile();
  const [sidebarOpen, setSidebarOpen] = useState(
    () => typeof window === "undefined" || window.innerWidth >= 768,
  );
  const [previewOpen, setPreviewOpen] = useState(false);
  const [sidebarWidth, setSidebarWidth] = useState(DEFAULT_SIDEBAR_WIDTH);
  const dragRef = useRef<{ startX: number; startWidth: number } | null>(null);

  const closeSidebar = useCallback(() => {
    setSidebarOpen(false);
    setPreviewOpen(false);
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key === "\\") {
        event.preventDefault();
        setPreviewOpen(false);
        setSidebarOpen((open) => !open);
      }
      if (event.key === "Escape") {
        if (isMobile) closeSidebar();
        else setPreviewOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [closeSidebar, isMobile]);

  useEffect(() => {
    const onPointerMove = (event: PointerEvent) => {
      const drag = dragRef.current;
      if (!drag) return;
      const next = drag.startWidth + event.clientX - drag.startX;
      if (next < COLLAPSE_THRESHOLD) {
        dragRef.current = null;
        closeSidebar();
        return;
      }
      setSidebarWidth(Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, next)));
    };
    const onPointerUp = () => {
      dragRef.current = null;
    };
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    return () => {
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
    };
  }, [closeSidebar]);

  const sidebarVisible = sidebarOpen || previewOpen;
  const sidebarState = isMobile
    ? sidebarOpen
      ? "mobile-drawer"
      : "mobile-hidden"
    : sidebarOpen
      ? "desktop-full"
      : previewOpen
        ? "desktop-preview"
        : "desktop-hidden";

  return (
    <div
      className="console-shell"
      data-console-shell
      data-sidebar-state={sidebarState}
      style={{ "--shell-sidebar-current-w": `${sidebarWidth}px` } as CSSProperties}
    >
      <div
        className="console-sidebar-preview-scrim"
        data-open={previewOpen && !sidebarOpen && !isMobile ? "true" : "false"}
        aria-hidden="true"
      />

      <div
        className="console-sidebar-rail"
        aria-hidden={!sidebarVisible}
        data-console-chrome
        onMouseLeave={() => {
          if (!sidebarOpen && !isMobile) setPreviewOpen(false);
        }}
      >
        {sidebar}
        {sidebarOpen && !isMobile && (
          <button
            type="button"
            className="console-sidebar-resize"
            aria-label="Resize sidebar"
            onPointerDown={(event) => {
              event.preventDefault();
              dragRef.current = { startX: event.clientX, startWidth: sidebarWidth };
            }}
          />
        )}
      </div>

      {!sidebarOpen && !isMobile && (
        <div
          className="console-sidebar-hover-zone"
          aria-hidden="true"
          onMouseEnter={() => setPreviewOpen(true)}
        />
      )}

      {isMobile && sidebarOpen && (
        <button
          type="button"
          className="console-sidebar-scrim"
          aria-label="Close sidebar"
          onClick={closeSidebar}
        />
      )}

      <div className="console-workspace">
        <header className="console-topbar" data-console-chrome>
          {!sidebarOpen && (
            <Button
              variant="ghost"
              type="button"
              className="console-sidebar-restore"
              aria-label="Show sidebar"
              onClick={() => {
                setPreviewOpen(false);
                setSidebarOpen(true);
              }}
            >
              <PanelLeftOpenIcon aria-hidden="true" />
            </Button>
          )}
          {topbar}
        </header>

        <section className="console-route-surface">{children}</section>
      </div>
    </div>
  );
}
