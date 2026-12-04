import { StrictMode, Suspense } from "react";
import { createRoot } from "react-dom/client";
import {
  Navigate,
  RouterProvider,
  createBrowserRouter,
  type RouteObject,
  type UIMatch,
} from "react-router";
import { QueryClientProvider } from "@tanstack/react-query";
import "@fontsource-variable/geist";
import "@fontsource-variable/jetbrains-mono";
import "./index.css";

import { AppShell } from "./components/AppShell";
import { MaboxLogo } from "./components/MaboxLogo";
import { Toaster } from "./components/ui/tabs";
import { ConnectionProvider } from "./lib/connection";
import { I18nProvider } from "./lib/i18n";
import { queryClient } from "./lib/query-client";

const routes: RouteObject[] = [
  {
    element: <AppShell />,
    children: [
      {
        index: true,
        lazy: async () => ({ Component: (await import("./pages/Dashboard")).Dashboard }),
        handle: { crumb: "Overview" },
      },
      {
        path: "sandboxes",
        handle: { crumb: "Sandboxes" },
        children: [
          {
            index: true,
            lazy: async () => ({ Component: (await import("./pages/SandboxesList")).SandboxesList }),
          },
          {
            path: ":tenant/:sandbox",
            lazy: async () => ({ Component: (await import("./pages/SandboxDetail")).SandboxDetail }),
            handle: {
              crumb: (m: UIMatch) => (m.params.sandbox as string | undefined) ?? "Sandbox",
            },
          },
        ],
      },
      {
        path: "templates",
        lazy: async () => ({ Component: (await import("./pages/TemplatesList")).TemplatesList }),
        handle: { crumb: "Templates" },
      },
      {
        path: "profiles",
        lazy: async () => ({ Component: (await import("./pages/ProfilesList")).ProfilesList }),
        handle: { crumb: "Profiles" },
      },
      {
        path: "checkpoints",
        lazy: async () => ({ Component: (await import("./pages/CheckpointsList")).CheckpointsList }),
        handle: { crumb: "Checkpoints" },
      },
      {
        path: "volumes",
        lazy: async () => ({ Component: (await import("./pages/VolumesList")).VolumesList }),
        handle: { crumb: "Volumes" },
      },
      {
        path: "nodes",
        lazy: async () => ({ Component: (await import("./pages/NodesList")).NodesList }),
        handle: { crumb: "Nodes & Fleet" },
      },
      {
        path: "releases",
        lazy: async () => ({ Component: (await import("./pages/ReleasesPage")).ReleasesPage }),
        handle: { crumb: "Releases & Rollouts" },
      },
      {
        path: "operations",
        lazy: async () => ({
          Component: (await import("./pages/OperationsAuditPage")).OperationsAuditPage,
        }),
        handle: { crumb: "Operations & Audit" },
      },
      {
        path: "usage",
        lazy: async () => ({ Component: (await import("./pages/UsageQuotasPage")).UsageQuotasPage }),
        handle: { crumb: "Usage & Quotas" },
      },
      {
        path: "api-keys",
        lazy: async () => ({ Component: (await import("./pages/ApiKeysList")).ApiKeysList }),
        handle: { crumb: "API Keys" },
      },
      { path: "*", element: <Navigate to="/" replace /> },
    ],
  },
];

const router = createBrowserRouter(routes);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <QueryClientProvider client={queryClient}>
        <ConnectionProvider>
          <Suspense
            fallback={
              <div className="flex h-screen items-center justify-center bg-bg-sidebar">
                <MaboxLogo size={36} variant="badge" className="animate-pulse" />
              </div>
            }
          >
            <RouterProvider router={router} />
          </Suspense>
          <Toaster />
        </ConnectionProvider>
      </QueryClientProvider>
    </I18nProvider>
  </StrictMode>,
);
