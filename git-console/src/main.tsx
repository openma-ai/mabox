import "@fontsource-variable/geist";
import "@fontsource-variable/jetbrains-mono";
import "./index.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "sonner";

import { ConnectionProvider } from "@/lib/connection";
import { I18nProvider } from "@/lib/i18n";
import { createQueryClient } from "@/lib/query-client";
import { applyTheme, getTheme } from "@/lib/theme";
import { AppRoutes } from "./App";

applyTheme(getTheme());

const queryClient = createQueryClient();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <ConnectionProvider>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter>
            <AppRoutes />
            <Toaster position="bottom-right" richColors theme="dark" />
          </BrowserRouter>
        </QueryClientProvider>
      </ConnectionProvider>
    </I18nProvider>
  </StrictMode>,
);
