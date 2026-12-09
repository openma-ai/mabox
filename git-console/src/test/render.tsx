import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";

import { ConnectionProvider, type GitConnectionSettings } from "@/lib/connection";
import { I18nProvider } from "@/lib/i18n";

export function renderWithProviders(
  ui: ReactNode,
  options: {
    route?: string;
    connection?: Partial<GitConnectionSettings>;
  } = {},
) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <I18nProvider>
      <ConnectionProvider initialSettings={{ demoMode: true, ...options.connection }}>
        <QueryClientProvider client={queryClient}>
          <MemoryRouter initialEntries={[options.route ?? "/"]}>{ui}</MemoryRouter>
        </QueryClientProvider>
      </ConnectionProvider>
    </I18nProvider>,
  );
}
