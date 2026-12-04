import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

const API_TARGET = process.env.VITE_API_TARGET || "http://127.0.0.1:8080";

const proxyOpts = {
  target: API_TARGET,
  changeOrigin: true,
  secure: false,
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ["react", "react-dom", "react-router"],
          query: ["@tanstack/react-query", "@tanstack/react-table"],
          radix: ["radix-ui", "cmdk", "sonner"],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/v1": proxyOpts,
      "/healthz": proxyOpts,
      "/readyz": proxyOpts,
    },
  },
});
