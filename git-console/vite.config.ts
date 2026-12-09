import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

const API_TARGET = process.env.VITE_GIT_API_TARGET || "http://127.0.0.1:8090";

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
          query: ["@tanstack/react-query"],
          radix: ["radix-ui", "cmdk", "sonner"],
        },
      },
    },
  },
  server: {
    port: 5174,
    proxy: {
      "/v1": proxyOpts,
      "/git": proxyOpts,
      "/healthz": proxyOpts,
    },
  },
});
