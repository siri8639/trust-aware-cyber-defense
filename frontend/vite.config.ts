import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// During development the backend runs on port 8000. Proxying /api keeps the
// browser on one origin, so no credentials or tokens cross origins.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      // ws: true also forwards the live-events WebSocket (/api/v1/ws/events).
      "/api": { target: "http://localhost:8000", ws: true },
    },
  },
  test: {
    environment: "jsdom",
  },
});
