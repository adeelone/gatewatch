import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the page talks to the API on :8000 through this proxy.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/v1": "http://localhost:8000" } },
  build: { sourcemap: false },
});
