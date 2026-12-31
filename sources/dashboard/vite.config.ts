import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// No @types/node in this project; Vite runs the config under Node.
declare const process: { env: Record<string, string | undefined> };

// `npm run dev` proxies the read-only Go API (`sources/dashboard/server`).
const apiTarget = process.env.MILITANTYX_API ?? "http://127.0.0.1:8765";

export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": apiTarget } },
  test: { environment: "jsdom" },
});
