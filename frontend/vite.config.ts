import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Loopback only. Port 8501 matches DASHBOARD_ORIGIN so CORS allows the dev server.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { host: "127.0.0.1", port: 8501, strictPort: true },
});
