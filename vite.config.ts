import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: false,
  },
  build: {
    // Raise the warning bar slightly — react+router lives in vendor (~150 KB
    // gzip) which is reasonable for a SOC console.
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        manualChunks: {
          // Recharts is ~180 KB gzip and only the dashboard / flow-timeline
          // need it. Splitting it lets the rest of the app cache it once.
          recharts: ["recharts"],
          react: ["react", "react-dom", "react-router-dom"],
        },
      },
    },
  },
});
