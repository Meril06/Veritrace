import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    // never inline fonts or images as data: URIs; the server's security policy (Caddyfile) only allows files from the same site
    assetsInlineLimit: 0,
    rollupOptions: {
      output: { manualChunks: { react: ["react", "react-dom", "react-router-dom"], motion: ["framer-motion"], flow: ["@xyflow/react"] } },
    },
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://localhost:8000" },
  },
});
