import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react-swc";
import path from "path";
import { componentTagger } from "lovable-tagger";

// Custom plugin to prevent Vite dev server from serving sensitive root files
const blockSensitiveFiles = (): Plugin => ({
  name: "block-sensitive-files",
  configureServer(server) {
    server.middlewares.use((req, res, next) => {
      if (req.url === "/package.json" || req.url === "/package-lock.json") {
        res.statusCode = 403;
        res.end("Forbidden: Access to sensitive files is blocked.");
        return;
      }
      next();
    });
  },
});

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => ({
  server: {
    host: "localhost",
    port: 5173,
    hmr: {
      overlay: false,
    },
  },
  plugins: [
    react(),
    mode === "development" && componentTagger(),
    blockSensitiveFiles(),
  ].filter(Boolean),
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
    dedupe: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime", "@tanstack/react-query", "@tanstack/query-core"],
  },
}));
