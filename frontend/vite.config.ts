import { defineConfig } from "vite";
import react from "@vitejs/plugin-react-swc";
import path from "path";
import { componentTagger } from "lovable-tagger";

import https from "https";

// Custom plugin to handle Resend email alerts proxy in Vite dev
const resendAlertPlugin = () => ({
  name: "resend-alert-proxy",
  configureServer(server: any) {
    server.middlewares.use((req: any, res: any, next: any) => {
      if (req.url === "/api/alerts/send-email" && req.method === "POST") {
        let body = "";
        req.on("data", (chunk: any) => {
          body += chunk;
        });
        req.on("end", () => {
          try {
            const data = JSON.parse(body || "{}");
            const toEmail = data.to_email || "aryansingh23333@gmail.com";
            const threat = data.threat || "CWE-78: Remote Code Execution backdoor attempt";
            const repo = data.repo || "Aryan544-byte/VibeSecurity";
            const committer = data.committer || "unknown_user";
            const branch = data.branch || "main";
            const isMalicious = data.is_malicious !== false;

            const subject = data.subject || (isMalicious 
              ? `🚨 [CRITICAL ALERT] Malicious Push Blocked on ${repo}`
              : `✅ [VERIFIED] Clean Push to ${repo}`);

            const html = data.html || (isMalicious ? `
              <div style="background-color: #0B0F15; color: #FFFFFF; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 32px 24px; border-radius: 16px; border: 1px solid #EF4444; max-width: 600px; margin: 0 auto;">
                <span style="background-color: rgba(239, 68, 68, 0.2); border: 1px solid #EF4444; border-radius: 10px; padding: 6px 12px; font-weight: bold; color: #EF4444; font-size: 12px; text-transform: uppercase;">
                  🚨 Intrusion Intercepted & Blocked
                </span>
                <h2 style="color: #FFFFFF; font-size: 20px; font-weight: 800; margin: 16px 0 8px 0;">Malicious Code Push Stopped at Git Gate</h2>
                <p style="color: #9CA3AF; font-size: 13px; line-height: 1.5; margin-bottom: 20px;">
                  VibeSecurity Real-Time Defense Shield intercepted an unauthorized code push into your locked repository.
                </p>
                <div style="background-color: #121824; border: 1px solid rgba(255,255,255,0.1); border-radius: 10px; padding: 16px; font-size: 13px;">
                  <p style="margin: 6px 0;"><strong style="color: #9CA3AF;">Repository:</strong> <span style="color: #60A5FA; font-family: monospace;">${repo}</span></p>
                  <p style="margin: 6px 0;"><strong style="color: #9CA3AF;">Branch / Actor:</strong> <span style="color: #F3F4F6; font-family: monospace;">${branch} · ${committer}</span></p>
                  <p style="margin: 6px 0;"><strong style="color: #9CA3AF;">Detected Threat:</strong> <span style="color: #F87171; font-weight: bold;">${threat}</span></p>
                  <p style="margin: 6px 0;"><strong style="color: #9CA3AF;">Gate Action:</strong> <span style="color: #34D399; font-weight: bold;">✅ PUSH ABORTED (Exit 1) — Protected</span></p>
                </div>
                <div style="text-align: center; margin-top: 24px;">
                  <a href="https://vibe-security.vercel.app/dashboard" style="background-color: #EF4444; color: #FFFFFF; font-weight: bold; font-size: 13px; text-decoration: none; padding: 12px 28px; border-radius: 8px; display: inline-block;">
                    Open Security Dashboard
                  </a>
                </div>
              </div>` : `
              <div style="background-color: #0B0F15; color: #FFFFFF; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 32px 24px; border-radius: 16px; border: 1px solid #10B981; max-width: 600px; margin: 0 auto;">
                <span style="background-color: rgba(16, 185, 129, 0.2); border: 1px solid #10B981; border-radius: 10px; padding: 6px 12px; font-weight: bold; color: #10B981; font-size: 12px; text-transform: uppercase;">
                  ✅ Clean Push Verified
                </span>
                <h2 style="color: #FFFFFF; font-size: 20px; font-weight: 800; margin: 16px 0 8px 0;">Code Push Accepted (0 Vulnerabilities)</h2>
                <p style="color: #9CA3AF; font-size: 13px; line-height: 1.5; margin-bottom: 20px;">
                  ${committer} pushed to ${repo} (${branch}). All modified files passed 30+ AST security heuristics.
                </p>
              </div>`);

            const resendPayload = JSON.stringify({
              from: "VibeSecurity <onboarding@resend.dev>",
              to: [toEmail],
              subject,
              html,
            });

            const options = {
              hostname: "api.resend.com",
              path: "/emails",
              method: "POST",
              headers: {
                "Authorization": "Bearer re_McRKTKgt_NnaPa9XphExF7qn6FXrm1L1B",
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(resendPayload),
              },
            };

            const r = https.request(options, (resendRes) => {
              let resendData = "";
              resendRes.on("data", (c) => (resendData += c));
              resendRes.on("end", () => {
                res.setHeader("Content-Type", "application/json");
                res.statusCode = resendRes.statusCode || 200;
                res.end(resendData);
              });
            });

            r.on("error", (err) => {
              res.setHeader("Content-Type", "application/json");
              res.statusCode = 500;
              res.end(JSON.stringify({ success: false, error: err.message }));
            });

            r.write(resendPayload);
            r.end();
          } catch (e: any) {
            res.setHeader("Content-Type", "application/json");
            res.statusCode = 400;
            res.end(JSON.stringify({ success: false, error: e.message }));
          }
        });
        return;
      }
      next();
    });
  },
});

// Custom plugin to prevent Vite dev server from serving sensitive root files
const blockSensitiveFiles = () => ({
  name: "block-sensitive-files",
  configureServer(server: any) {
    server.middlewares.use((req: any, res: any, next: any) => {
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
    host: "::",
    port: 5173,
    hmr: {
      overlay: false,
    },
  },
  plugins: [
    react(),
    mode === "development" && componentTagger(),
    blockSensitiveFiles(),
    resendAlertPlugin(),
  ].filter(Boolean),
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
    dedupe: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime", "@tanstack/react-query", "@tanstack/query-core"],
  },
}));
