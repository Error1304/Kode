import express from "express";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { createServer as createViteServer } from "vite";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const HOST = "0.0.0.0";
const DEFAULT_PORT = Number(process.env.PORT) || 3000;

async function findOpenPort(startPort: number, host: string, maxAttempts = 20): Promise<number> {
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const port = startPort + attempt;
    const isAvailable = await new Promise<boolean>((resolve, reject) => {
      const tester = createNetServer();

      tester.once("error", (error: NodeJS.ErrnoException) => {
        if (error.code === "EADDRINUSE") {
          resolve(false);
          return;
        }
        reject(error);
      });

      tester.once("listening", () => {
        tester.close(() => resolve(true));
      });

      tester.listen(port, host);
    });

    if (isAvailable) return port;
  }

  throw new Error(`No free port found in range ${startPort}-${startPort + maxAttempts - 1}`);
}

async function startServer() {
  const app = express();
  const port = await findOpenPort(DEFAULT_PORT, HOST);
  const httpServer = createHttpServer(app);

  // API Route to proxy CISA Data (Solves CORS)
  app.get("/api/intel", async (req, res) => {
    try {
      const response = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
      if (!response.ok) throw new Error('CISA Feed Unreachable');
      const data = await response.json();
      res.json(data);
    } catch (error) {
      console.error("CISA Proxy Error:", error);
      res.status(500).json({ error: "Failed to fetch intelligence from CISA" });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        // Reuse the same HTTP server for HMR to avoid a second fixed WS port.
        hmr: { server: httpServer },
      },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  httpServer.listen(port, HOST, () => {
    if (port !== DEFAULT_PORT) {
      console.warn(`Port ${DEFAULT_PORT} is busy, using ${port} instead.`);
    }
    console.log(`ShadowGuard Server running on http://localhost:${port}`);
  });
}

startServer();
