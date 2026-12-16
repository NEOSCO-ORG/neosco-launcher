import { execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { join } from "node:path";

export async function sourceFixture(dir: string) {
  const cert = join(dir, "test.crt");
  const key = join(dir, "test.key");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-days",
      "1",
      "-keyout",
      key,
      "-out",
      cert,
    ],
    { stdio: "ignore" },
  );
  const token = randomUUID();
  const packages = new Map<string, Buffer>();
  const artifacts = [];
  for (const version of ["1.0.0", "1.1.0"]) {
    await writeFile(join(dir, "index.html"), "verified " + version);
    const payload = execFileSync("tar", ["-czf", "-", "-C", dir, "index.html"]);
    const path = "objects/" + version + ".tar.gz";
    packages.set(path, payload);
    artifacts.push({
      kind: "static",
      component: "example",
      variant: "",
      version,
      path,
      size: payload.length,
      sha256: createHash("sha256").update(payload).digest("hex"),
      os: "*",
      arch: "*",
      source: { id: "example", ref: "refs/heads/main", commit: "a".repeat(40) },
      compatibility: { standalone: true, api: "v1" },
    });
  }
  await writeFile(
    join(dir, "server.cjs"),
    'require("node:http").createServer((req,res)=>res.end("package ready")).listen(+process.env.PORT,process.env.HOST);setInterval(()=>{if(!require("node:fs").existsSync(__filename))process.exit()},200).unref()',
  );
  const payload = execFileSync("tar", ["-czf", "-", "-C", dir, "server.cjs"]);
  const path = "objects/server.tar.gz";
  packages.set(path, payload);
  artifacts.push({
    ...artifacts[0]!,
    kind: "process",
    component: "server",
    version: "2.0.0",
    size: payload.length,
    sha256: createHash("sha256").update(payload).digest("hex"),
    path,
    compatibility: {
      standalone: false,
      api: "v1",
      minimumSchema: 2,
      maximumSchema: 4,
      parallel: false,
    },
  });
  const index = JSON.stringify({
    schemaVersion: 1,
    channel: "stable",
    sequence: 1,
    generatedAt: new Date().toISOString(),
    artifacts,
  });
  const server = createServer(
    { key: await readFile(key), cert: await readFile(cert) },
    (req, res) => {
      const url = new URL(req.url!, "https://example.invalid");
      if (url.pathname === "/api/v1/auth/login") {
        res.end(JSON.stringify({ access_token: token }));
        return;
      }
      if (req.headers.authorization !== "Bearer " + token) {
        res.writeHead(401).end();
        return;
      }
      if (url.pathname === "/api/v1/repositories") {
        res.end(
          JSON.stringify({
            items: [{ key: "sample" }],
            pagination: { page: 1, total_pages: 1 },
          }),
        );
        return;
      }
      const path = url.pathname.replace(
        "/api/v1/repositories/sample/download/",
        "",
      );
      if (path === "catalog.json") {
        res.end(JSON.stringify({ schemaVersion: 1, channels: ["stable"] }));
        return;
      }
      if (path === "stable/index.json") {
        res.end(index);
        return;
      }
      if (packages.has(path)) {
        res.end(packages.get(path));
        return;
      }
      res.writeHead(404).end();
    },
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string")
    throw Error("No fixture listener");
  return {
    url: "https://127.0.0.1:" + address.port,
    cert,
    close: () => {
      server.close();
      server.closeAllConnections();
    },
  };
}
