import fs from "node:fs";
import path from "node:path";

export function resolveDataDir(): string {
  if (process.env.SENSEREADY_DATA_DIR) {
    return path.resolve(process.env.SENSEREADY_DATA_DIR);
  }
  let dir = process.cwd();
  for (let i = 0; i < 10; i++) {
    const pkgPath = path.join(dir, "package.json");
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { name?: string };
        if (pkg.name === "senseready") return path.join(dir, "data");
      } catch {
        // continue walking
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return path.join(process.cwd(), "data");
}

export function resolveRepoRoot(): string {
  return path.dirname(resolveDataDir());
}

export function engagementDir(engagementId: string): string {
  return path.join(resolveDataDir(), "engagements", engagementId);
}

export function sensorArtifactDir(engagementId: string, sensor: string): string {
  const dir = path.join(engagementDir(engagementId), "sensors", sensor);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}
