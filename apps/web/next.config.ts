import type { NextConfig } from "next";
import path from "node:path";

process.env.SENSEREADY_DATA_DIR ??= path.resolve(process.cwd(), "../../data");

const nextConfig: NextConfig = {
  transpilePackages: [
    "@senseready/engine",
    "@senseready/schema",
    "@senseready/sensors",
    "@senseready/controls",
    "@senseready/riskready",
    "@senseready/store",
  ],
  serverExternalPackages: ["node:sqlite"],
  allowedDevOrigins: ["127.0.0.1", "localhost"],
};

export default nextConfig;
