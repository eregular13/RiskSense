import type { NextConfig } from "next";
import path from "node:path";

process.env.SENSEREADY_DATA_DIR ??= path.resolve(process.cwd(), "../../data");

const nextConfig: NextConfig = {
  allowedDevOrigins: ["127.0.0.1", "localhost"],
  transpilePackages: [
    "@senseready/engine",
    "@senseready/schema",
    "@senseready/sensors",
    "@senseready/controls",
    "@senseready/riskready",
    "@senseready/store",
  ],
  serverExternalPackages: ["node:sqlite"],
};

export default nextConfig;
