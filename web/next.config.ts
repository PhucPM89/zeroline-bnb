import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  serverExternalPackages: ["snarkjs", "circomlibjs"],
  outputFileTracingIncludes: {
    "/api/live-zk-settle": ["./public/zk/**/*"],
    "/api/live-attack-proof": ["./public/zk/**/*"],
  },
};

export default nextConfig;
