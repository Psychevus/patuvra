/** @type {import('next').NextConfig} */
const nextConfig = {
  // .next/standalone: a minimal server tree with only the traced node_modules.
  output: 'standalone',
  poweredByHeader: false,
  reactStrictMode: true,
  // Streaming endpoints must reach the client line by line; gzip in the app would buffer them.
  // Caddy (or the CDN) can compress at the edge instead.
  compress: false,
  // No image optimizer: it would write to .next/cache/images and needs sharp.
  images: { unoptimized: true },
  // The build type-checks (TypeScript strict); ESLint is not installed in this test app.
  eslint: { ignoreDuringBuilds: true },
  // Next.js externalizes 'pg' by default; listed so the intent is visible. Externals are traced
  // into .next/standalone/node_modules, which server.mjs and scripts/migrate.mjs rely on.
  serverExternalPackages: ['pg'],
}

export default nextConfig
