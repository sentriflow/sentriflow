import nextra from 'nextra'

const withNextra = nextra({
  defaultShowCopyCode: true,
})

const isProd = process.env.NODE_ENV === 'production'

// Production is a static export served by GitHub Pages under
// https://sentriflow.github.io/sentriflow/, so every route and asset lives under /sentriflow.
const basePath = '/sentriflow'

export default withNextra({
  ...(isProd && { output: 'export', basePath }),
  images: { unoptimized: true },
  trailingSlash: true,
  reactStrictMode: true,
})