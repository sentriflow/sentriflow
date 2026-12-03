import { Footer, Layout, Navbar } from 'nextra-theme-docs'
import { Head } from 'nextra/components'
import { getPageMap } from 'nextra/page-map'
import 'nextra-theme-docs/style.css'
import '../styles/globals.css'
import type { ReactNode } from 'react'
import type { Metadata } from 'next'

export const metadata: Metadata = {
  title: {
    template: '%s – SentriFlow Docs',
    default: 'SentriFlow Docs',
  },
  description: 'A network configuration linter. Check Cisco, Juniper, Aruba, and more against security best practices.',
  keywords: ['network', 'configuration', 'linter', 'lint', 'cisco', 'juniper', 'security', 'hardening', 'audit', 'network config audit tool', 'cisco ios best practices'],
  openGraph: {
    title: 'SentriFlow Documentation',
    description: 'A network configuration linter',
    siteName: 'SentriFlow Docs',
    locale: 'en_US',
    type: 'website',
    images: [
      {
        url: 'https://docs.sentriflow.com.au/og-image.png',
        width: 1200,
        height: 630,
        alt: 'SentriFlow - Network Configuration Linter',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'SentriFlow Documentation',
    description: 'A network configuration linter',
    images: ['https://docs.sentriflow.com.au/og-image.png'],
  },
}

const WWW = 'https://www.sentriflow.com.au'

// Logo component
const Logo = () => (
  <div className="flex items-center gap-2">
    <svg
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className="text-cyan-400"
    >
      <path
        d="M12 2L2 7L12 12L22 7L12 2Z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M2 17L12 22L22 17"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M2 12L12 17L22 12"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
    <span className="font-bold text-lg">SentriFlow</span>
  </div>
)

// Navbar component
const navbar = (
  <Navbar
    logo={<Logo />}
    projectLink="https://github.com/sentriflow/sentriflow"
  >
    <a href={`${WWW}/play/`}>Playground</a>
    <a href={`${WWW}/rules/`}>Rules</a>
    <a href={`${WWW}/`}>sentriflow.com.au</a>
  </Navbar>
)

// Footer component
const footer = (
  <Footer>
    <div className="flex w-full flex-col items-center sm:items-start">
      <p className="text-xs">
        Apache-2.0 {new Date().getFullYear()} © SentriFlow. A network configuration linter.{' '}
        <a href={`${WWW}/`}>sentriflow.com.au</a>
      </p>
      <p className="text-xs mt-2">
        SentriFlow is a linter. It checks configuration settings; it does not assess or certify compliance with any standard.
      </p>
    </div>
  </Footer>
)

// JSON-LD structured data for Organization schema
const jsonLd = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  name: 'SentriFlow',
  url: 'https://www.sentriflow.com.au/',
  logo: 'https://docs.sentriflow.com.au/og-image.png',
  description: 'An open-source network configuration linter.',
  sameAs: [
    'https://github.com/sentriflow/sentriflow',
    `${WWW}/discord`,
  ],
}

export default async function RootLayout({ children }: { children: ReactNode }) {
  const pageMap = await getPageMap()

  return (
    <html lang="en" dir="ltr" suppressHydrationWarning>
      <Head>
        <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
      </Head>
      <body>
        <script
          type="application/ld+json"
          // Safe: static object from source code, not user input
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
        <Layout
          navbar={navbar}
          pageMap={pageMap}
          docsRepositoryBase="https://github.com/sentriflow/sentriflow/tree/main/packages/docs"
          footer={footer}
          editLink="Edit this page on GitHub"
          sidebar={{ defaultMenuCollapseLevel: 1, toggleButton: true }}
          toc={{ float: true, title: 'On This Page', backToTop: true }}
        >
          {children}
        </Layout>
      </body>
    </html>
  )
}
