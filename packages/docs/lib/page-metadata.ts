import type { Metadata } from 'next'

/**
 * Per-page head metadata for the docs: a self-referencing canonical URL and
 * social tags taken from the page's own title and description, so a shared
 * link shows what the page is about. The site name is only ever a suffix.
 */

export const DOCS_ORIGIN = 'https://docs.sentriflow.com.au'
export const SITE_NAME = 'SentriFlow Docs'
export const TITLE_TEMPLATE = `%s – ${SITE_NAME}`

export const OG_IMAGE = {
  url: `${DOCS_ORIGIN}/og-image.png`,
  width: 1200,
  height: 630,
  alt: 'SentriFlow - Network Configuration Linter',
}

/** The page's absolute URL in the deployed form (`trailingSlash: true`): "/" or "/a/b/". */
export function canonicalFor(mdxPath: readonly string[] | undefined): string {
  const segments = (mdxPath ?? []).filter((s) => s.length > 0)
  return segments.length === 0 ? `${DOCS_ORIGIN}/` : `${DOCS_ORIGIN}/${segments.join('/')}/`
}

/** Markdown inline syntax reduced to its text: links, emphasis, code spans and tags. */
function plainText(markdown: string): string {
  return markdown
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/\*\*(.+?)\*\*/g, '$1')
    .replace(/(?<!\w)__(.+?)__(?!\w)/g, '$1')
    .replace(/\*(.+?)\*/g, '$1')
    .replace(/(?<!\w)_(.+?)_(?!\w)/g, '$1')
    .replace(/\s+/g, ' ')
    .trim()
}

const MAX_DESCRIPTION = 200

/**
 * The first prose paragraph of an MDX source, as plain text: front matter,
 * imports and exports, headings, JSX blocks, code fences, lists, tables and
 * quotes are skipped. Undefined when the page has no such paragraph.
 */
export function firstParagraph(source: string): string | undefined {
  const body = source.replace(/\r\n/g, '\n').replace(/^---\n[\s\S]*?\n---\n/, '')
  let fenced = false
  for (const block of body.split(/\n\s*\n/)) {
    const text = block.trim()
    const fences = (text.match(/^\s*(```|~~~)/gm) ?? []).length
    if (fenced) {
      if (fences % 2 === 1) fenced = false
      continue
    }
    if (fences % 2 === 1) {
      fenced = true
      continue
    }
    if (text === '' || fences > 0 || /^(import|export)\s/.test(text) || /^[#<{|>]/.test(text) || /^([-*+]|\d+\.)\s/.test(text)) {
      continue
    }
    const plain = plainText(text)
    if (plain === '') continue
    if (plain.length <= MAX_DESCRIPTION) return plain
    const cut = plain.slice(0, MAX_DESCRIPTION - 1)
    return `${cut.slice(0, Math.max(cut.lastIndexOf(' '), 1))}…`
  }
  return undefined
}

/** The page fields this module reads; Nextra's page metadata has these and more. */
export interface PageInput extends Omit<Metadata, 'title'> {
  title: string
}

function canonicalOf(alternates: Metadata['alternates']): string | undefined {
  const value = alternates?.canonical
  if (typeof value === 'string') return value
  if (value instanceof URL) return value.href
  return value?.url instanceof URL ? value.url.href : value?.url
}

/**
 * The metadata a docs page returns from `generateMetadata`. The canonical is
 * the page's own URL unless the page sets one itself (the noindex stub of a
 * page that moved to www does). The description is the page's front matter
 * description or, without one, the first paragraph of its source.
 */
export function pageMetadata(mdxPath: readonly string[] | undefined, page: PageInput, source = ''): Metadata {
  const description = (typeof page.description === 'string' && page.description.trim()) || firstParagraph(source)
  const canonical = canonicalOf(page.alternates) ?? canonicalFor(mdxPath)
  const shareTitle = TITLE_TEMPLATE.replace('%s', page.title)
  return {
    ...page,
    ...(description ? { description } : {}),
    alternates: { ...page.alternates, canonical },
    openGraph: {
      type: 'website',
      siteName: SITE_NAME,
      locale: 'en_US',
      url: canonical,
      title: shareTitle,
      ...(description ? { description } : {}),
      images: [OG_IMAGE],
    },
    twitter: {
      card: 'summary_large_image',
      title: shareTitle,
      ...(description ? { description } : {}),
      images: [OG_IMAGE.url],
    },
  }
}
