import type { Metadata } from 'next'
import remarkFrontmatter from 'remark-frontmatter'
import remarkGfm from 'remark-gfm'
import remarkMdx from 'remark-mdx'
import remarkParse from 'remark-parse'
import { unified } from 'unified'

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

/** The parts of an mdast node this module reads. */
interface MdNode {
  type: string
  value?: unknown
  children?: MdNode[]
}

// The same syntax Nextra compiles: MDX with front matter and GitHub-flavoured tables.
const parser = unified().use(remarkParse).use(remarkFrontmatter).use(remarkGfm).use(remarkMdx)

/**
 * The text a reader sees in inline content: emphasis, links and code lose
 * their markup, an inline JSX element keeps the text inside it, and MDX
 * expressions, images and footnote marks are dropped. The parser has already
 * decoded entities and character references.
 */
function inlineText(nodes: readonly MdNode[]): string {
  let out = ''
  for (const node of nodes) {
    if (node.type === 'text' || node.type === 'inlineCode') out += typeof node.value === 'string' ? node.value : ''
    else if (node.type === 'break') out += ' '
    else if (['emphasis', 'strong', 'delete', 'link', 'linkReference', 'mdxJsxTextElement'].includes(node.type)) out += inlineText(node.children ?? [])
  }
  return out
}

const MAX_DESCRIPTION = 200

/** At most MAX_DESCRIPTION characters, cut at a word when there is one in the second half. */
function truncate(text: string): string {
  if (text.length <= MAX_DESCRIPTION) return text
  const cut = text.slice(0, MAX_DESCRIPTION - 1)
  const space = cut.lastIndexOf(' ')
  const kept = space >= MAX_DESCRIPTION / 2 ? cut.slice(0, space) : cut
  return `${kept.replace(/[\s,;:.\u2013\u2014-]+$/, '')}…`
}

/**
 * The first prose paragraph of an MDX source, as plain text. Only top-level
 * paragraphs with prose of their own count: front matter, imports and exports, headings, JSX blocks
 * (and the paragraphs inside them), expressions, code, lists, tables, quotes,
 * rules and link definitions are skipped, and so is a paragraph that ends in a
 * colon, which introduces what follows rather than describing the page.
 * Undefined when there is no such paragraph or the source does not parse.
 */
export function firstParagraph(source: string): string | undefined {
  let tree: MdNode
  try {
    tree = parser.parse(source) as MdNode
  } catch {
    return undefined
  }
  for (const node of tree.children ?? []) {
    if (node.type !== 'paragraph') continue
    // A line that holds only JSX or expressions (`<Callout>Note.</Callout>`) is markup, not prose.
    const prose = (node.children ?? []).some((c) => (c.type === 'text' ? typeof c.value === 'string' && c.value.trim() !== '' : !c.type.startsWith('mdx')))
    if (!prose) continue
    const text = inlineText(node.children ?? []).replace(/\s+/g, ' ').trim()
    if (text === '' || text.endsWith(':')) continue
    return truncate(text)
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
  const own = typeof page.description === 'string' ? page.description.replace(/\s+/g, ' ').trim() : ''
  const description = own || firstParagraph(source)
  const canonical = canonicalOf(page.alternates) ?? canonicalFor(mdxPath)
  // A function replacement, so "$&" or "$1" in a title stays literal.
  const shareTitle = TITLE_TEMPLATE.replace('%s', () => page.title)
  return {
    ...page,
    // null rather than the layout's default: a page with no description of its own
    // gets none, and the post-build head check reports it.
    description: description ?? null,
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
