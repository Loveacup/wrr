# webxtract

Extract article titles, authors, publication dates and body text from raw HTML. Request Markdown or cleaned HTML to include structured media. Rich extraction is experimental. The parser and model run locally with zero runtime dependencies. Python support is unreleased.

[Try the playground](https://webxtract.taekim.dev) · [Benchmarks](https://github.com/taehnkim/webxtract/blob/v0.0.7/packages/dom-extractor/research/v10/README.md#v007-release-comparison) · [Source](https://github.com/taehnkim/webxtract)

## What's new in v0.0.7

- More complete article text, especially on Chinese pages and pages with long menus.
- Better Markdown for images and captions. Exact matches rose from 207 to 236 on 250 Defuddle fixtures.
- Optional YAML metadata with `{ formats: ['markdown'], frontmatter: true }`.
- Fewer product pages labeled as articles, down from 748 to 466 on a 986-page test.

[Release notes](https://github.com/taehnkim/webxtract/releases/tag/v0.0.7) · [Benchmarks and limitations](https://github.com/taehnkim/webxtract/blob/v0.0.7/packages/dom-extractor/research/v10/README.md#v007-release-comparison)

## Install

```sh
npm install webxtract
```

Use ES modules with Node.js 20+ or a browser bundler that supports the browser export condition, top-level await and `DecompressionStream`.

## Quick start

```js
import { extract } from 'webxtract'

const html = `<article>
  <h1>Why we batched our writes</h1>
  <a rel="author">Tae Kim</a>
  <time datetime="2026-05-04">May 4, 2026</time>
  <p>Our crawler used to write one row per request. Most of its time went into waiting for the database to reply.</p>
  <p>We grouped the rows into batches of <strong>100</strong>. Each worker could now save a hundred articles in a single round trip.</p>
</article>`

const article = await extract(html)
console.log(article.title)       // "Why we batched our writes"
console.log(article.authors)     // ["Tae Kim"]
console.log(article.publishedAt) // "2026-05-04"
console.log(article.bodyText)
```

Pass the HTML string directly. If you know the source URL, use `extract(html, { url })` to resolve relative links and supply metadata hints. Webxtract runs locally without fetching the page or executing its scripts. Input must be nonempty HTML up to 10 MiB.

## Choose your output formats

Pass a nonempty `formats` array to choose which body fields to return. Combine formats in any order. Repeating a format has no effect.

| Requested formats | Body fields | Additional data |
| --- | --- | --- |
| Omitted or `['text']` | `bodyText` | Article metadata and confidence scores |
| `['markdown']` | `markdown` | Metadata and structured media |
| `['html']` | `html` | Metadata and structured media |
| `['text', 'markdown']` | `bodyText`, `markdown` | Metadata and structured media |
| `['text', 'markdown', 'html']` | All three | Metadata and structured media |

All results include `isArticle`, `title`, `authors`, `publishedAt` and confidence scores. Missing authors return `[]`. Missing titles, dates and requested plain text return `null`. Unrequested body fields are absent.

For month-only dates like `January 2012`, `publishedAt` defaults to `2012-01-01` and `publishedAtRaw` keeps the original text.

### Markdown and HTML

Use the same HTML from the quick start.

```js
const post = await extract(html, { formats: ['markdown'] })
console.log(post.markdown)      // Includes **100**
console.log(post.images)        // [] for this example
console.log('html' in post)     // false
console.log('bodyText' in post) // false

const page = await extract(html, { formats: ['text', 'markdown', 'html'] })
console.log(page.bodyText, page.markdown, page.html)
console.log(page.images, page.embeds, page.codeBlocks, page.footnotes)
```

Text alone uses the fast extraction path. A product page can return readable `bodyText` with `isArticle: false`. Check `isArticle` before indexing articles. Requesting Markdown or HTML enables experimental rich extraction, including on documentation, discussions and short pages where `isArticle` may be false. It can select a different region, so the plain text can change when you combine formats. Sanitize untrusted HTML, links and Markdown before rendering.

| Rich fields | What they contain |
| --- | --- |
| `image`, `images`, `embeds` | Lead image URL, images with alt text and embedded media links |
| `codeBlocks`, `equations`, `footnotes`, `charts` | Structured content when present |
| `site`, `domain`, `language`, `description`, `favicon` | Page metadata |
| `schemaOrgData`, `metaTags` | Source metadata |
| `wordCount`, `parseTime`, `extractorType` | Word count, elapsed milliseconds and detected content type |

TypeScript infers the returned fields from literal formats. For shared options, use `const options = { formats: ['markdown'] } as const`. Check field presence for a dynamic list. The optional `webxtract/schema.json` describes individual results.

### YAML frontmatter

The npm library omits YAML frontmatter by default. Set `frontmatter: true` to include it. The playground’s Markdown tab starts with Frontmatter on. Switch it off to copy Markdown without the YAML header.

```js
const note = await extract(html, {
  url: 'https://example.org/blog/batched-writes',
  formats: ['markdown'],
  frontmatter: true,
})
console.log(note.markdown)
```

For the quick start above, the file begins with this header.

```yaml
---
title: "Why we batched our writes"
author: "Tae Kim"
site: "Tae Kim"
published: "2026-05-04"
source: "https://example.org/blog/batched-writes"
domain: "example.org"
word_count: 47
---
```

A blank line separates the header from the original Markdown body. The header includes available values for `title`, `author` (names joined with commas), `site`, `published` (the calendar day from `publishedAt`), `source`, `domain`, `language` and numeric `word_count`. Strings are quoted. Use a shareable HTTP(S) `url` for `source`. Query strings are included. URLs with embedded credentials are omitted.

Both batch APIs accept the option. It only affects `markdown`. If you omit Markdown from `formats`, the flag has no effect. The metadata fields, plain text, cleaned HTML and word count stay the same.

### Upgrading from v0.0.4

`extract(html)` is unchanged. The `mode` option was removed. Replace `mode: 'text'` with `formats: ['text']` or omit it. Replace `mode: 'rich'` with `formats: ['text', 'markdown', 'html']` to keep all previous fields. Both batch APIs accept the same format lists.


## Batch extraction

```js
import { extractMany } from 'webxtract'

const batch = await extractMany([html, '<main>Another page</main>'], { formats: ['markdown'] })
for (const item of batch.results) {
  if (item.status === 'ok') console.log(item.result.markdown)
  else console.error(item.error.code, item.error.message)
}
```

The main batch API preserves order and returns `modelVersion` once per batch. For CPU parallelism in Node, use the separate worker pool with per-page URLs.

```js
import { extractMany as parallel } from 'webxtract/batch'

const rows = await parallel([{ html, url: 'https://example.org/blog/batched-writes' }], { workers: 4, formats: ['text'] })
for (const row of rows) {
  if ('result' in row) console.log(row.result.bodyText)
  else console.error(row.error)
}
```

## Performance

On 826 NewsXLM articles, median extraction took 4.24 ms for text and 6.07 ms for Markdown, including HTML parsing. Timing varies with hardware and input. The Node and browser bundles are 99.1 KB and 99.8 KB respectively at gzip level 9.

[Method and results](https://github.com/taehnkim/webxtract/blob/v0.0.7/packages/dom-extractor/research/v10/README.md#size-and-latency) · [Rich extraction details](https://github.com/taehnkim/webxtract/blob/main/docs/document-mode.md)

## License

MIT. See LICENSE and THIRD_PARTY_LICENSES.txt.
