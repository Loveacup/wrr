export type OutputFormat = "text" | "markdown" | "html";
export type Formats = readonly OutputFormat[];

export interface ExtractOptions<F extends Formats = Formats> {
  /** Defaults to ["text"]. HTML and Markdown enable rich extraction. */
  formats?: F;
  /** Prepend YAML metadata to requested Markdown only. Defaults to false. */
  frontmatter?: boolean;
  url?: string | null;
}

export interface ExtractionResult {
  modelVersion: string;
  /** Whether the page is an article. Other pages can still contain readable text. */
  isArticle: boolean;
  isArticleConfidence: number;
  title: string | null;
  titleConfidence: number;
  authors: string[];
  authorConfidences: number[];
  bylineConfidence: number;
  authorPresence: number | null;
  publishedAt: string | null;
  publishedAtRaw: string | null;
  publishedAtConfidence: number;
  bodyText: string | null;
  bodyConfidence: number;
  bodyBlockIds: number[];
}

/** Experimental. HTML and Markdown are untrusted page content. */
export interface RichResult extends ExtractionResult {
  /** Cleaned HTML fragment. Embedded players become links. */
  html: string;
  markdown: string;
  author: string;
  published: string;
  site: string;
  domain: string;
  description: string;
  language: string;
  favicon: string;
  wordCount: number;
  /** Elapsed extraction time in milliseconds, excluding bundle loading. */
  parseTime: number;
  extractorType: "discussion" | "email" | "article" | "document";
  schemaOrgData: unknown[];
  metaTags: Array<{ name: string | null; property: string | null; content: string }>;
  image: string | null;
  images: Array<{ src: string; alt: string }>;
  embeds: Array<{ src: string }>;
  equations: Array<{ latex: string; display: boolean }>;
  /** Data labels supplied by the page, including alternate chart panels. */
  charts: Array<{ title: string; axes: string[]; series: string[]; points: string[] }>;
  codeBlocks: Array<{ language: string; code: string }>;
  footnotes: Array<{ number: number; text: string; markdown: string }>;
}

type BodyKey = "bodyText" | "html" | "markdown";
type Metadata = Omit<ExtractionResult, "bodyText">;
type DynamicResult = Metadata & Partial<Omit<RichResult, keyof Metadata>>;

type IsUnion<T, All = T> = T extends unknown ? [All] extends [T] ? false : true : never;
type HasChoice<F extends Formats> = { [K in keyof F]: IsUnion<F[K]> }[number];

/** A literal list narrows the returned fields. A dynamic list needs presence checks. */
export type FormattedResult<F extends Formats> =
  number extends F["length"] ? DynamicResult :
  true extends HasChoice<F> ? DynamicResult :
  F extends readonly "text"[] ? ExtractionResult :
  F extends readonly [OutputFormat, ...OutputFormat[]] ?
    Omit<RichResult, BodyKey> & Pick<RichResult,
      ("text" extends F[number] ? "bodyText" : never) |
      Extract<F[number], "html" | "markdown">
    > : never;

export interface BatchItemResult<T = Omit<ExtractionResult, "modelVersion">> {
  status: "ok";
  result: T;
}

export interface BatchItemError {
  status: "error";
  error: { code: string; message: string };
}

export interface BatchResult<T = Omit<ExtractionResult, "modelVersion">> {
  modelVersion: string;
  results: (BatchItemResult<T> | BatchItemError)[];
}

export class ExtractError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export const modelVersion: string;
export function extract<const F extends Formats>(
  html: string, options: ExtractOptions<F> & { formats: F },
): Promise<FormattedResult<F>>;
export function extract(html: string, options?: ExtractOptions<never>): Promise<ExtractionResult>;
export function extract(html: string, options: ExtractOptions): Promise<DynamicResult>;

export function extractMany<const F extends Formats>(
  htmls: string[], options: ExtractOptions<F> & { formats: F },
): Promise<BatchResult<Omit<FormattedResult<F>, "modelVersion">>>;
export function extractMany(htmls: string[], options?: ExtractOptions<never>): Promise<BatchResult>;
export function extractMany(htmls: string[], options: ExtractOptions): Promise<BatchResult<Omit<DynamicResult, "modelVersion">>>;
