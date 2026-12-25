import type { ExtractionResult, FormattedResult, Formats } from "./index.js";

type Pages = ReadonlyArray<{ html: string; url?: string | null }>;
type Options = { workers?: number; frontmatter?: boolean };
type Results<T> = Promise<Array<{ result: T } | { error: string }>>;

export function extractMany<const F extends Formats>(
  pages: Pages, options: Options & { formats: F },
): Results<FormattedResult<F>>;
export function extractMany(pages: Pages, options?: Options & { formats?: never }): Results<ExtractionResult>;
export function extractMany(pages: Pages, options: Options & { formats?: Formats }): Results<FormattedResult<Formats>>;
