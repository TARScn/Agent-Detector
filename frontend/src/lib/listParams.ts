/** Small helpers for page/page_size list state kept in the URL hash. */

export const PAGE_SIZES = [20, 50, 100] as const;
export const DEFAULT_PAGE_SIZE = 20;

export function readPage(params: URLSearchParams, fallback = 1): number {
  const value = Number(params.get("page") || fallback);
  return Number.isFinite(value) && value >= 1 ? Math.floor(value) : fallback;
}

export function readPageSize(
  params: URLSearchParams,
  fallback = DEFAULT_PAGE_SIZE,
): number {
  const value = Number(params.get("page_size") || fallback);
  return PAGE_SIZES.some((size) => size === value) ? value : fallback;
}

/** Preserve filters while changing the page window. */
export function withListParams(
  params: URLSearchParams,
  page: number,
  pageSize: number,
): URLSearchParams {
  const next = new URLSearchParams(params);
  if (page > 1) next.set("page", String(page));
  else next.delete("page");
  if (pageSize !== DEFAULT_PAGE_SIZE) next.set("page_size", String(pageSize));
  else next.delete("page_size");
  return next;
}

/** Drop the page offset whenever filters change. */
export function withoutPage(params: URLSearchParams): URLSearchParams {
  const next = new URLSearchParams(params);
  next.delete("page");
  return next;
}