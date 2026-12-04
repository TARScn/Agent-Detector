import { ChevronLeftIcon, ChevronRightIcon } from "tdesign-icons-react";
import { PAGE_SIZES } from "../lib/listParams";

export function ListPager({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  disabled = false,
  pageSizes = PAGE_SIZES,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  disabled?: boolean;
  pageSizes?: readonly number[];
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const current = Math.min(Math.max(page, 1), pages);
  return (
    <div className="pagination">
      <span className="muted">
        第 {current} / {pages} 页 · 共 {total} 条
      </span>
      <div className="pagination-controls">
        <select
          className="pagination-size"
          value={pageSize}
          disabled={disabled}
          onChange={(event) => onPageSizeChange(Number(event.target.value))}
          aria-label="每页条数"
        >
          {pageSizes.map((size) => (
            <option key={size} value={size}>
              {size} 条/页
            </option>
          ))}
        </select>
        <div className="pagination-buttons">
          <button
            type="button"
            className="icon-button"
            disabled={disabled || current <= 1}
            onClick={() => onPageChange(Math.max(1, current - 1))}
            aria-label="上一页"
          >
            <ChevronLeftIcon size="16px" />
          </button>
          <button
            type="button"
            className="icon-button"
            disabled={disabled || current >= pages}
            onClick={() => onPageChange(Math.min(pages, current + 1))}
            aria-label="下一页"
          >
            <ChevronRightIcon size="16px" />
          </button>
        </div>
      </div>
    </div>
  );
}