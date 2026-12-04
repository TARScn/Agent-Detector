import { useState, type ReactNode } from "react";

/** Table rows limited to the first N, expandable in place. */
export function ShowMoreBody<T>({
  items,
  initial,
  colSpan,
  render,
}: {
  items: T[];
  initial: number;
  colSpan: number;
  render: (item: T, index: number) => ReactNode;
}) {
  const [expanded, setExpanded] = useState(false);
  const visible = expanded ? items : items.slice(0, initial);
  const hiddenCount = Math.max(0, items.length - initial);
  if (!items.length) return null;
  return (
    <>
      {visible.map((item, index) => render(item, index))}
      {hiddenCount > 0 ? (
        <tr className="show-more-row">
          <td colSpan={colSpan}>
            <button
              type="button"
              className="link-button"
              onClick={() => setExpanded((value) => !value)}
            >
              {expanded ? "收起" : `展开其余 ${hiddenCount} 条`}
            </button>
          </td>
        </tr>
      ) : null}
    </>
  );
}

/** Chip lists limited to the first N, expandable in place. */
export function ShowMoreChips<T>({
  items,
  initial,
  render,
}: {
  items: T[];
  initial: number;
  render: (item: T, index: number) => ReactNode;
}) {
  const [expanded, setExpanded] = useState(false);
  const visible = expanded ? items : items.slice(0, initial);
  const hiddenCount = Math.max(0, items.length - initial);
  if (!items.length) return null;
  return (
    <div className="chips">
      {visible.map((item, index) => render(item, index))}
      {hiddenCount > 0 ? (
        <button
          type="button"
          className="link-button show-more-button"
          onClick={() => setExpanded((value) => !value)}
        >
          {expanded ? "收起" : `展开其余 ${hiddenCount} 条`}
        </button>
      ) : null}
    </div>
  );
}