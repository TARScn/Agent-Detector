import type { ReactNode } from "react";
import { Loading, Tooltip } from "tdesign-react";
import { ErrorCircleIcon, InfoCircleIcon } from "tdesign-icons-react";

/** Label with the same hover treatment used by the settings page. */
export function HintLabel({ label, hint }: { label: ReactNode; hint?: string }) {
  const content = (
    <span className="hint-label">
      <span className="hint-label-text">{label}</span>
    </span>
  );
  if (!hint) return content;
  return (
    <Tooltip
      content={hint}
      placement="top-left"
      showArrow={false}
      delay={[300, 0]}
    >
      {content}
    </Tooltip>
  );
}

export type Tone =
  | "success"
  | "info"
  | "warning"
  | "danger"
  | "critical"
  | "neutral";

export function Tag({
  tone = "neutral",
  children,
  dot = true,
  title,
}: {
  tone?: Tone | string;
  children: ReactNode;
  dot?: boolean;
  title?: string;
}) {
  return (
    <span className={`tag tag-${tone}`} title={title}>
      {dot ? <span className="tag-dot" /> : null}
      <span>{children}</span>
    </span>
  );
}

export interface TabItem {
  id: string;
  label: string;
  count?: number;
}

export function Tabs({
  items,
  value,
  onChange,
}: {
  items: TabItem[];
  value: string;
  onChange: (id: string) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {items.map((item) => (
        <button
          type="button"
          role="tab"
          aria-selected={value === item.id}
          className={`tab ${value === item.id ? "active" : ""}`}
          key={item.id}
          onClick={() => onChange(item.id)}
        >
          {item.label}
          {item.count != null ? <span className="tab-count">{item.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function PageHeader({
  title,
  actions,
  eyebrow,
}: {
  title: string;
  actions?: ReactNode;
  eyebrow?: string;
}) {
  return (
    <header className="page-head">
      <div>
        {eyebrow ? <div className="eyebrow">{eyebrow}</div> : null}
        <h1>{title}</h1>
      </div>
      {actions ? <div className="page-actions">{actions}</div> : null}
    </header>
  );
}

export function KpiCard({
  icon,
  label,
  value,
  meta,
  tone = "brand",
  onClick,
}: {
  icon: ReactNode;
  label: string;
  value: ReactNode;
  meta?: ReactNode;
  tone?: "brand" | "success" | "warning" | "danger";
  onClick?: () => void;
}) {
  return (
    <button
      type="button"
      className={`kpi-card kpi-${tone} ${onClick ? "kpi-clickable" : ""}`}
      onClick={onClick}
    >
      <span className="kpi-icon">{icon}</span>
      <span className="kpi-body">
        <span className="kpi-label">{label}</span>
        <span className="kpi-value">{value}</span>
        {meta ? <span className="kpi-meta">{meta}</span> : null}
      </span>
    </button>
  );
}

export function SectionCard({
  title,
  hint,
  subtitle,
  extra,
  children,
  className = "",
  flush = false,
}: {
  title?: ReactNode;
  hint?: string;
  subtitle?: ReactNode;
  extra?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
}) {
  return (
    <section className={`card ${flush ? "card-flush" : ""} ${className}`}>
      {title ? (
        <div className="card-head">
          <div>
            <h2>
              {hint ? (
                <Tooltip
                  content={hint}
                  placement="top-left"
                  showArrow={false}
                  delay={[300, 0]}
                >
                  <span className="card-title-with-hint">{title}</span>
                </Tooltip>
              ) : (
                title
              )}
            </h2>
            {subtitle ? <div className="card-subtitle">{subtitle}</div> : null}
          </div>
          {extra ? <div className="card-extra">{extra}</div> : null}
        </div>
      ) : null}
      <div className={flush ? "card-body card-body-flush" : "card-body"}>
        {children}
      </div>
    </section>
  );
}

export function EmptyState({
  title,
  icon,
  action,
}: {
  title: string;
  icon?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="state-block">
      <div className="state-icon">{icon || <InfoCircleIcon size="28px" />}</div>
      <h3>{title}</h3>
      {action}
    </div>
  );
}

export function ErrorState({
  title = "读取失败",
  message,
  onRetry,
}: {
  title?: string;
  message?: string;
  onRetry?: () => void;
}) {
  return (
    <div className="state-block state-error">
      <div className="state-icon">
        <ErrorCircleIcon size="28px" />
      </div>
      <h3>{title}</h3>
      {message ? <p>{message}</p> : null}
      {onRetry ? (
        <button type="button" className="btn btn-secondary" onClick={onRetry}>
          重试
        </button>
      ) : null}
    </div>
  );
}

export function LoadingBlock({ label = "读取中…" }: { label?: string }) {
  return (
    <div className="state-block">
      <Loading size="24px" />
      <p>{label}</p>
    </div>
  );
}

export function KeyValue({
  items,
  columns = 2,
}: {
  items: Array<{ label: string; value: ReactNode }>;
  columns?: 1 | 2 | 3;
}) {
  return (
    <div className={`kv-grid kv-${columns}`}>
      {items.map((item) => (
        <div className="kv-item" key={item.label}>
          <span className="kv-label">{item.label}</span>
          <span className="kv-value">{item.value}</span>
        </div>
      ))}
    </div>
  );
}