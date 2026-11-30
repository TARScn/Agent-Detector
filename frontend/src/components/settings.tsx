import type { ReactNode } from "react";
import { Tooltip } from "tdesign-react";
import { ChevronDownIcon, InfoCircleIcon } from "tdesign-icons-react";
import { Tag } from "./ui";

/**
 * Settings-page primitives: label | control | status per row, stacked in one
 * left-aligned column. Row descriptions live in hover tooltips — the page
 * itself carries no prose.
 */
export function SettingLabel({ label, hint }: { label: string; hint?: string }) {
  const content = (
    <span className="setting-label">
      <span>{label}</span>
      {hint ? <InfoCircleIcon size="14px" className="setting-hint" /> : null}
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

export function SettingRow({
  label,
  hint,
  control,
  status,
}: {
  label: string;
  hint?: string;
  control: ReactNode;
  status?: ReactNode;
}) {
  return (
    <div className="setting-row">
      <SettingLabel label={label} hint={hint} />
      <div className="setting-control">{control}</div>
      <div className="setting-status">{status}</div>
    </div>
  );
}

export function SettingNumber({
  value,
  onChange,
  ariaLabel,
  min,
  max,
  step = 1,
  unit,
  dirty = false,
  disabled = false,
}: {
  value: string;
  onChange: (value: string) => void;
  ariaLabel: string;
  min?: number | null;
  max?: number | null;
  step?: number;
  unit?: string;
  dirty?: boolean;
  disabled?: boolean;
}) {
  return (
    <span
      className={`setting-input ${unit ? "has-unit" : ""} ${dirty ? "is-dirty" : ""}`}
    >
      <input
        type="number"
        inputMode="decimal"
        aria-label={ariaLabel}
        min={min ?? undefined}
        max={max ?? undefined}
        step={step}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      />
      {unit ? <span className="setting-unit">{unit}</span> : null}
    </span>
  );
}

export function SettingSelect({
  value,
  onChange,
  options,
  ariaLabel,
  dirty = false,
  disabled = false,
}: {
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
  ariaLabel: string;
  dirty?: boolean;
  disabled?: boolean;
}) {
  return (
    <span className={`setting-input setting-select ${dirty ? "is-dirty" : ""}`}>
      <select
        aria-label={ariaLabel}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      <ChevronDownIcon size="14px" className="setting-chevron" />
    </span>
  );
}

/** Right-hand status cell: what the saved value is compared to its default. */
export function DefaultNote({
  changed,
  text,
}: {
  changed: boolean;
  text: string;
}) {
  return (
    <>
      {changed ? (
        <Tag tone="info" dot={false}>
          已修改
        </Tag>
      ) : null}
      <span className="setting-default">{text}</span>
    </>
  );
}

export function SettingActions({ children }: { children: ReactNode }) {
  return <div className="setting-actions">{children}</div>;
}
