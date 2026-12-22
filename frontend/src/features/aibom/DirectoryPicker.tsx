import { useEffect, useState } from "react";
import { fetchAibomDirectory } from "./api";
import type { FsListing } from "./types";

interface DirectoryPickerProps {
  open: boolean;
  initialPath: string;
  onClose: () => void;
  onSelect: (path: string) => void;
}

function FolderIcon() {
  return (
    <svg
      className="aibom-picker-icon"
      viewBox="0 0 16 16"
      width="15"
      height="15"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.3"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M1.8 4.2h4l1.3 1.4h7.1v6.7H1.8V4.2Z" />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      width="14"
      height="14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d="M4 4l8 8M12 4l-8 8" />
    </svg>
  );
}

export function DirectoryPicker({ open, initialPath, onClose, onSelect }: DirectoryPickerProps) {
  const [listing, setListing] = useState<FsListing | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    let cancelled = false;
    setError(null);
    setLoading(true);
    const load = async () => {
      try {
        const data = await fetchAibomDirectory(initialPath || undefined);
        if (!cancelled) {
          setListing(data);
        }
      } catch {
        try {
          const fallback = await fetchAibomDirectory();
          if (!cancelled) {
            setListing(fallback);
          }
        } catch (fallbackError) {
          if (!cancelled) {
            setError(fallbackError instanceof Error ? fallbackError.message : String(fallbackError));
          }
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [open, initialPath]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  const navigate = async (path?: string) => {
    setLoading(true);
    setError(null);
    try {
      setListing(await fetchAibomDirectory(path));
    } catch (navigateError) {
      setError(navigateError instanceof Error ? navigateError.message : String(navigateError));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="aibom-modal-backdrop" onClick={onClose}>
      <div
        className="aibom-picker-modal"
        role="dialog"
        aria-modal="true"
        aria-label="选择工作目录"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="aibom-picker-head">
          <div className="aibom-picker-heading">
            <div className="aibom-picker-title">选择工作目录</div>
            <div className="aibom-picker-path" title={listing?.path ?? initialPath}>
              {listing?.path ?? initialPath ?? "加载中…"}
            </div>
          </div>
          <button type="button" className="icon-button" onClick={onClose} aria-label="关闭">
            <CloseIcon />
          </button>
        </div>
        <div className="aibom-picker-actions">
          <button
            type="button"
            className="btn btn-secondary aibom-picker-action-button"
            disabled={!listing?.parent || loading}
            onClick={() => listing?.parent && void navigate(listing.parent)}
          >
            上一级
          </button>
          {listing?.roots && listing.roots.length > 0 ? (
            <div className="aibom-drive-chips">
              {listing.roots.map((root) => (
                <button
                  key={root}
                  type="button"
                  className="aibom-chip-button"
                  onClick={() => void navigate(root)}
                  disabled={loading}
                >
                  {root}
                </button>
              ))}
            </div>
          ) : null}
          <button
            type="button"
            className="btn btn-primary aibom-picker-action-button aibom-picker-select-button"
            disabled={!listing?.path || loading}
            onClick={() => listing && onSelect(listing.path)}
          >
            选择当前目录
          </button>
        </div>
        {error ? <div className="aibom-picker-error">{error}</div> : null}
        <div className="aibom-picker-list">
          {loading && !listing ? <div className="aibom-picker-empty">加载中…</div> : null}
          {!loading && listing && listing.directories.length === 0 ? (
            <div className="aibom-picker-empty">没有可选的子目录</div>
          ) : null}
          {listing?.directories.map((item) => (
            <button
              key={item.path}
              type="button"
              className="aibom-picker-item"
              onClick={() => void navigate(item.path)}
              disabled={loading}
            >
              <FolderIcon />
              <span className="aibom-folder-name">{item.name}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
