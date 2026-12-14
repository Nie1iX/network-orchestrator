import { useEffect, useRef, useState } from "react";
import { DotsVerticalIcon } from "../../icons";
import { t } from "../../i18n";
import { popupNativeMenu } from "../../nativeMenu";

export interface OverflowMenuItem {
  label: string;
  onClick: () => void;
  danger?: boolean;
  disabled?: boolean;
}

interface OverflowMenuProps {
  items: OverflowMenuItem[];
  title?: string;
}

export default function OverflowMenu({ items, title }: OverflowMenuProps) {
  const resolvedTitle = title ?? t("common.more");
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div className="overflow-menu" ref={ref}>
      <button
        type="button"
        className="overflow-menu-trigger"
        onClick={async (e) => {
          e.stopPropagation();
          const rect = e.currentTarget.getBoundingClientRect();
          if (await popupNativeMenu(items, rect.left, rect.bottom)) return;
          setOpen((v) => !v);
        }}
        title={resolvedTitle}
        aria-haspopup="menu"
        aria-expanded={open}
      >
        <DotsVerticalIcon size={16} />
      </button>
      {open && (
        <div className="overflow-menu-dropdown" onClick={(e) => e.stopPropagation()}>
          {items.map((item, i) => (
            <button
              key={i}
              type="button"
              className={`overflow-menu-item ${item.danger ? "danger" : ""}`}
              disabled={item.disabled}
              onClick={() => {
                setOpen(false);
                item.onClick();
              }}
            >
              {item.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
