import type { ReactNode } from "react";
import { classNames } from "../../lib/utils";

interface Props {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}

export function Panel({ title, subtitle, actions, children, className, bodyClassName }: Props) {
  return (
    <section className={classNames("rounded-lg border border-[--color-border] bg-[--color-panel]", className)}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-4 border-b border-[--color-border] px-4 py-3">
          <div>
            {title && <h2 className="text-sm font-semibold tracking-wide text-[--color-text]">{title}</h2>}
            {subtitle && <p className="text-xs text-[--color-text-dim]">{subtitle}</p>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={classNames("p-4", bodyClassName)}>{children}</div>
    </section>
  );
}
