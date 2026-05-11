import type { MitreTechnique } from "../../lib/mitre";
import { classNames } from "../../lib/utils";

interface Props {
  technique: MitreTechnique;
  compact?: boolean;
  className?: string;
}

export function MitreBadge({ technique, compact = false, className }: Props) {
  const ariaLabel = `MITRE ATT&CK ${technique.id} ${technique.name}`;
  const titleText = `${technique.id} — ${technique.name} (${technique.tactic})`;

  return (
    <a
      href={technique.url}
      target="_blank"
      rel="noreferrer noopener"
      aria-label={ariaLabel}
      title={titleText}
      className={classNames(
        "inline-flex items-center gap-1.5 rounded border border-[--color-accent]/40 bg-[--color-panel-2] px-2 py-0.5 text-xs text-[--color-text] transition-colors hover:border-[--color-accent] hover:bg-[--color-accent]/10 focus:outline-none focus:ring-1 focus:ring-[--color-accent]",
        className
      )}
    >
      <span className="mono font-semibold text-[--color-accent]">{technique.id}</span>
      {!compact && (
        <span className="text-[--color-text-dim]">{technique.name}</span>
      )}
    </a>
  );
}
