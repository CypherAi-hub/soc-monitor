interface Props {
  title: string;
  hint?: string;
}

export function EmptyState({ title, hint }: Props) {
  return (
    <div className="rounded-lg border border-dashed border-[--color-border] bg-[--color-panel-2] p-10 text-center">
      <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-[--color-border] text-[--color-text-dim]">
        ⌖
      </div>
      <div className="text-sm font-medium text-[--color-text]">{title}</div>
      {hint && <div className="mt-1 text-xs text-[--color-text-dim]">{hint}</div>}
    </div>
  );
}
