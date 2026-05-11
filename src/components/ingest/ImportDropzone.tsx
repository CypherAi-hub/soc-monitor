import { useRef } from "react";
import type { ChangeEvent, DragEvent } from "react";
import { classNames } from "../../lib/utils";

interface Props {
  value: string;
  onChange: (text: string) => void;
  onFile: (file: File) => void;
  placeholder?: string;
  dragActive: boolean;
  onDragStateChange: (active: boolean) => void;
}

export function ImportDropzone({
  value,
  onChange,
  onFile,
  placeholder,
  dragActive,
  onDragStateChange,
}: Props) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!dragActive) onDragStateChange(true);
  };

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    onDragStateChange(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    onDragStateChange(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) onFile(file);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) onFile(file);
    // Reset the input so picking the same file again re-fires onChange.
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const triggerFilePicker = () => {
    fileInputRef.current?.click();
  };

  return (
    <div
      onDragOver={handleDragOver}
      onDragEnter={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className={classNames(
        "rounded-lg border-2 border-dashed transition-colors",
        dragActive
          ? "border-[--color-accent] bg-[--color-panel-2]"
          : "border-[--color-border] bg-[--color-panel-2]"
      )}
    >
      <div className="flex flex-col gap-3 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-[--color-text-dim]">
            Paste data below, drop a file onto this area, or pick a file. Max 5 MB,
            everything is parsed locally in your browser.
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={triggerFilePicker}
              className="rounded-md border border-[--color-border] bg-[--color-panel] px-3 py-1.5 text-xs font-medium text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              Choose file
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.log,.tsv,.eve,.ndjson,.txt,application/json,text/plain"
              onChange={handleFileChange}
              className="hidden"
              aria-label="Choose import file"
            />
          </div>
        </div>
        <textarea
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          rows={14}
          spellCheck={false}
          className={classNames(
            "mono w-full resize-y rounded-md border bg-[--color-bg] p-3 text-xs leading-relaxed text-[--color-text] outline-none focus:border-[--color-accent]",
            dragActive ? "border-[--color-accent]" : "border-[--color-border]"
          )}
        />
      </div>
    </div>
  );
}
