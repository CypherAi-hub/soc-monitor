import { useMemo, useState } from "react";
import type { FlowRecord, PacketRecord, StreamMessage } from "../../types";
import { Panel } from "../common/Panel";
import { buildStreamTranscript } from "../../lib/flows";
import { classNames, downloadFile, formatTime } from "../../lib/utils";

interface Props {
  flow: FlowRecord;
  packets: PacketRecord[];
}

function endpoint(ip: string, port?: number): string {
  return port !== undefined ? `${ip}:${port}` : ip;
}

function transcriptToText(messages: StreamMessage[]): string {
  const lines: string[] = [];
  for (const m of messages) {
    const arrow =
      m.direction === "client_to_server"
        ? "→"
        : m.direction === "server_to_client"
          ? "←"
          : "·";
    const src = endpoint(m.sourceIp, m.sourcePort);
    const dst = endpoint(m.destinationIp, m.destinationPort);
    const tag = m.direction === "system" ? "[system]" : `[${m.protocol}]`;
    lines.push(`${m.timestamp} ${tag} ${src} ${arrow} ${dst}  ${m.summary}`);
    if (m.payloadPreview) {
      lines.push(`    payload: ${m.payloadPreview}`);
    }
  }
  return lines.join("\n");
}

function MessageRow({ message }: { message: StreamMessage }) {
  const isClient = message.direction === "client_to_server";
  const isServer = message.direction === "server_to_client";
  const isSystem = message.direction === "system";

  const containerAlign = isSystem
    ? "justify-center"
    : isClient
      ? "justify-start"
      : "justify-end";

  const bubbleBase =
    "max-w-[80%] rounded-md border bg-[--color-panel-2] px-3 py-2 text-xs shadow-sm";

  const suspiciousAccent = message.suspicious
    ? isServer
      ? "border-red-500/40 border-r-2 border-r-red-400"
      : "border-red-500/40 border-l-2 border-l-red-400"
    : "border-[--color-border]";

  const arrow = isClient ? "→" : isServer ? "←" : "·";

  return (
    <div className={classNames("flex w-full items-start", containerAlign)}>
      {isSystem ? (
        <div
          className={classNames(
            "max-w-[80%] rounded-md border px-3 py-1.5 text-center text-[11px]",
            message.suspicious
              ? "border-red-500/40 bg-red-500/10 text-red-200"
              : "border-[--color-border] bg-[--color-panel-2] text-[--color-text-dim]",
          )}
          title={message.timestamp}
        >
          <span className="mono mr-2 rounded border border-[--color-border] bg-[--color-panel] px-1.5 py-0.5 text-[9px] uppercase tracking-wider">
            system
          </span>
          <span className="mono">{message.summary}</span>
        </div>
      ) : (
        <div className={classNames(bubbleBase, suspiciousAccent)} title={message.timestamp}>
          <div className="mono mb-1 flex items-center justify-between gap-3 text-[10px] text-[--color-text-dim]">
            <span>
              <span className="text-[--color-text]">{arrow}</span>{" "}
              {endpoint(message.sourceIp, message.sourcePort)}{" "}
              <span className="text-[--color-muted]">{arrow}</span>{" "}
              {endpoint(message.destinationIp, message.destinationPort)}
            </span>
            <span>
              <span className="rounded border border-[--color-border] bg-[--color-panel] px-1.5 py-0.5 text-[9px] uppercase tracking-wider">
                {message.protocol}
              </span>{" "}
              <span className="tabular-nums">{formatTime(message.timestamp)}</span>
            </span>
          </div>
          <div className="mono whitespace-pre-wrap break-words text-[--color-text]">
            {message.summary}
          </div>
          {message.payloadPreview && (
            <div className="mono mt-1 whitespace-pre-wrap break-words rounded border border-[--color-border] bg-[--color-panel] px-2 py-1 text-[10px] text-[--color-text-dim]">
              {message.payloadPreview}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function FollowStream({ flow, packets }: Props) {
  const messages = useMemo(() => buildStreamTranscript(flow, packets), [flow, packets]);
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    const text = transcriptToText(messages);
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(text).then(
        () => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        },
        () => {
          setCopied(false);
        },
      );
    }
  };

  const handleDownload = () => {
    const text = transcriptToText(messages);
    downloadFile(`flow-${flow.id}.txt`, text, "text/plain");
  };

  return (
    <Panel
      title="Follow Stream"
      subtitle={`${messages.length} message${messages.length === 1 ? "" : "s"} · Sanitized payload preview — not from live capture`}
      actions={
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopy}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            {copied ? "Copied" : "Copy transcript"}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Download .txt
          </button>
        </div>
      }
    >
      {messages.length === 0 ? (
        <div className="rounded-md border border-dashed border-[--color-border] bg-[--color-panel-2] p-6 text-center text-xs text-[--color-text-dim]">
          No transcript available for this flow.
        </div>
      ) : (
        <div className="flex max-h-[28rem] flex-col gap-2 overflow-y-auto pr-1">
          {messages.map((m) => (
            <MessageRow key={m.id} message={m} />
          ))}
        </div>
      )}
    </Panel>
  );
}
