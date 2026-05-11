// Wireshark-style display filter language for PacketRecord[].
//
// IMPORTANT: This module performs zero dynamic code execution. Filters are
// parsed by a small hand-written tokenizer + recursive descent parser and
// evaluated against a static field dispatch table. No JS string evaluation,
// no dynamic Function construction, and no RegExp built from user input.
//
// Grammar (informal):
//   expr     := orExpr
//   orExpr   := andExpr ( "or" andExpr )*
//   andExpr  := primary ( "and" primary )*
//   primary  := "(" expr ")" | comparison
//   comparison := fieldName operator value
//   value    := quotedString | bareWord | number | boolean
//
// `and` binds tighter than `or` (Wireshark semantics).

import type { PacketRecord, PacketProtocol, TcpFlags, PacketDirection } from "../types";

// ─── AST ─────────────────────────────────────────────────────────────────────

export type PacketFilterOperator = "==" | "!=" | ">" | ">=" | "<" | "<=" | "contains";

export interface PacketComparisonNode {
  kind: "comparison";
  field: string;
  operator: PacketFilterOperator;
  value: string | number | boolean;
}

export interface PacketLogicalNode {
  kind: "logical";
  operator: "and" | "or";
  left: PacketFilterNode;
  right: PacketFilterNode;
}

export type PacketFilterNode = PacketComparisonNode | PacketLogicalNode;

export interface PacketFilterParseResult {
  ast: PacketFilterNode | null;
  error?: string;
  normalized?: string;
}

export type PacketFilterResult = {
  packets: PacketRecord[];
  error?: string;
  normalizedFilter?: string;
};

// ─── Field registry ──────────────────────────────────────────────────────────

type FieldKind = "string" | "number" | "boolean" | "contains-string";

interface FieldSpec {
  kind: FieldKind;
  // Returns the comparable value(s) — for "addr" fields we return an array of
  // candidates and equality / contains is satisfied if any candidate matches.
  resolve: (p: PacketRecord) => string | number | boolean | Array<string | number>;
  // For boolean fields with no meaningful comparison other than equality.
  // Default operators allowed are defined in OPERATOR_BY_KIND.
}

const OPERATOR_BY_KIND: Record<FieldKind, Set<PacketFilterOperator>> = {
  string: new Set<PacketFilterOperator>(["==", "!=", "contains"]),
  "contains-string": new Set<PacketFilterOperator>(["==", "!=", "contains"]),
  number: new Set<PacketFilterOperator>(["==", "!=", ">", ">=", "<", "<="]),
  boolean: new Set<PacketFilterOperator>(["==", "!="]),
};

function getDnsQryName(p: PacketRecord): string {
  const layer = p.layers.find((l) => l.name === "Domain Name System");
  if (layer) {
    const f = layer.fields.find(
      (fld) => fld.key === "qry.name" || /query name/i.test(fld.label),
    );
    if (f) return String(f.value);
  }
  return p.info ?? "";
}

function getHttpHost(p: PacketRecord): string {
  const layer = p.layers.find(
    (l) => l.name === "Hypertext Transfer Protocol" || l.name === "HTTP" || /http/i.test(l.name),
  );
  if (layer) {
    const f = layer.fields.find(
      (fld) => fld.key === "host" || fld.key === "http.host" || /^host$/i.test(fld.label),
    );
    if (f) return String(f.value);
  }
  return p.info ?? "";
}

function tcpFlag(p: PacketRecord, flag: keyof TcpFlags): boolean {
  return Boolean(p.tcpFlags?.[flag]);
}

const FIELDS: Record<string, FieldSpec> = {
  "ip.src": { kind: "string", resolve: (p) => p.sourceIp },
  "ip.dst": { kind: "string", resolve: (p) => p.destinationIp },
  "ip.addr": { kind: "string", resolve: (p) => [p.sourceIp, p.destinationIp] },
  "tcp.port": {
    kind: "number",
    resolve: (p) => [p.sourcePort ?? -1, p.destinationPort ?? -1],
  },
  "udp.port": {
    kind: "number",
    resolve: (p) => [p.sourcePort ?? -1, p.destinationPort ?? -1],
  },
  port: {
    kind: "number",
    resolve: (p) => [p.sourcePort ?? -1, p.destinationPort ?? -1],
  },
  protocol: { kind: "string", resolve: (p) => p.protocol },
  risk: { kind: "number", resolve: (p) => p.riskScore },
  length: { kind: "number", resolve: (p) => p.length },
  alert: { kind: "boolean", resolve: (p) => p.relatedAlertIds.length > 0 },
  tag: { kind: "contains-string", resolve: (p) => p.tags.join(" ") },
  payload: {
    kind: "contains-string",
    resolve: (p) => `${p.payloadPreview ?? ""} ${p.asciiPreview ?? ""}`,
  },
  "dns.qry.name": { kind: "contains-string", resolve: (p) => getDnsQryName(p) },
  "http.host": { kind: "contains-string", resolve: (p) => getHttpHost(p) },
  "tcp.flags.syn": { kind: "boolean", resolve: (p) => tcpFlag(p, "syn") },
  "tcp.flags.ack": { kind: "boolean", resolve: (p) => tcpFlag(p, "ack") },
  "tcp.flags.fin": { kind: "boolean", resolve: (p) => tcpFlag(p, "fin") },
  "tcp.flags.rst": { kind: "boolean", resolve: (p) => tcpFlag(p, "rst") },
  "tcp.flags.psh": { kind: "boolean", resolve: (p) => tcpFlag(p, "psh") },
  "tcp.flags.urg": { kind: "boolean", resolve: (p) => tcpFlag(p, "urg") },
  direction: { kind: "string", resolve: (p) => p.direction },
  "flow.id": { kind: "string", resolve: (p) => p.flowId },
};

// ─── Tokenizer ───────────────────────────────────────────────────────────────

type TokenType =
  | "word"
  | "string"
  | "operator"
  | "and"
  | "or"
  | "lparen"
  | "rparen"
  | "eof";

interface Token {
  type: TokenType;
  value: string;
  position: number;
}

const OPERATOR_TOKENS = ["==", "!=", ">=", "<=", ">", "<"];

function tokenize(input: string): { tokens: Token[]; error?: string } {
  const tokens: Token[] = [];
  let i = 0;
  const len = input.length;
  while (i < len) {
    const ch = input[i];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i++;
      continue;
    }
    if (ch === "(") {
      tokens.push({ type: "lparen", value: "(", position: i });
      i++;
      continue;
    }
    if (ch === ")") {
      tokens.push({ type: "rparen", value: ")", position: i });
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i;
      i++;
      let buf = "";
      while (i < len && input[i] !== quote) {
        buf += input[i];
        i++;
      }
      if (i >= len) {
        return { tokens, error: `Unterminated string starting at position ${start}` };
      }
      i++; // consume closing quote
      tokens.push({ type: "string", value: buf, position: start });
      continue;
    }
    // Try multi-char operators first
    let matched = false;
    for (const op of OPERATOR_TOKENS) {
      if (input.startsWith(op, i)) {
        tokens.push({ type: "operator", value: op, position: i });
        i += op.length;
        matched = true;
        break;
      }
    }
    if (matched) continue;
    // Bare word — alphanumerics, dot, underscore, dash, slash, colon
    if (/[A-Za-z0-9_./:-]/.test(ch)) {
      const start = i;
      let buf = "";
      while (i < len && /[A-Za-z0-9_./:-]/.test(input[i])) {
        buf += input[i];
        i++;
      }
      const lower = buf.toLowerCase();
      if (lower === "and") {
        tokens.push({ type: "and", value: "and", position: start });
      } else if (lower === "or") {
        tokens.push({ type: "or", value: "or", position: start });
      } else if (lower === "contains") {
        tokens.push({ type: "operator", value: "contains", position: start });
      } else {
        tokens.push({ type: "word", value: buf, position: start });
      }
      continue;
    }
    return { tokens, error: `Unexpected character '${ch}' at position ${i}` };
  }
  tokens.push({ type: "eof", value: "", position: input.length });
  return { tokens };
}

// ─── Parser ──────────────────────────────────────────────────────────────────

interface ParserState {
  tokens: Token[];
  pos: number;
}

function peek(state: ParserState): Token {
  return state.tokens[state.pos];
}

function consume(state: ParserState): Token {
  const t = state.tokens[state.pos];
  state.pos++;
  return t;
}

function parseExpr(state: ParserState): { node?: PacketFilterNode; error?: string } {
  return parseOr(state);
}

function parseOr(state: ParserState): { node?: PacketFilterNode; error?: string } {
  const left = parseAnd(state);
  if (left.error || !left.node) return left;
  let node: PacketFilterNode = left.node;
  while (peek(state).type === "or") {
    consume(state);
    const right = parseAnd(state);
    if (right.error || !right.node) {
      return { error: right.error ?? "Expected expression after 'or'" };
    }
    node = { kind: "logical", operator: "or", left: node, right: right.node };
  }
  return { node };
}

function parseAnd(state: ParserState): { node?: PacketFilterNode; error?: string } {
  const left = parsePrimary(state);
  if (left.error || !left.node) return left;
  let node: PacketFilterNode = left.node;
  while (peek(state).type === "and") {
    consume(state);
    const right = parsePrimary(state);
    if (right.error || !right.node) {
      return { error: right.error ?? "Expected expression after 'and'" };
    }
    node = { kind: "logical", operator: "and", left: node, right: right.node };
  }
  return { node };
}

function parsePrimary(state: ParserState): { node?: PacketFilterNode; error?: string } {
  const tok = peek(state);
  if (tok.type === "lparen") {
    consume(state);
    const inner = parseExpr(state);
    if (inner.error || !inner.node) return inner;
    const close = peek(state);
    if (close.type !== "rparen") {
      return { error: `Expected ')' near position ${close.position}` };
    }
    consume(state);
    return { node: inner.node };
  }
  return parseComparison(state);
}

function parseComparison(state: ParserState): { node?: PacketFilterNode; error?: string } {
  const fieldTok = peek(state);
  if (fieldTok.type !== "word") {
    return {
      error: `Expected field name near position ${fieldTok.position}, got '${fieldTok.value || fieldTok.type}'`,
    };
  }
  consume(state);
  const field = fieldTok.value;
  const spec = FIELDS[field];
  if (!spec) {
    return { error: `Unknown filter field: ${field}` };
  }
  const opTok = peek(state);
  if (opTok.type !== "operator") {
    return {
      error: `Expected operator after field '${field}' near position ${opTok.position}`,
    };
  }
  const op = opTok.value as PacketFilterOperator;
  if (!OPERATOR_BY_KIND[spec.kind].has(op)) {
    return {
      error: `Unexpected operator '${op}' near field '${field}'`,
    };
  }
  consume(state);
  const valTok = peek(state);
  if (valTok.type !== "word" && valTok.type !== "string") {
    return {
      error: `Expected value after operator '${op}' near position ${valTok.position}`,
    };
  }
  consume(state);
  const rawVal = valTok.value;
  // Coerce based on field kind
  let value: string | number | boolean;
  if (spec.kind === "number") {
    const n = Number(rawVal);
    if (!Number.isFinite(n)) {
      return { error: `${field} expects a number` };
    }
    value = n;
  } else if (spec.kind === "boolean") {
    const lower = rawVal.toLowerCase();
    if (lower === "true" || lower === "1") value = true;
    else if (lower === "false" || lower === "0") value = false;
    else return { error: `${field} expects true or false` };
  } else {
    value = rawVal;
  }
  return {
    node: { kind: "comparison", field, operator: op, value },
  };
}

// ─── Public parse / validate ─────────────────────────────────────────────────

export function parsePacketFilter(input: string): PacketFilterParseResult {
  const trimmed = (input ?? "").trim();
  if (trimmed.length === 0) {
    return { ast: null, normalized: "" };
  }
  const { tokens, error: tokErr } = tokenize(trimmed);
  if (tokErr) {
    return { ast: null, error: tokErr };
  }
  const state: ParserState = { tokens, pos: 0 };
  const parsed = parseExpr(state);
  if (parsed.error || !parsed.node) {
    return { ast: null, error: parsed.error ?? "Could not parse filter" };
  }
  if (peek(state).type !== "eof") {
    const tok = peek(state);
    return {
      ast: null,
      error: `Unexpected token '${tok.value}' at position ${tok.position}`,
    };
  }
  return { ast: parsed.node, normalized: normalizeAst(parsed.node) };
}

export function validatePacketFilter(input: string): { ok: boolean; error?: string } {
  const result = parsePacketFilter(input);
  if (result.error) return { ok: false, error: result.error };
  return { ok: true };
}

function normalizeAst(node: PacketFilterNode): string {
  if (node.kind === "comparison") {
    const v = typeof node.value === "string" ? `"${node.value}"` : String(node.value);
    return `${node.field} ${node.operator} ${v}`;
  }
  return `(${normalizeAst(node.left)} ${node.operator} ${normalizeAst(node.right)})`;
}

// ─── Evaluator ───────────────────────────────────────────────────────────────

function compareNumber(a: number, op: PacketFilterOperator, b: number): boolean {
  switch (op) {
    case "==":
      return a === b;
    case "!=":
      return a !== b;
    case ">":
      return a > b;
    case ">=":
      return a >= b;
    case "<":
      return a < b;
    case "<=":
      return a <= b;
    default:
      return false;
  }
}

function compareString(a: string, op: PacketFilterOperator, b: string): boolean {
  const al = a.toLowerCase();
  const bl = b.toLowerCase();
  switch (op) {
    case "==":
      return al === bl;
    case "!=":
      return al !== bl;
    case "contains":
      return al.includes(bl);
    default:
      return false;
  }
}

function compareBool(a: boolean, op: PacketFilterOperator, b: boolean): boolean {
  switch (op) {
    case "==":
      return a === b;
    case "!=":
      return a !== b;
    default:
      return false;
  }
}

export function evaluatePacketFilter(packet: PacketRecord, ast: PacketFilterNode): boolean {
  if (ast.kind === "logical") {
    if (ast.operator === "and") {
      return evaluatePacketFilter(packet, ast.left) && evaluatePacketFilter(packet, ast.right);
    }
    return evaluatePacketFilter(packet, ast.left) || evaluatePacketFilter(packet, ast.right);
  }
  const spec = FIELDS[ast.field];
  if (!spec) return false; // Should not happen — parser rejected this
  const resolved = spec.resolve(packet);
  const candidates: Array<string | number | boolean> = Array.isArray(resolved)
    ? resolved
    : [resolved];
  for (const candidate of candidates) {
    if (spec.kind === "number") {
      if (typeof candidate !== "number") continue;
      if (compareNumber(candidate, ast.operator, ast.value as number)) return true;
    } else if (spec.kind === "boolean") {
      if (typeof candidate !== "boolean") continue;
      if (compareBool(candidate, ast.operator, ast.value as boolean)) return true;
    } else {
      const s = String(candidate);
      if (compareString(s, ast.operator, String(ast.value))) return true;
    }
  }
  return false;
}

// ─── Free-text search ────────────────────────────────────────────────────────

export function getPacketSearchText(packet: PacketRecord): string {
  const parts: string[] = [
    packet.sourceIp,
    packet.destinationIp,
    packet.protocol,
    packet.info ?? "",
    packet.payloadPreview ?? "",
    packet.asciiPreview ?? "",
    packet.tags.join(" "),
    packet.flowId,
  ];
  // Domain fields from layers
  for (const layer of packet.layers) {
    for (const fld of layer.fields) {
      const k = fld.key.toLowerCase();
      if (
        k === "qry.name" ||
        k === "host" ||
        k === "http.host" ||
        k === "dns.qry.name" ||
        /name|host|domain/i.test(fld.label)
      ) {
        parts.push(String(fld.value));
      }
    }
  }
  return parts.join(" ").toLowerCase();
}

// ─── Top-level filter ────────────────────────────────────────────────────────

export function filterPackets(packets: PacketRecord[], filterText: string): PacketFilterResult {
  const trimmed = (filterText ?? "").trim();
  if (trimmed.length === 0) {
    return { packets, normalizedFilter: "" };
  }
  const parsed = parsePacketFilter(trimmed);
  if (parsed.ast) {
    const ast = parsed.ast;
    return {
      packets: packets.filter((p) => evaluatePacketFilter(p, ast)),
      normalizedFilter: parsed.normalized,
    };
  }
  // Decide between structured-error vs free-text fallback.
  // If the input looks like an attempted structured filter (contains an
  // operator token or a known field name), surface the parse error. Otherwise
  // fall back to free-text search.
  if (looksStructured(trimmed)) {
    return { packets: [], error: parsed.error };
  }
  const needle = trimmed.toLowerCase();
  return {
    packets: packets.filter((p) => getPacketSearchText(p).includes(needle)),
    normalizedFilter: `freetext: ${trimmed}`,
  };
}

function looksStructured(input: string): boolean {
  // Static check: contains an operator or a known field name as a word.
  for (const op of ["==", "!=", ">=", "<=", ">", "<"]) {
    if (input.includes(op)) return true;
  }
  // " contains " as a whole word
  if (/\bcontains\b/i.test(input)) return true;
  // Known field names (no user-supplied regex; keys are static).
  for (const key of Object.keys(FIELDS)) {
    if (input.toLowerCase().includes(key)) return true;
  }
  return false;
}

// Re-export PacketDirection / PacketProtocol so consumers can import from one
// place if they prefer; type-only to keep runtime surface tiny.
export type { PacketDirection, PacketProtocol };
