type Detail = { code?: string | number, message: string };

export function diagnostic(error: unknown): Detail {
  const entry = error as { code?: unknown, message?: unknown };
  const code = entry?.code;
  const message = typeof entry?.message === "string" ? entry.message :
    typeof error === "string" ? error : "Unknown error";
  return {
    code: typeof code === "number" && Number.isSafeInteger(code) ? code :
      typeof code === "string" && /^[A-Z][A-Z0-9_]{1,48}$/.test(code) ? code : undefined,
    message: message
      .replace(/(?:authorization|bearer|private[_ -]?key|password|secret|token|api[_ -]?key|cookie|mnemonic)["']?\s*[:= ]\s*[^\r\n]*/gi, "[redacted]")
      .replace(/(?:https?:)?\/[^\s]+/gi, "[path]")
      .replace(/(?:0x)?[a-f0-9]{32,}|[A-Za-z0-9_+-]{48,}/gi, "[redacted]")
      .slice(0, 300),
  };
}

// SDK causes can include request bodies and recovery objects. Only expose code and message.
export function errorChain(error: unknown) {
  const chain: Detail[] = [];
  const seen = new Set<unknown>();
  let current = error;
  while (current != null && !seen.has(current) && chain.length < 12) {
    seen.add(current);
    chain.push(diagnostic(current));
    current = (current as { cause?: unknown }).cause;
  }
  return chain;
}
