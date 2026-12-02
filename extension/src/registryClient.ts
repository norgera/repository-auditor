// Registry discovery with automatic failover. This file does not import vscode, so tests can run it directly.

export interface ServiceMeta {
  id: string;
  name: string;
  description: string;
  capabilities: string[];
  url: string;
  version: string;
  tool: string | null;
  accepts: string[];
  inputMode: "files" | "baseline-target";
  maxBytes: number;
}

export type Source = "primary" | "backup" | "stale";

export interface Catalog {
  services: ServiceMeta[];
  source: Source;
}

export interface Options {
  urls: string[];
  primaryTimeoutMs?: number;
  backupTimeoutMs?: number;
  probeIntervalMs?: number;
  /** Wait before reconnecting when no registry accepts the event stream. */
  retryMs?: number;
  /** A stream with no bytes for this long (the registry sends heartbeats every 15 s) is treated as dead. */
  idleMs?: number;
}

/** "snapshot" when a stream opens, then "registered", "deregistered" or "expired" for each inventory change. */
export type ChangeKind = string;

export interface Subscription {
  close(): void;
}

export class RegistryClient {
  private readonly urls: string[];
  private readonly primaryTimeoutMs: number;
  private readonly backupTimeoutMs: number;
  private readonly probeIntervalMs: number;
  private onBackup = false;
  private lastProbe = 0;
  private probing = false;
  private lastGood: ServiceMeta[] = [];
  private readonly retryMs: number;
  private readonly idleMs: number;

  constructor(options: Options) {
    this.urls = options.urls.map((u) => u.replace(/\/+$/, ""));
    if (this.urls.length === 0) {
      throw new Error("at least one registry URL is required");
    }
    this.primaryTimeoutMs = options.primaryTimeoutMs ?? 3000;
    this.backupTimeoutMs = options.backupTimeoutMs ?? 2000;
    this.probeIntervalMs = options.probeIntervalMs ?? 30000;
    this.retryMs = options.retryMs ?? 2000;
    this.idleMs = options.idleMs ?? 40000;
  }

  /**
   * Subscribes to the active registry's change events (publish/subscribe over server-sent events).
   * Fails over like search: primary first, then backup; while on the backup, the primary is re-probed and the
   * stream moves back as soon as it answers. onState reports whether live updates are flowing, and from where.
   */
  subscribe(onChange: (kind: ChangeKind, data?: any) => void, onState: (live: boolean, source?: "primary" | "backup") => void): Subscription {
    let closed = false;
    let current: AbortController | undefined;
    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
    const run = async () => {
      while (!closed) {
        const order = this.urls.map((_, i) => i);
        if (this.onBackup) {
          order.reverse();
        }
        let streamed = false;
        for (let attempt = 0; attempt < order.length && !closed && !streamed; attempt++) {
          const index = order[attempt];
          const controller = new AbortController();
          current = controller;
          const connect = setTimeout(() => controller.abort(), attempt === 0 ? this.primaryTimeoutMs : this.backupTimeoutMs);
          try {
            const response = await fetch(this.urls[index] + "/v1/events", { signal: controller.signal, headers: { Accept: "text/event-stream" } });
            clearTimeout(connect);
            if (!response.ok || !response.body) {
              throw new Error(`registry returned ${response.status}`);
            }
            if (index === 0) {
              this.onBackup = false;
            } else {
              this.onBackup = true;
              this.lastProbe = Date.now();
            }
            streamed = true;
            onState(true, index === 0 ? "primary" : "backup");
            await this.read(response.body, controller, onChange, index !== 0);
          } catch {
            // next registry, or retry below
          } finally {
            clearTimeout(connect);
          }
        }
        if (!closed) {
          onState(false);
          await sleep(streamed ? 200 : this.retryMs);
        }
      }
    };
    run();
    return { close: () => { closed = true; current?.abort(); } };
  }

  /** Reads one event stream until it ends, goes idle, or (on the backup) the primary is healthy again. */
  private async read(body: ReadableStream<Uint8Array>, controller: AbortController, onChange: (kind: ChangeKind, data?: any) => void, onBackupStream: boolean): Promise<void> {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let idle = setTimeout(() => controller.abort(), this.idleMs);
    const probe = onBackupStream ? setInterval(() => {
      this.fetchJson(this.urls[0], "/health", this.backupTimeoutMs).then(() => { this.onBackup = false; controller.abort(); }).catch(() => undefined);
    }, this.probeIntervalMs) : undefined;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) {
          return;
        }
        clearTimeout(idle);
        idle = setTimeout(() => controller.abort(), this.idleMs);
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
        let end: number;
        while ((end = buffer.indexOf("\n\n")) !== -1) {
          const block = buffer.slice(0, end);
          buffer = buffer.slice(end + 2);
          const lines = block.split("\n");
          const kind = lines.find((l) => l.startsWith("event:"))?.slice(6).trim();
          const raw = lines.filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("\n");
          if (kind) {
            let data: any;
            try {
              data = raw ? JSON.parse(raw) : undefined;
            } catch {
              data = undefined;
            }
            onChange(kind, data);
          }
        }
      }
    } finally {
      clearTimeout(idle);
      if (probe) {
        clearInterval(probe);
      }
      reader.cancel().catch(() => undefined);
    }
  }

  private async fetchJson(base: string, path: string, timeoutMs: number): Promise<any> {
    const response = await fetch(base + path, { signal: AbortSignal.timeout(timeoutMs) });
    if (!response.ok) {
      throw new Error(`registry returned ${response.status}`);
    }
    return response.json();
  }

  private probePrimary(): void {
    const now = Date.now();
    if (!this.onBackup || this.probing || now - this.lastProbe < this.probeIntervalMs) {
      return;
    }
    this.lastProbe = now;
    this.probing = true;
    this.fetchJson(this.urls[0], "/health", this.backupTimeoutMs)
      .then(() => { this.onBackup = false; })
      .catch(() => undefined)
      .finally(() => { this.probing = false; });
  }

  /** Searches the active registry, then every other one. Falls back to the last catalog, marked stale. */
  async search(query = ""): Promise<Catalog> {
    this.probePrimary();
    const path = `/v1/services?q=${encodeURIComponent(query)}`;
    const order = this.urls.map((_, i) => i);
    if (this.onBackup) {
      order.reverse();
    }
    for (let attempt = 0; attempt < order.length; attempt++) {
      const index = order[attempt];
      try {
        const body = await this.fetchJson(this.urls[index], path, attempt === 0 ? this.primaryTimeoutMs : this.backupTimeoutMs);
        // Change state only on evidence from this call, so a late backup answer cannot undo a successful probe.
        if (index === 0) {
          this.onBackup = false;
        } else if (attempt > 0) {
          this.onBackup = true;
          this.lastProbe = Date.now();
        }
        if (query === "") {
          this.lastGood = body.services;
        }
        return { services: body.services, source: index === 0 ? "primary" : "backup" };
      } catch {
        // try the next registry
      }
    }
    const q = query.toLowerCase();
    const services = this.lastGood.filter((s) => [s.id, s.name, s.description, ...s.capabilities].join(" ").toLowerCase().includes(q));
    return { services, source: "stale" };
  }
}
