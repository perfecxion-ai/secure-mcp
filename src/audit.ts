import { createHash, randomUUID } from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Writable } from 'node:stream';
import type { Principal } from './policy.js';
import { RuntimeFailure } from './errors.js';
import { hasReservedToolArgumentKey } from './input.js';
import { McpServer } from '@modelcontextprotocol/server';
import type { Transport } from '@modelcontextprotocol/server';
export interface AuditEvent {
  readonly schema: 1;
  readonly time: string;
  readonly requestId: string;
  readonly actor: string;
  readonly tool: string;
  readonly outcome: string;
  readonly durationMs: number;
  readonly stage?:
    'policy' | 'input' | 'capacity' | 'validation' | 'admission' | 'handler' | 'output';
  readonly inputBytes?: number;
  readonly outputBytes?: number;
  readonly kind?: 'tool' | 'http' | 'protocol';
  readonly endpoint?: 'mcp' | 'metrics' | 'health' | 'metadata' | 'other';
  readonly method?: 'GET' | 'POST' | 'DELETE' | 'OPTIONS' | 'other';
  readonly status?: number;
}
export type AuditSink = ((event: AuditEvent) => void | Promise<void>) & {
  // The dispatcher owns this sink and closes it after draining accepted writes.
  close?: () => void | Promise<void>;
};
const watchedStreams = new WeakSet<Writable>();
export function jsonAuditSink(stream: Writable): AuditSink {
  if (!watchedStreams.has(stream)) {
    // Writable failures also emit an error event after the write callback.
    // The callback rejects the operation; consuming the event avoids a process crash.
    stream.on('error', () => {});
    watchedStreams.add(stream);
  }
  return (event) =>
    new Promise<void>((resolve, reject) => {
      stream.write(JSON.stringify(event) + '\n', (error) => (error ? reject(error) : resolve()));
    });
}
export function auditContext(principal: Principal, tool: string, requestId: string = randomUUID()) {
  return {
    requestId,
    tool,
    actor: createHash('sha256')
      .update(principal.issuer)
      .update('\0')
      .update(principal.subject)
      .digest('hex'),
  };
}

// No queue: a blocked sink retains its slot even after its caller times out.
// Delivery loss latches readiness off until restart so failures cannot disappear.
export class AuditDispatcher {
  private readonly pending = new Set<Promise<void>>();
  private readonly scopes = new AsyncLocalStorage<Set<Promise<void>>>();
  private failures = 0;
  private dropped = 0;
  private sinkClosing: Promise<void> | undefined;
  constructor(
    private readonly sink: AuditSink,
    private readonly capacity = 64,
    private readonly timeoutMs = 1000,
  ) {}
  get healthy(): boolean {
    return this.failures === 0 && this.dropped === 0;
  }
  get state() {
    return { pending: this.pending.size, failures: this.failures, dropped: this.dropped };
  }
  scope(): { run<T>(callback: () => T): T; settle(): Promise<void> } {
    const writes = new Set<Promise<void>>();
    return {
      run: <T>(callback: () => T): T => this.scopes.run(writes, callback),
      // Call after the handler settles. Include descendant writes that start
      // while draining, but never wait on an unbounded raw sink promise.
      settle: async () => {
        while (writes.size) await Promise.allSettled([...writes]);
      },
    };
  }
  write(event: AuditEvent): Promise<void> {
    const delivery = this.deliver(event);
    const scope = this.scopes.getStore();
    if (scope) {
      scope.add(delivery);
      void delivery.finally(() => scope.delete(delivery)).catch(() => {});
    }
    return delivery;
  }
  private async deliver(event: AuditEvent): Promise<void> {
    if (!this.healthy || this.pending.size >= this.capacity) {
      this.dropped++;
      throw new RuntimeFailure('audit_unavailable');
    }
    const work = Promise.resolve().then(() => this.sink(event));
    this.pending.add(work);
    void work.finally(() => this.pending.delete(work)).catch(() => {});
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        work,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new RuntimeFailure('audit_unavailable')), this.timeoutMs);
        }),
      ]);
    } catch {
      this.failures++;
      throw new RuntimeFailure('audit_unavailable');
    } finally {
      clearTimeout(timer);
    }
  }
  private async closeSink(): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        Promise.resolve().then(() => this.sink.close?.()),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new RuntimeFailure('audit_unavailable')), this.timeoutMs);
        }),
      ]);
    } catch {
      this.failures++;
      throw new RuntimeFailure('audit_unavailable');
    } finally {
      clearTimeout(timer);
    }
  }
  async close(): Promise<number> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      Promise.allSettled([...this.pending]),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, this.timeoutMs);
      }),
    ]);
    clearTimeout(timer);
    const remaining = this.pending.size;
    this.sinkClosing ??= this.closeSink();
    await this.sinkClosing;
    return remaining;
  }
}

interface AuditRequestContext {
  readonly requestId: string;
  toolOutcomeRecorded: boolean;
}
const requests = new AsyncLocalStorage<AuditRequestContext>();
export function currentAuditRequest(): AuditRequestContext | undefined {
  return requests.getStore();
}

// Observe the SDK's structured response before serialization. Never parse or log
// response text, request IDs supplied by clients, error messages, or tool arguments.
export class AuditedMcpServer extends McpServer {
  observeProtocolError?: (code: number) => Promise<void>;
  observeToolRejection?: () => Promise<void>;
  override async connect(transport: Transport): Promise<void> {
    const send = transport.send.bind(transport);
    transport.send = async (message, options) => {
      try {
        if ('error' in message) await this.observeProtocolError?.(message.error.code);
        if (
          'result' in message &&
          message.result.isError === true &&
          !currentAuditRequest()?.toolOutcomeRecorded
        )
          await this.observeToolRejection?.();
      } catch {
        // Audit loss must deny the call without suppressing its failure response.
        // Never forward an unaudited SDK error's free-form message or data.
        if ('id' in message) {
          await send(
            {
              jsonrpc: '2.0',
              id: message.id,
              error: { code: -32603, message: 'audit_unavailable' },
            },
            options,
          );
          return;
        }
        throw new RuntimeFailure('audit_unavailable');
      }
      await send(message, options);
    };
    const start = transport.start;
    transport.start = async () => {
      // The SDK installs onmessage before start. Wrap it here so buffered
      // messages delivered during start have the same context as later input.
      const onmessage = transport.onmessage;
      transport.onmessage = (message, extra) => {
        if ('method' in message && 'id' in message)
          requests.run({ requestId: randomUUID(), toolOutcomeRecorded: false }, () => {
            if (
              message.method === 'tools/call' &&
              hasReservedToolArgumentKey(message.params?.arguments)
            ) {
              // Reject before the SDK's record parser silently drops this key.
              // Use the wrapped send so audit acknowledgement still gates errors.
              void transport
                .send({
                  jsonrpc: '2.0',
                  id: message.id,
                  error: { code: -32602, message: 'Invalid arguments' },
                })
                .catch(() => transport.onerror?.(new Error('Protocol rejection delivery failed')));
              return;
            }
            onmessage?.(message, extra);
          });
        else onmessage?.(message, extra);
      };
      await start.call(transport);
    };
    try {
      await super.connect(transport);
    } finally {
      transport.start = start;
    }
  }
}
export async function record(
  sink: AuditSink,
  context: Omit<AuditEvent, 'schema' | 'time' | 'outcome' | 'durationMs'>,
  outcome: string,
  start: number,
): Promise<void> {
  try {
    await sink({
      schema: 1,
      time: new Date().toISOString(),
      ...context,
      outcome,
      durationMs: Math.max(0, Math.round(performance.now() - start)),
    });
  } catch {
    throw new RuntimeFailure('audit_unavailable');
  }
}
