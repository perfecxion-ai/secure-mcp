import type { McpServer } from '@modelcontextprotocol/server';
import type { CallToolResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { parseConfig } from './config.js';
import type { RuntimeConfig } from './config.js';
import { mayInvoke } from './policy.js';
import type { Principal } from './policy.js';
import {
  auditContext,
  AuditDispatcher,
  AuditedMcpServer,
  currentAuditRequest,
  jsonAuditSink,
  record,
} from './audit.js';
import type { AuditEvent, AuditSink } from './audit.js';
import { socketAuditSink } from './collector.js';
import { ExecutionController } from './execution.js';
import { failureCode, RuntimeFailure } from './errors.js';
import { deferredInputSchema, withinInputElementLimit } from './input.js';
import { createApiTool, createDocumentTool, defineTool, textResult } from './tools.js';
import type { ToolDefinition } from './tools.js';
import { assertSupportedNode } from './node-version.js';

export const VERSION = '2.0.0-alpha.3';
export interface RuntimeOptions {
  config?: unknown;
  tools?: readonly ToolDefinition[];
  audit?: AuditSink;
}

export class SecureRuntime {
  readonly config: RuntimeConfig;
  readonly execution: ExecutionController;
  private readonly registry = new Map<string, ToolDefinition>();
  readonly audit: AuditDispatcher;
  private readonly counts = new Map<string, number>();
  private readonly disposers: (() => Promise<void>)[] = [];
  private closing: Promise<number> | undefined;

  private constructor(options: RuntimeOptions) {
    this.config = parseConfig(options.config ?? {});
    this.execution = new ExecutionController(
      this.config.limits.maxConcurrent,
      this.config.limits.timeoutMs,
    );
    this.audit = new AuditDispatcher(
      options.audit ??
        (this.config.audit.socketPath
          ? socketAuditSink(this.config.audit.socketPath, this.config.audit.timeoutMs)
          : jsonAuditSink(process.stderr)),
      this.config.audit.maxPending,
      this.config.audit.timeoutMs,
    );
  }

  static async create(options: RuntimeOptions = {}): Promise<SecureRuntime> {
    assertSupportedNode();
    const runtime = new SecureRuntime(options);
    try {
      if (options.tools) for (const tool of options.tools) runtime.register(tool);
      else {
        if (runtime.config.allowedTools.includes('documents_read')) {
          const documents = await createDocumentTool(
            runtime.config.workspace,
            Math.floor(runtime.config.limits.maxOutputBytes / 2),
          );
          runtime.disposers.push(documents.close);
          runtime.register(documents.tool);
        }
        runtime.register(
          defineTool({
            name: 'policy_status',
            description: 'Show the effective tool names and execution limits for this caller.',
            requiredScopes: ['policy:read'],
            readOnly: true,
            inputSchema: z.strictObject({}),
            async invoke(_args, { principal }) {
              return textResult(
                JSON.stringify({
                  tools: runtime.visibleTools(principal).map((t) => t.name),
                  readOnly: runtime.config.readOnly,
                  limits: runtime.config.limits,
                }),
              );
            },
          }),
        );
        if (runtime.config.api) runtime.register(createApiTool(runtime.config.api));
      }
      for (const name of runtime.config.allowedTools)
        if (!runtime.registry.has(name)) throw new Error(`Allowed tool is not registered: ${name}`);
      return runtime;
    } catch (error) {
      await runtime.close();
      throw error;
    }
  }

  private register(tool: ToolDefinition): void {
    if (
      !/^[a-z][a-z0-9_]{0,63}$/.test(tool.name) ||
      this.registry.has(tool.name) ||
      tool.requiredScopes.length === 0
    )
      throw new Error('Tools require unique valid names and explicit scopes');
    this.registry.set(
      tool.name,
      Object.freeze({ ...tool, requiredScopes: Object.freeze([...tool.requiredScopes]) }),
    );
  }

  localPrincipal(): Principal {
    return { subject: 'local', issuer: 'process', scopes: [...this.config.localScopes] };
  }
  visibleTools(principal: Principal): ToolDefinition[] {
    return [...this.registry.values()].filter((tool) => mayInvoke(this.config, principal, tool));
  }

  createServer(principal: Principal, requestId?: string): McpServer {
    // Capture identity at the trusted transport boundary, never from arguments or _meta.
    const identity: Principal = Object.freeze({
      ...principal,
      scopes: Object.freeze([...principal.scopes]),
    });
    const server = new AuditedMcpServer(
      { name: 'secure-mcp', version: VERSION },
      {
        maxToolInputElements: this.config.limits.maxInputElements,
        capabilities: { tools: { listChanged: false } },
        cacheHints: { 'tools/list': { ttlMs: 0, cacheScope: 'private' } },
      },
    );
    server.observeProtocolError = async (code) => {
      const outcome =
        (
          {
            '-32700': 'parse_error',
            '-32600': 'invalid_request',
            '-32601': 'unknown_method',
            '-32602': 'invalid_params',
          } as Record<string, string>
        )[String(code)] ?? 'protocol_error';
      await this.audit.write({
        schema: 1,
        time: new Date().toISOString(),
        ...auditContext(identity, 'unknown', requestId ?? currentAuditRequest()?.requestId),
        kind: 'protocol',
        outcome,
        durationMs: 0,
      });
    };
    server.observeToolRejection = async () => {
      await this.audit.write({
        schema: 1,
        time: new Date().toISOString(),
        ...auditContext(identity, 'unknown', requestId ?? currentAuditRequest()?.requestId),
        kind: 'protocol',
        outcome: 'tool_rejected',
        durationMs: 0,
      });
    };
    for (const tool of this.visibleTools(identity))
      server.registerTool(
        tool.name,
        {
          description: tool.description,
          inputSchema: deferredInputSchema(tool.inputSchema),
          annotations: {
            readOnlyHint: tool.readOnly,
            destructiveHint: !tool.readOnly,
            openWorldHint: !['documents_read', 'policy_status'].includes(tool.name),
          },
        },
        (args, ctx) => this.invoke(identity, tool.name, args, ctx.mcpReq.signal, requestId),
      );
    return server;
  }

  async invoke(
    principal: Principal,
    name: string,
    args: Record<string, unknown>,
    signal = new AbortController().signal,
    requestId?: string,
  ): Promise<CallToolResult> {
    const tool = this.registry.get(name);
    const request = currentAuditRequest();
    const event = {
      ...auditContext(principal, tool?.name ?? 'unknown', requestId ?? request?.requestId),
      kind: 'tool' as const,
    };
    const start = performance.now();
    let stage: NonNullable<AuditEvent['stage']> = 'policy';
    const sizes: { inputBytes?: number; outputBytes?: number } = {};
    const writeOutcome = (outcome: string) =>
      record((entry) => this.audit.write(entry), { ...event, stage, ...sizes }, outcome, start);
    let outcome = 'internal';
    try {
      if (!tool || !mayInvoke(this.config, principal, tool)) throw new RuntimeFailure('denied');
      stage = 'input';
      if (!withinInputElementLimit(args, this.config.limits.maxInputElements))
        throw new RuntimeFailure('invalid_input');
      sizes.inputBytes = Buffer.byteLength(JSON.stringify(args));
      if (sizes.inputBytes > this.config.limits.maxInputBytes)
        throw new RuntimeFailure('invalid_input');
      stage = 'capacity';
      const result = await this.execution.run(async (boundedSignal) => {
        stage = 'validation';
        let parsed: z.ZodSafeParseResult<Record<string, unknown>>;
        try {
          parsed = await tool.inputSchema.safeParseAsync(args);
        } catch {
          throw new RuntimeFailure('invalid_input');
        }
        boundedSignal.throwIfAborted();
        if (!parsed.success) throw new RuntimeFailure('invalid_input');
        stage = 'admission';
        await writeOutcome('allowed');
        boundedSignal.throwIfAborted();
        stage = 'handler';
        const value = await tool.invoke(parsed.data, { principal, signal: boundedSignal });
        boundedSignal.throwIfAborted();
        stage = 'output';
        sizes.outputBytes = Buffer.byteLength(JSON.stringify(value));
        if (sizes.outputBytes > this.config.limits.maxOutputBytes)
          throw new RuntimeFailure('output_too_large');
        await writeOutcome(value.isError ? 'tool_error' : 'success');
        if (request) request.toolOutcomeRecorded = true;
        return value;
      }, signal);
      outcome = result.isError ? 'tool_error' : 'success';
      return result;
    } catch (error) {
      outcome = failureCode(error);
      if (outcome !== 'audit_unavailable') {
        try {
          await writeOutcome(outcome);
          if (request) request.toolOutcomeRecorded = true;
        } catch (auditError) {
          outcome = failureCode(auditError);
        }
      }
      return { content: [{ type: 'text', text: outcome }], isError: true };
    } finally {
      this.counts.set(outcome, (this.counts.get(outcome) ?? 0) + 1);
    }
  }

  metrics(): string {
    return (
      '# TYPE secure_mcp_active gauge\nsecure_mcp_active ' +
      this.execution.running +
      '\n' +
      '# TYPE secure_mcp_calls_total counter\n' +
      [...this.counts]
        .map(([outcome, count]) => `secure_mcp_calls_total{outcome="${outcome}"} ${count}\n`)
        .join('') +
      Object.entries(this.audit.state)
        .map(([key, value]) => `secure_mcp_audit_${key} ${value}\n`)
        .join('')
    );
  }

  close(): Promise<number> {
    this.closing ??= (async () => {
      const remaining = await this.execution.close(this.config.limits.shutdownMs);
      // Trusted handlers which ignore cancellation can retain resources until process exit.
      if (!remaining) await Promise.all(this.disposers.map((dispose) => dispose()));
      return remaining + (await this.audit.close());
    })();
    return this.closing;
  }
}
