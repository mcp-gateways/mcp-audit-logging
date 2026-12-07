# MCP audit logging: what to record for each tool call

An MCP audit log is the record that an MCP server, client or gateway keeps of each request made over the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/specification/2026-07-28#overview): who sent it, through which client and agent, which tool on which server it named, what the access policy decided, and how it ended. The specification asks clients to [log tool usage for audit purposes](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#security-considerations) but defines no record format. This guide shows how to log MCP tool calls: where the protocol, the access token or a published convention exposes each field, and how records reach a SIEM.

> **Disclosure:** maintained by a team whose clients include some of the companies named in this organization's lists. Every claim links to its source. Corrections are welcome as issues.

This guide follows MCP specification version 2026-07-28, the [current protocol version](https://modelcontextprotocol.io/docs/2026-07-28/learn/versioning#:~:text=The%20current%20protocol%20version%20is%202026%2D07%2D28) in December 2026. It names no products. The [MCP gateway guide](https://github.com/mcp-gateways/mcp-gateway#audit) treats audit as one of a gateway's four controls; this guide covers it in detail.

## Why audit records matter for MCP

- **Enforcement is left to implementers.** MCP cannot enforce its security principles at the protocol level, so implementers should build authorization flows and access controls ([Specification, Implementation Guidelines](https://modelcontextprotocol.io/specification/2026-07-28#implementation-guidelines)), and tools represent arbitrary code execution ([Specification, Key Principles](https://modelcontextprotocol.io/specification/2026-07-28#key-principles)). The audit record shows which controls applied to a call.
- **Attribution depends on token handling.** When clients call a server with upstream-issued tokens that it passes through, the server cannot tell its clients apart and downstream logs may show a different source, which makes incident investigation, controls and auditing more difficult ([Security Best Practices, Token Passthrough Risks](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices#:~:text=Both%20factors%20make%20incident%20investigation%2C%20controls%2C%20and%20auditing%20more%20difficult)).
- **Some events are named.** Poor scope design obscures audit trails ([Security Best Practices, Scope Minimization](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices#scope-minimization)), and servers should log scope elevation events, with the scope requested and the subset granted, under correlation IDs ([Scope Minimization, Mitigation](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices#mitigation-10)). Proxies that start local servers should log all stdio transport usage ([stdio Transport Security in Proxy Scenarios, Mitigation](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices#mitigation-7)).

NIST defines an audit trail as a chronological record that reconstructs and examines the sequence of activities leading to an operation in a security-relevant transaction ([NIST Glossary, audit trail](https://csrc.nist.gov/glossary/term/audit_trail#:~:text=reconstructs%20and%20examines%20the%20sequence%20of%20activities)). In MCP, that is usually one tool call.

## What the protocol exposes per request

### The JSON-RPC message

- **`id`.** A request's string or integer `id` must not match any other request the sender has issued and not yet received a response for ([Base Protocol, Requests](https://modelcontextprotocol.io/specification/2026-07-28/basic#requests)), so it is not unique over time and a record needs its own event ID. A tool call that needs more input is retried with a new `id` ([Tools, Input Required Tool Results](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#input-required-tool-results)).
- **`method` and `params`.** A tool call is a `tools/call` request with the tool's `name` and `arguments` in `params` ([Tools, Calling Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#calling-tools)).
- **`_meta`.** Each request carries `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`, and should carry `io.modelcontextprotocol/clientInfo`, the client's name and version; servers should return `io.modelcontextprotocol/serverInfo` in each result. Both are self-reported, not verified, and meant for display, logging and debugging rather than security decisions. The keys `traceparent`, `tracestate` and `baggage` carry OpenTelemetry trace context ([Base Protocol, `_meta`](https://modelcontextprotocol.io/specification/2026-07-28/basic#_meta)).
- **Outcome.** Protocol errors, such as an unknown tool, return a JSON-RPC error; errors inside the tool return a result with `isError: true` ([Tools, Error Handling](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#error-handling)).

Version 2026-07-28 removed protocol-level sessions and the `Mcp-Session-Id` header ([Key Changes, Major changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog#major-changes)), and a server must not rely on earlier requests to establish context ([Base Protocol, Statelessness](https://modelcontextprotocol.io/specification/2026-07-28/basic#statelessness)). Each record has to stand on its own.

### Streamable HTTP headers

The Streamable HTTP transport copies body fields into headers so that intermediaries, observability tooling among them, can inspect requests without parsing the body ([Streamable HTTP, Request Metadata](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#request-metadata)).

- `MCP-Protocol-Version` is on every POST and must match the version in `_meta` ([Streamable HTTP, Protocol Version Header](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#protocol-version-header)).
- `Mcp-Method` is on every request, and `Mcp-Name` carries `params.name` or `params.uri` for `tools/call`, `resources/read` and `prompts/get` ([Streamable HTTP, Standard Request Headers](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#standard-request-headers)).
- `Mcp-Param-{name}` headers mirror tool parameters marked with `x-mcp-header` ([Streamable HTTP, Custom Headers from Tool Parameters](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#custom-headers-from-tool-parameters)). Server developers should not mark passwords, API keys, tokens or personal data this way, because intermediaries see header values ([Tools, x-mcp-header](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#x-mcp-header)).
- Values that cannot be sent as plain ASCII arrive in a `=?base64?...?=` form, which intermediaries that inspect them must decode ([Streamable HTTP, Value Encoding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#value-encoding)).

Servers that read the body must reject requests whose headers do not match it, since components relying on different sources of truth can create security vulnerabilities ([Streamable HTTP, Server Validation](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#server-validation)). A record should likewise take the tool name from the body or a header already checked against it.

### Tool annotations

A tool definition may carry `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`. The schema calls them hints that may not describe the tool faithfully, and says clients should never make tool use decisions based on annotations from untrusted servers ([Schema, ToolAnnotations](https://modelcontextprotocol.io/specification/2026-07-28/schema#toolannotations)). Labeled as the server's claim, they help reviewers find destructive calls.

### The access token

Over HTTP with MCP authorization, the client sends its access token in the `Authorization` header of every request ([Authorization, Token Requirements](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-requirements)), and the server must check that the token was issued for it ([Authorization, Token Handling](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-handling)). Take the identity in a record from that validated token.

- **JWT access tokens.** RFC 9068 requires `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. For grants without a resource owner, such as client credentials, `sub` should identify the client application ([RFC 9068, Section 2.2](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2)), so record `client_id` as well as `sub` to tell user calls from agent calls. A `scope` claim should be included when scopes were requested ([RFC 9068, Section 2.2.3](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2.3)), and optional `acr` and `amr` claims describe how the user authenticated ([RFC 9068, Section 2.2.1](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2.1)).
- **Opaque tokens.** Introspection can return `scope`, `client_id`, `username`, `sub`, `aud`, `iss` and `jti` alongside the required `active` flag ([RFC 7662, Section 2.2](https://datatracker.ietf.org/doc/html/rfc7662#section-2.2)).
- **Delegation.** The `act` claim identifies the party acting for the subject. Nested `act` claims name prior actors as a history trail of delegation steps, while access control considers only the top-level claims and the current actor; `iss` and `sub` together may be needed to identify an actor uniquely ([RFC 8693, Section 4.1](https://datatracker.ietf.org/doc/html/rfc8693#section-4.1)). Record the whole chain.

`clientInfo` names the application without authenticating it; `client_id` was issued by the authorization server. Keep both and mark which is verified.

## OpenTelemetry conventions for MCP

The MCP specification exempts the trace context keys from the `_meta` prefix rule to stay compatible with the OpenTelemetry semantic conventions for MCP ([Base Protocol, `_meta`](https://modelcontextprotocol.io/specification/2026-07-28/basic#_meta)). The opentelemetry.io registry for semantic conventions 1.45.0 lists `mcp.method.name`, `mcp.protocol.version`, `mcp.resource.uri` and `mcp.session.id` as moved to the OpenTelemetry GenAI semantic conventions repository ([OpenTelemetry, MCP attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/mcp/#mcp-attributes-moved)). Release v0.1.0 of that repository defines MCP client and server spans, with Development status ([GenAI semantic conventions v0.1.0, MCP server span](https://github.com/open-telemetry/semantic-conventions-genai/blob/v0.1.0/docs/gen-ai/mcp.md#server)):

- `mcp.method.name` is required.
- `gen_ai.tool.name`, `jsonrpc.request.id`, `rpc.status_code` and `error.type` are conditionally required.
- `gen_ai.operation.name` (`execute_tool` for tool calls), `mcp.protocol.version` and `network.transport` are recommended.
- `gen_ai.tool.call.arguments` and `gen_ai.tool.call.result` are opt-in, with a warning that they may contain sensitive information.

`jsonrpc.request.id` is also in the JSON-RPC registry on opentelemetry.io ([OpenTelemetry, JSON-RPC attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/jsonrpc/#json-rpc-attributes)). `mcp.session.id` has nothing to carry for version 2026-07-28, which has no sessions. For the user there is `user.id`, and `user.hash` when the ID is confidential ([OpenTelemetry, User attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/user/#user-attributes)). The registry has no attributes for the OAuth client, scopes or `act` chain; OpenTelemetry recommends prefixing custom names with your company's reverse domain name, such as `com.acme.` ([OpenTelemetry, Naming](https://opentelemetry.io/docs/specs/semconv/general/naming/#recommendations-for-application-developers)).

A span the sampler does not select is neither processed nor exported ([OpenTelemetry, Sampling terminology](https://opentelemetry.io/docs/concepts/sampling/#terminology)), and OpenTelemetry lists regulation that prohibits dropping data as a reason not to sample ([When not to sample](https://opentelemetry.io/docs/concepts/sampling/#when-not-to-sample)). This guide recommends emitting audit records as unsampled log records. The logs data model separates the time of the event from the time it was collected ([Logs Data Model, Timestamp](https://opentelemetry.io/docs/specs/otel/logs/data-model/#field-timestamp); [ObservedTimestamp](https://opentelemetry.io/docs/specs/otel/logs/data-model/#field-observedtimestamp)), joins the record to its trace through `TraceId` and `SpanId` ([TraceId](https://opentelemetry.io/docs/specs/otel/logs/data-model/#field-traceid)), and names the class of event in `EventName` ([EventName](https://opentelemetry.io/docs/specs/otel/logs/data-model/#field-eventname)).

## The MCP logging utility is not an audit log

MCP's `logging` utility sends log messages from a server to a client. The client sets `io.modelcontextprotocol/logLevel` in a request's `_meta`, and the server may then send `notifications/message` on that request's response stream ([Logging, Per-request log level](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging#per-request-log-level)). The server chooses what to send, the client chooses whether to ask, and the messages go to the party whose actions an audit log records. Log messages must not contain credentials or secrets, personal identifying information, or internal system details that could aid attacks ([Logging, Security](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging#security)).

Version 2026-07-28 deprecates the feature, and existing implementations should move to stderr for stdio transports or to OpenTelemetry ([Logging, deprecation notice](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging#:~:text=the%20logging%20feature%20is%20deprecated%20as%20of%20protocol%20version%202026%2D07%2D28); [Key Changes, Deprecated](https://modelcontextprotocol.io/specification/2026-07-28/changelog#deprecated)). On stdio, the server may write logs to stderr, and the client may [capture, forward, or ignore](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#:~:text=capture%2C%20forward%2C%20or%20ignore) them. Neither replaces a record kept where policy is enforced.

## A suggested record schema

Write one record per `tools/call` and per denied request, where policy is enforced. OWASP says logs must record when, where, who and what for each event, and lists an interaction identifier among the usual properties ([OWASP Logging Cheat Sheet, Event attributes](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#event-attributes)); the trace ID can serve as one.

| Field | Value | Source | OpenTelemetry |
| --- | --- | --- | --- |
| Event ID | Unique ID minted by the recorder | None; JSON-RPC `id` is not unique ([Requests](https://modelcontextprotocol.io/specification/2026-07-28/basic#requests)) | Custom |
| Time | Start and end, UTC, fractional seconds | Recorder's clock ([RFC 5424, 6.2.3](https://datatracker.ietf.org/doc/html/rfc5424#section-6.2.3)) | `Timestamp` |
| User | `iss` and `sub` | Token ([RFC 9068, 2.2](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2)) | `user.id` |
| Agent or client | `client_id` | Token ([RFC 8693, 4.3](https://datatracker.ietf.org/doc/html/rfc8693#section-4.3)) | Custom |
| Delegation | `act`, with nested actors | Token ([RFC 8693, 4.1](https://datatracker.ietf.org/doc/html/rfc8693#section-4.1)) | Custom |
| Scopes | `scope` | Token ([RFC 9068, 2.2.3](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2.3)) | Custom |
| Token reference | `jti`, never the token | Token ([RFC 9068, 2.2](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2)) | Custom |
| Client software | `clientInfo`, marked self-reported | `_meta` ([Base Protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic#_meta)) | Custom |
| Method | `tools/call` | Body or `Mcp-Method` ([Standard Request Headers](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#standard-request-headers)) | `mcp.method.name` |
| Tool | Tool name, decoded | Body or validated `Mcp-Name` ([Server Validation](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#server-validation)) | `gen_ai.tool.name` |
| Server | Recorder's own ID for the upstream, plus `serverInfo`, which is not guaranteed unique | Routing; result `_meta` ([Tool Names](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#tool-names)) | `server.address` (client span) |
| Request ID | JSON-RPC `id` | Body ([Requests](https://modelcontextprotocol.io/specification/2026-07-28/basic#requests)) | `jsonrpc.request.id` |
| Trace | `traceparent` | `_meta` ([Base Protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic#_meta)) | `TraceId`, `SpanId` |
| Tool hints | Annotations at call time, marked as hints | `tools/list` ([ToolAnnotations](https://modelcontextprotocol.io/specification/2026-07-28/schema#toolannotations)) | Custom |
| Decision | Allow or deny, the deciding rule, HTTP status such as 403 `insufficient_scope` | Policy ([Runtime Insufficient Scope Errors](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#runtime-insufficient-scope-errors)) | Custom |
| Result | JSON-RPC error code or `isError` | Response ([Error Handling](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#error-handling)) | `rpc.status_code`, `error.type` |
| Arguments | Omitted by default; redacted or hashed if kept | Body ([Calling Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#calling-tools)) | `gen_ai.tool.call.arguments`, opt-in |

## What never to log

- **Tokens and credentials.** Drop the `Authorization` header. Attackers who obtain tokens cached or logged on a server can make requests that look legitimate ([Authorization Security Considerations, Token Theft](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#token-theft)). Record `jti` instead.
- **The OWASP exclusion list.** Session identifiers, access tokens, passwords, database connection strings, encryption keys, payment card data and sensitive personal data should usually be removed, masked, sanitized, hashed or encrypted ([OWASP Logging Cheat Sheet, Data to exclude](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)).
- **Raw arguments and results.** They can hold any of the above; the OpenTelemetry conventions make them opt-in with a sensitivity warning ([GenAI semantic conventions v0.1.0, MCP server span](https://github.com/open-telemetry/semantic-conventions-genai/blob/v0.1.0/docs/gen-ai/mcp.md#server)). Leave them out, or keep a hash.
- **Unescaped input.** Tool names are only recommended, not required, to be header-safe ([Streamable HTTP, Value Encoding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#value-encoding)). OWASP recommends structured formats such as JSON ([OWASP, Log injection](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#log-injection)) and sanitizing carriage returns, line feeds and delimiters in event data ([OWASP, Event collection](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#event-collection)).

## Retention, integrity and time

- **Time.** OWASP asks to [synchronize time across all servers and devices](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#:~:text=Synchronize%20time%20across%20all%20servers%20and%20devices). RFC 5424 timestamps follow RFC 3339 with upper-case `T` and `Z`, and should include fractions of a second when the clock permits ([RFC 5424, Section 6.2.3](https://datatracker.ietf.org/doc/html/rfc5424#section-6.2.3)); the `timeQuality` element states whether the sender is synchronized to a reliable external time source ([RFC 5424, Section 7.1](https://datatracker.ietf.org/doc/html/rfc5424#section-7.1)).
- **Integrity.** OWASP asks for tamper detection, copying logs to read-only media as soon as possible, and recording and monitoring all access to logs ([OWASP, Protection](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#protection)). For syslog, RFC 5848 adds [origin authentication, message integrity, replay resistance](https://datatracker.ietf.org/doc/html/rfc5848#:~:text=origin%20authentication%2C%20message%20integrity%2C%20replay%20resistance), sequencing and detection of missing messages.
- **Retention.** OWASP says logs must not be destroyed before the required retention period or kept beyond it, and that legal, regulatory and contractual obligations may affect those periods ([OWASP, Disposal of logs](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#disposal-of-logs)). NIST SP 800-92 gives guidance on [developing, implementing, and maintaining effective log management practices](https://csrc.nist.gov/pubs/sp/800/92/final#:~:text=developing%2C%20implementing%2C%20and%20maintaining%20effective%20log%20management%20practices), and its Rev. 1 initial public draft counts [ensuring that records are stored for the required period of time](https://csrc.nist.gov/pubs/sp/800/92/r1/ipd#:~:text=ensuring%20that%20records%20are%20stored%20for%20the%20required%20period%20of%20time) among the purposes of log management.
- **Separation.** OWASP notes that audit trails [are usually collected for different purposes than security event logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#:~:text=are%20usually%20collected%20for%20different%20purposes%20than%20security%20event%20logging) and should often be kept separate.

## Getting MCP audit records to a SIEM

- **OTLP.** The OpenTelemetry protocol is [stable for the trace, metric and log signals](https://opentelemetry.io/docs/specs/otlp/#:~:text=stable%20for%20the%20trace%2C%20metric%20and%20log%20signals) and runs over gRPC or HTTP, with HTTP payloads in binary protobuf or JSON ([OTLP/gRPC](https://opentelemetry.io/docs/specs/otlp/#otlpgrpc); [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/#otlphttp)). Its acknowledgements cover one client and server pair, and [end-to-end delivery guarantees](https://opentelemetry.io/docs/specs/otlp/#:~:text=End%2Dto%2Dend%20delivery%20guarantees%20in%20such%20systems%20is%20outside%20of%20the%20scope%20of%20OTLP) across intermediaries are outside its scope. Clients may re-send data after a broken connection, creating duplicates ([OTLP, Duplicate data](https://opentelemetry.io/docs/specs/otlp/#duplicate-data)), so deduplicate on the event ID.
- **Syslog.** OWASP recommends a standard event format and a secure transport such as syslog over TLS ([OWASP, Where to record event data](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#where-to-record-event-data)). RFC 5424 carries fields as structured data elements ([RFC 5424, Section 6.3](https://datatracker.ietf.org/doc/html/rfc5424#section-6.3)). Implementations must support the TLS transport of RFC 5425, and deployments are recommended to use it ([RFC 5424, Section 5.1](https://datatracker.ietf.org/doc/html/rfc5424#section-5.1)). Over UDP, messages may be lost ([RFC 5424, Section 8.5](https://datatracker.ietf.org/doc/html/rfc5424#section-8.5)), and syslog itself gives no confidentiality ([RFC 5424, Section 8.8](https://datatracker.ietf.org/doc/html/rfc5424#section-8.8)).

## Checklist

- One record per tool call and per denied request, with its own event ID.
- User and agent from the validated token, including the full `act` chain.
- `clientInfo`, `serverInfo` and annotations marked as self-reported.
- Tool name from the body or a validated header, decoded.
- Decision, rule, result and trace context on every record.
- No tokens, secrets or raw arguments; structured, escaped output.
- Synchronized UTC clocks, tamper detection and a set retention period.
- OTLP or syslog over TLS, deduplicated by event ID.

## Related guides

- [mcp-gateway](https://github.com/mcp-gateways/mcp-gateway): what an MCP gateway is and the four controls it enforces.
- [agent-identity](https://github.com/mcp-gateways/agent-identity): how standards express agent identity and delegation.
- [mcp-security](https://github.com/mcp-gateways/mcp-security): MCP security risks and the controls for them.
- [best-enterprise-mcp-gateways](https://github.com/mcp-gateways/best-enterprise-mcp-gateways): MCP gateways for organizations, compared on these controls.

## Sources

- MCP specification 2026-07-28: [Base Protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic#_meta), [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#request-metadata), [Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#security-considerations), [Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging#security), [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-handling), [Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices#scope-minimization)
- IETF: [RFC 9068](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2), [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693#section-4.1), [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662#section-2.2), [RFC 5424](https://datatracker.ietf.org/doc/html/rfc5424#section-6.3), [RFC 5848](https://datatracker.ietf.org/doc/html/rfc5848#:~:text=origin%20authentication%2C%20message%20integrity%2C%20replay%20resistance)
- OpenTelemetry: [GenAI semantic conventions v0.1.0, MCP](https://github.com/open-telemetry/semantic-conventions-genai/blob/v0.1.0/docs/gen-ai/mcp.md#spans), [Logs Data Model](https://opentelemetry.io/docs/specs/otel/logs/data-model/#log-and-event-record-definition), [OTLP](https://opentelemetry.io/docs/specs/otlp/#protocol-details)
- OWASP and NIST: [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude), [NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final#:~:text=developing%2C%20implementing%2C%20and%20maintaining%20effective%20log%20management%20practices)

## License

This guide is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [LICENSE](LICENSE).
