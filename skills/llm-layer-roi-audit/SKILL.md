---
name: llm-layer-roi-audit
description: Quantify whether an LLM context compressor, semantic cache, output pruner, or token-reduction proxy is worth keeping. Use when token savings do not match latency, a benchmark seems unrealistic, cache hits may be inherited from the provider, or different operating modes produce contradictory results. Triggers include compression proxy, token savings, headroom, optimization layer, proxy overhead, cache hit rate, latency regression, and benchmark ROI.
---

# LLM Optimization-layer ROI Audit

## Rule zero: test every mode separately

List all modes and quality tiers before benchmarking. A cache-preserving mode and a history-rewriting mode solve different problems and can produce opposite conclusions. Put the mode in the first column of every result table.

Measure answer correctness as well as tokens and latency. Give the direct baseline enough output budget; an artificially starved baseline can make the optimized channel look better.

## Build a realistic workload

Use the actual request shape, not a README demonstration payload. Agent traffic commonly contains:

- Large tool schemas.
- Multiple turns with paired tool calls and tool results.
- A stable reusable prefix.
- A small amount of newly appended content.

Use several representative payloads and report the distribution. Highly repetitive JSON is a best-case input for many compressors and must be labeled as such.

## Run three channels

| Channel | Purpose |
|---|---|
| Direct | Upstream baseline |
| Proxy with optimization disabled | Isolate proxy framework and serialization overhead |
| Proxy with optimization enabled | Measure total cost |

Interpretation:

- Proxy-only ≈ direct: proxy overhead is small.
- Optimized ≈ proxy-only: optimization is cheap but may save little.
- Proxy-only ≫ direct: the proxy itself dominates the regression.
- Direct and optimized differ in tokens: the selected mode actually rewrites the request.

Use the same model, parameters, workload, and correctness check in every channel. Warm each channel before collecting samples and report medians, means, and maximums.

## Prevent response-cache contamination

Change a nonce in every repeated request or disable response caching explicitly. Very low latency can indicate that the upstream was never called. Record request IDs and cache-related response fields when available.

## Separate token savings from money savings

Inspect provider usage details such as `prompt_tokens_details.cached_tokens` or an equivalent field. Run at least two rounds per channel to observe prefix caching.

If the direct channel already has high cache hits, a proxy's cache-hit metric may be inherited rather than created by the proxy. Rewriting history can also destroy a stable prefix and increase cost despite reducing raw tokens.

Report raw prompt tokens, cached tokens, estimated input cost under the actual pricing model, optimization latency, and total wall-clock latency as separate measures.

## Inspect long-term traffic

Aggregate real request logs when available. Calculate:

- Compression-ratio distribution, not only the best case.
- Optimization-time median, mean, and maximum.
- Optimization time as a share of total request latency.
- Calls and cumulative time for each compressor.
- Token reduction per compressor and per unit of added latency.
- Correctness failures and fallback rates.

A component that runs frequently, costs substantial time, and saves little should be disabled unless it serves another necessary function.

## Decision

Keep correctness fixes or protocol compatibility separately from optional optimization. Make expensive optimizers switchable and default to the measured best operating mode. Record which claim was tested, which workload and mode produced the result, and which earlier assumption was disproved.

## Minimum report

Include mode, workload shape, sample count, model, prompt tokens, cached tokens, correctness, cold/warm latency, proxy-only overhead, optimization overhead, estimated monetary effect, cache contamination controls, and long-term distribution. Never present a single best-case compression ratio as the overall ROI.
