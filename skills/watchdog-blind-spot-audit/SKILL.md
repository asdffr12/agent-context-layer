---
name: watchdog-blind-spot-audit
description: Audit resident watchdogs, scheduled repairs, and self-healing automation for silent failures and false-green decisions. Use when a service remains broken despite successful task runs, recovery scripts damage healthy work, two scripts disagree, probes report healthy without testing real data, or a watchdog stops producing logs. Triggers include watchdog, self-healing, silent failure, false green, stale timer, maintenance lock, probe blind spot, and recovery loop.
---

# Watchdog Blind-spot Audit

## Start with four different times

For each guard, label every decision as driven by a planned deadline, last confirmed health, last observed progress, or current real state. Do not treat one as evidence for another.

A resource can fail before its planned expiry. A progress timestamp can belong to a previous task. A failed probe produces "unknown", not "zero progress". A cached inventory entry does not prove current reachability.

## High-risk blind spots

### Time-driven early exit

Reject logic that skips all checks merely because planned time remains. Add a state-driven branch that handles an already stopped, missing, or invalid resource immediately.

### Unknown becomes zero or unhealthy

When byte counts, process state, health responses, or filesystem listings cannot be read, record `probe-blind` and wait for the next round. Do not kill, restart, or roll back based on an unreadable measurement.

### Stale progress across task changes

List every `*_at` state key and document who writes it, who reads it, and when a new task resets it. Reset progress state when the task identity changes, but preserve fields that also serve as cooldown keys.

### Competing automation

When one script intentionally stops a service for maintenance, every other guard must yield. Use a shared maintenance lock with an owner, creation time, TTL fallback, and cleanup on all normal exit paths. A checker that sees an active lock must take no destructive action.

### Semantic failure after successful generation

Syntax checks are insufficient for generated scripts and configs. Read the generated artifact back and assert key semantic facts such as the executable path, module invocation, required arguments, and target port. Fail before deployment when those facts are wrong.

### Probe tests the wrapper, not the implementation

Ask where the claimed capability is actually implemented. Inspect the implementation module, shared library, or backend rather than relying on an entry-point string or CLI flag. Require hard evidence such as a working call, function symbol, or valid protocol response.

### Existence mistaken for usability

Use graded probes:

1. Existence: process, drive letter, port, or file exists.
2. Availability: a real read, list, authentication, or health operation succeeds.
3. Business operation: the exact user-facing path succeeds.

Destructive recovery should require at least availability evidence. Existence is only a coarse precheck.

## Subprocess and loop safety

For every subprocess call in a resident guard, require an explicit stdin source and timeout. In windowless or service environments, inherited stdin can block forever. Wrap cleanup, switching, and restart branches so one failure cannot stop future heartbeats.

Every loop must write timestamped evidence that it ran. A successful scheduler result with no new log is not proof of health. Prefer platform scheduling for periodic work when the host may reap long-lived background processes.

Prevent duplicate instances with identity checks, not merely port checks. Account for orphaned child processes when replacing a service.

## Recovery escalation

A polite restart may be ignored while the scheduler still reports its task instance as running. After a service is proven down and ordinary retries fail, use an explicit escalation path appropriate to the platform: end the stuck task instance, identify the port owner, stop that exact process, relaunch, and verify the business endpoint.

Gate escalation behind confirmed failure and exhausted normal retries. Never apply it to a service that may be handling a long request.

## Offline regression cases

Name tests after the incident shape. Assert both the required action and the forbidden action.

```text
PASS early expiry + confirmed stopped resource -> recover immediately
PASS unreadable progress probe -> do not kill; wait for next round
PASS new task identity + old progress timestamp -> reset progress timer
PASS active maintenance lock -> do not restart
PASS stale generated executable path -> reject before deployment
PASS one corrupt replica -> repair from valid peer
PASS both replicas corrupt -> fail closed
```

## Report

Return a branch inventory showing each decision's driving signal, all state keys and reset owners, subprocess timeout/stdin coverage, probe depth, duplicate-instance controls, recovery escalation gates, missing heartbeats, and offline regression results. Separate independent events from causal chains; do not infer a timeline from adjacent file timestamps alone.
