# Project Atlas — Synthetic Demo Notes

Project Atlas is a fictional documentation sample used by the automated demo.

## Goals

- Keep project decisions searchable across tools.
- Preserve the source hash for every imported memory.
- Verify a portable memory pack before importing it.
- Recover a snapshot when one local replica is damaged.

## Current decision

Use a local SQLite store with deterministic JSON records. Exports must remain
readable without the original database or a hosted service.

## Release gate

Run the unit suite and the end-to-end demo before publishing a release.
