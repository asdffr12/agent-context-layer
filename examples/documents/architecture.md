# Architecture — Synthetic Demo Notes

## Write path

Ingestion reads text documents and selected JSONL session messages. Sensitive
filenames and high-confidence credential payloads are skipped. Other text is
redacted before a provenance-linked record is inserted into SQLite.

## Portability path

A tenant export contains canonical JSONL records and a manifest. Verification
checks the record digest, canonical order, record provenance, tenant consistency,
and duplicate identifiers before import.

## Reliability path

Snapshots use content-addressed objects and two local replicas. The doctor
reports damaged objects, verifies manifests, and repairs a single invalid replica
from its valid peer. If both replicas are invalid, repair fails closed.

## Trust boundary

Tenants provide logical separation only. The package does not encrypt the local
database, replace operating-system permissions, or guarantee perfect secret
detection.
