# KAS-EDI: Kaspa BlockDAG AS2/AS3 Transport SDK

## Project Overview

SDK replacing AS2/AS3 HTTP/FTP transport with Kaspa BlockDAG L1 transactions for EDI logistics messages. Preserves full AS2 security semantics (S/MIME, X.509, MDN receipts, non-repudiation) while leveraging Kaspa's decentralization and immutability. Inspired by Kasia's proven encrypted messaging approach on Kaspa.

See `IMPLEMENTATION_PLAN.md` for the full architecture and protocol specification.

## Tech Stack

- **Language**: TypeScript (Node.js)
- **Kaspa**: `kaspa-wasm` (Rusty Kaspa WASM bindings) for wallet/transaction/RPC
- **Crypto**: Node.js `crypto`, `@peculiar/x509`, `pkijs` for S/MIME and CMS/PKCS#7
- **API**: Fastify (REST service mode)
- **CLI**: Commander.js
- **DB**: SQLite via `better-sqlite3`
- **Testing**: Vitest
- **Build**: tsup, pnpm workspaces

## Project Structure

Monorepo under `packages/`:
- `core/` - Kaspa transport (wallet, tx builder, tx monitor, RPC) + KAS-EDI protocol (envelope, chunking, reassembly) + security (S/MIME, signing, encryption, certs) + MDN
- `edi/` - EDIFACT and X12 parsers, generators, validators, and canonical JSON translation
- `partners/` - Trading partner registry, on-chain handshake protocol, certificate exchange
- `service/` - Fastify REST API server
- `cli/` - Command-line interface

## Key Protocol Details

- **Protocol magic**: `0x4B454449` ("KEDI") identifies KAS-EDI transactions on-chain
- **Transport**: Data embedded in Kaspa transaction `Payload` field (not OP_RETURN)
- **Security pipeline**: compress (zlib) -> sign (RSA-SHA256) -> encrypt (AES-256 + RSA-OAEP) -> embed in KAS-EDI envelope -> Kaspa tx
- **MDN receipts**: Signed return transactions on-chain providing immutable non-repudiation
- **Chunking**: Large messages split across multiple transactions, reassembled by recipient using Parent Message ID + Chunk Index
- **Addressing**: Trading partners identified by Kaspa wallet addresses mapped to AS2-style partner IDs

## Build & Test Commands

```bash
pnpm install          # Install dependencies
pnpm build            # Build all packages
pnpm test             # Run all tests
pnpm test:e2e         # End-to-end tests (requires Kaspa testnet)
pnpm lint             # Lint all packages
```

## Development Guidelines

- Always compress before encrypting -- EDI text compresses extremely well and on-chain payload size is limited
- Never store private keys in code or config files; use keystore paths or environment variables
- All cryptographic operations must use established libraries (Node.js crypto, pkijs) -- no custom crypto
- S/MIME output must be verifiable by standard tools (OpenSSL) for interoperability validation
- EDI parser output must pass standard EDIFACT/X12 validators
- Test on Kaspa testnet/simnet before mainnet; never hardcode mainnet addresses in tests
- Every message exchange (send, receive, MDN) must be recorded in the local audit log with the on-chain transaction ID
