# Kaspa EDI Transport: AS2/AS3 Service SDK Implementation Plan

## Executive Summary

This plan describes how to build an SDK and service that replaces the HTTP/HTTPS transport layer of AS2 (and the FTP layer of AS3) with **Kaspa BlockDAG Layer 1 transactions**, while preserving the full security semantics of AS2/AS3: S/MIME encryption, digital signatures, X.509 certificates, MDN receipts, and non-repudiation. EDI messages (EDIFACT, X12) for logistics use cases are the primary payload type.

The **Kasia messaging app** has already proven that encrypted, compressed peer-to-peer messaging over Kaspa L1 transactions is viable. This project extends that concept to enterprise EDI with the compliance, auditability, and non-repudiation guarantees that AS2/AS3 provide.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Protocol Design: KAS-EDI](#2-protocol-design-kas-edi)
3. [Phase 1: Core Kaspa Transport Layer](#3-phase-1-core-kaspa-transport-layer)
4. [Phase 2: AS2/AS3 Security Layer](#4-phase-2-as2as3-security-layer)
5. [Phase 3: EDI Message Handling](#5-phase-3-edi-message-handling)
6. [Phase 4: MDN Receipt Mechanism](#6-phase-4-mdn-receipt-mechanism)
7. [Phase 5: Trading Partner Management](#7-phase-5-trading-partner-management)
8. [Phase 6: SDK API & Service Layer](#8-phase-6-sdk-api--service-layer)
9. [Phase 7: Monitoring, Logging & Compliance](#9-phase-7-monitoring-logging--compliance)
10. [Phase 8: Testing & Certification](#10-phase-8-testing--certification)
11. [Phase 9: Management Dashboard & UI](#11-phase-9-management-dashboard--ui)
12. [Phase 10: Job Orchestration & Multi-Partner Scheduling](#12-phase-10-job-orchestration--multi-partner-scheduling)
13. [Phase 11: I/O Integration Layer (File, NiFi, Kafka, Flink)](#13-phase-11-io-integration-layer-file-nifi-kafka-flink)
14. [Technical Challenges & Solutions](#14-technical-challenges--solutions)
15. [Technology Stack](#12-technology-stack)
16. [Appendix: AS2 vs KAS-EDI Comparison](#16-appendix-as2-vs-kas-edi-comparison)

---

## 1. Architecture Overview

### High-Level Component Diagram

```
+==========================================================================================+
|                              Management & Operations Layer                                |
|                                                                                          |
|  +-------------------------+  +----------------------------+  +------------------------+ |
|  | Dashboard UI (React)    |  | Job Orchestrator           |  | Certificate Monitor    | |
|  | - Partner management    |  | - Job scheduling (cron)    |  | - Expiry alerts        | |
|  | - Message explorer      |  | - Multi-partner balancing  |  | - Auto-rotation        | |
|  | - Certificate lifecycle |  | - Retry / dead-letter      |  | - Health dashboard     | |
|  | - Real-time monitoring  |  | - Concurrency control      |  | - Notification engine  | |
|  +------------+------------+  +-------------+--------------+  +-----------+------------+ |
|               |                             |                             |               |
+==========================================================================================+
                |                             |                             |
+==========================================================================================+
|                               I/O Integration Layer                                      |
|                                                                                          |
|  +------------------+  +------------------+  +------------------+  +------------------+  |
|  | File Watcher     |  | Kafka Bridge     |  | REST API         |  | NiFi / External  |  |
|  | inbox/ outbox/   |  | kafkajs producer |  | Fastify          |  | via InvokeHTTP   |  |
|  | sent/ failed/    |  | & consumer       |  | endpoints        |  | or Kafka topics  |  |
|  +--------+---------+  +--------+---------+  +--------+---------+  +--------+---------+  |
|           |                     |                      |                     |            |
+==========================================================================================+
                |                             |
+==========================================================================================+
|                                   KAS-EDI SDK Core                                       |
|                                                                                          |
|  +-------------------+    +-------------------+    +----------------------------------+  |
|  | EDI Message       |    | AS2/AS3 Security  |    | Trading Partner Registry         |  |
|  | Handler           |    | Engine            |    | - Profiles & capabilities        |  |
|  | - X12 Parser      |    | - S/MIME Encrypt  |    | - Certificates (sign + encrypt)  |  |
|  | - EDIFACT Parser  |    | - Digital Sign    |    | - On-chain handshake protocol    |  |
|  | - Validation      |    | - X.509 Certs     |    | - Address <-> Partner ID mapping |  |
|  | - Translation     |    | - MIC Calc        |    +----------------------------------+  |
|  +--------+----------+    +--------+----------+                                          |
|           |                        |                                                     |
|  +--------v------------------------v---------------------------------------------------+ |
|  |                         Protocol Layer (KAS-EDI)                                    | |
|  |  - Message Framing & Chunking          - MDN Request/Response Protocol              | |
|  |  - Envelope Construction               - Message Reassembly & Ordering              | |
|  +-------------------------------------+----------------------------------------------+ |
|                                        |                                                 |
|  +-------------------------------------v----------------------------------------------+  |
|  |                          Kaspa Transport Adapter                                   |  |
|  |  - Wallet Management (send/receive)    - Transaction Monitor (incoming detection)  |  |
|  |  - Transaction Builder (payload embed) - UTXO Management & Fee Estimation          |  |
|  +-------------------------------------+----------------------------------------------+  |
|                                        |                                                 |
+==========================================================================================+
                                         |
                           +-------------v--------------+
                           |     Kaspa Network (L1)      |
                           |     BlockDAG ~10 BPS        |
                           |     ~1s confirmation         |
                           |     ~10s finality            |
                           +-----------------------------+
```

### Design Principles

1. **Protocol Compatibility**: Maintain semantic equivalence with AS2/AS3 -- same security guarantees, same non-repudiation, same MDN receipts
2. **Decentralization**: No central server; trading partners communicate directly via Kaspa transactions
3. **Immutable Audit Trail**: Every message exchange is permanently recorded on the BlockDAG
4. **Modular Architecture**: Each layer is independently testable and replaceable
5. **Kasia-Informed**: Learn from Kasia's proven approach to encrypted messaging on Kaspa
6. **Operations-First**: Production EDI demands monitoring, alerting, and management UI from day one
7. **Integration-Native**: Service must plug into existing data pipelines (files, Kafka, NiFi, Flink) without requiring partners to change their internal systems
8. **Multi-Tenancy & Job Isolation**: Many trading partner connections run concurrently; each is an independent, observable, manageable unit of work

---

## 2. Protocol Design: KAS-EDI

### 2.1 Protocol Identifier

Define a unique protocol identifier to distinguish KAS-EDI transactions from other Kaspa transactions (similar to how Kasia and Kasplex identify their own protocol messages).

```
Protocol Magic Bytes: 0x4B454449 ("KEDI")
Protocol Version:     0x01
```

### 2.2 Message Envelope Format

Every KAS-EDI message embedded in a Kaspa transaction payload follows this structure:

```
+---------------------------------------------------+
| KAS-EDI Envelope                                   |
+---------------------------------------------------+
| Magic (4 bytes): 0x4B454449                        |
| Version (1 byte): 0x01                             |
| Message Type (1 byte):                             |
|   0x01 = EDI Payload                               |
|   0x02 = MDN Receipt                               |
|   0x03 = Handshake / Partner Registration           |
|   0x04 = Certificate Exchange                       |
|   0x05 = Chunk (part of multi-tx message)           |
|   0x06 = Ping / Heartbeat                           |
| Flags (1 byte):                                    |
|   Bit 0: Encrypted (1=yes)                         |
|   Bit 1: Signed (1=yes)                            |
|   Bit 2: Compressed (1=yes)                        |
|   Bit 3: Chunked (1=yes, multi-transaction)        |
|   Bit 4: MDN Requested (1=yes)                     |
|   Bit 5: Synchronous MDN (1=sync, 0=async)        |
|   Bit 6-7: Reserved                                |
| Sender ID (32 bytes): Kaspa address hash           |
| Recipient ID (32 bytes): Kaspa address hash        |
| Message ID (16 bytes): UUID v4                     |
| Timestamp (8 bytes): Unix epoch ms                 |
| Chunk Info (if chunked):                           |
|   Total Chunks (2 bytes)                           |
|   Chunk Index (2 bytes)                            |
|   Parent Message ID (16 bytes)                     |
| Content-Type (2 bytes): enum                       |
|   0x0001 = EDIFACT                                 |
|   0x0002 = X12                                     |
|   0x0003 = XML                                     |
|   0x0004 = JSON                                    |
|   0x0005 = CSV                                     |
|   0x0006 = Binary                                  |
|   0x0007 = MDN                                     |
| Payload Length (4 bytes)                            |
| Payload (variable): S/MIME encrypted+signed data   |
| MIC Hash (32 bytes): SHA-256 of original payload   |
+---------------------------------------------------+
```

### 2.3 Transaction Mapping

Each KAS-EDI message maps to Kaspa transactions as follows:

| KAS-EDI Concept | Kaspa Transaction Element |
|---|---|
| Sender identity | Sending wallet address (input UTXOs) |
| Recipient identity | Receiving wallet address (output) |
| Message payload | Transaction `Payload` field |
| Message timestamp | Transaction timestamp + envelope timestamp |
| Delivery confirmation | Transaction inclusion in BlockDAG |
| MDN receipt | Separate return transaction from receiver to sender |
| Non-repudiation of origin | Digital signature in S/MIME envelope + Kaspa tx signature |
| Non-repudiation of receipt | Signed MDN transaction on-chain |
| Immutable audit trail | BlockDAG permanence |

### 2.4 Addressing Scheme

Trading partners are identified by their **Kaspa wallet addresses**. A mapping layer associates:

```
Trading Partner Profile:
  - AS2-ID / Partner Name (human-readable)
  - Kaspa Address (on-chain identity)
  - X.509 Signing Certificate (public key)
  - X.509 Encryption Certificate (public key)
  - Supported EDI Standards (EDIFACT, X12, etc.)
  - Supported Message Types (ORDERS, DESADV, INVOIC, etc.)
```

---

## 3. Phase 1: Core Kaspa Transport Layer

**Goal**: Build the foundational layer that sends and receives arbitrary data via Kaspa transactions.

### 3.1 Wallet Management Module

**Functionality to build:**

- **Wallet Creation**: Generate new Kaspa wallets (keypairs) for the service
- **Wallet Import**: Import existing wallets via mnemonic/private key
- **Balance Management**: Track KAS balance, ensure sufficient funds for operations
- **Address Derivation**: Support HD wallet paths for separating trading partner channels
- **UTXO Management**: Track and select UTXOs for transaction construction

**Key dependencies:**
- Kaspa WASM SDK (`kaspa-wasm`) or Rusty Kaspa RPC client
- BIP-32/BIP-39 for HD wallet derivation

### 3.2 Transaction Builder

**Functionality to build:**

- **Payload Embedding**: Construct transactions with arbitrary data in the `Payload` field
- **Multi-Output Transactions**: Send to recipient address + embed payload
- **Fee Estimation**: Calculate required fees based on payload size
- **Transaction Signing**: Sign transactions with the sender's private key
- **Broadcast**: Submit signed transactions to the Kaspa network via RPC

**Implementation details:**
```
Transaction Structure:
  Input:  sender UTXO(s)
  Output: [recipient_address, dust_amount]  // identifies the recipient
  Output: [change_address, remaining_KAS]   // change back to sender
  Payload: [KAS-EDI envelope bytes]         // the message data
```

### 3.3 Transaction Monitor / Listener

**Functionality to build:**

- **Address Monitoring**: Watch specific Kaspa addresses for incoming transactions
- **Payload Extraction**: Parse incoming transactions and extract `Payload` data
- **Protocol Filtering**: Identify KAS-EDI transactions by magic bytes, ignore others
- **Event Emission**: Emit events when KAS-EDI messages are received
- **Confirmation Tracking**: Track transaction confirmations for delivery assurance

**Two approaches (implement both):**

1. **Polling Mode**: Periodically query Kaspa RPC for new transactions to monitored addresses
2. **Subscription Mode**: Use Kaspa's WebSocket/gRPC notification system for real-time monitoring

### 3.4 Connection to Kaspa Network

**Functionality to build:**

- **RPC Client**: Connect to Kaspa node via gRPC (Rusty Kaspa) or wRPC
- **Node Discovery**: Support configurable node endpoints (self-hosted or public)
- **Connection Pooling**: Maintain reliable connections with failover
- **Network Selection**: Support mainnet, testnet, and simnet for development

### 3.5 Deliverables

| Component | Description |
|---|---|
| `KaspaWallet` | Wallet creation, import, balance, UTXO management |
| `TransactionBuilder` | Construct and sign transactions with payload data |
| `TransactionMonitor` | Watch addresses, extract payloads, emit events |
| `KaspaRpcClient` | Network communication with Kaspa nodes |
| Unit tests | Full coverage of transaction construction and payload round-trip |

---

## 4. Phase 2: AS2/AS3 Security Layer

**Goal**: Implement the full S/MIME security stack that AS2/AS3 require, operating on data *before* it is embedded in Kaspa transactions.

### 4.1 X.509 Certificate Management

**Functionality to build:**

- **Certificate Generation**: Create self-signed X.509 certificates (standard practice in AS2)
- **Certificate Storage**: Secure local keystore for private keys + partner public certificates
- **Certificate Import/Export**: Import partner certificates (PEM, DER, PKCS#12)
- **Certificate Validation**: Check expiry, revocation (CRL/OCSP), chain of trust
- **Certificate Rotation**: Support certificate updates with partner notification
- **On-Chain Certificate Exchange**: Use KAS-EDI message type `0x04` to exchange certificates via Kaspa transactions

**Key implementation notes:**
- Support RSA 2048/4096 and optionally ECDSA P-256/P-384 key pairs
- Separate signing and encryption certificates (common AS2 practice)
- Certificate fingerprints stored in trading partner profiles

### 4.2 S/MIME Encryption Engine

**Functionality to build:**

- **Envelope Encryption**: Encrypt message payload using recipient's public key
  - AES-256-CBC or AES-256-GCM as content encryption algorithm
  - RSA-OAEP for key wrapping
- **Envelope Decryption**: Decrypt received messages using own private key
- **Compression** (optional, before encryption):
  - zlib compression (standard in AS2)
  - Reduces payload size, critical for on-chain efficiency
- **S/MIME Structure**: Generate proper CMS/PKCS#7 `EnvelopedData` structures

**Processing pipeline (sender side):**
```
Original EDI Payload
  -> Compress (zlib)
  -> Sign (sender's private key) -> SignedData
  -> Encrypt (recipient's public key) -> EnvelopedData
  -> Embed in KAS-EDI envelope
  -> Embed in Kaspa transaction payload
```

**Processing pipeline (receiver side):**
```
Kaspa transaction payload
  -> Extract KAS-EDI envelope
  -> Decrypt (own private key) -> SignedData
  -> Verify Signature (sender's public key)
  -> Decompress (zlib)
  -> Original EDI Payload
```

### 4.3 Digital Signature Engine

**Functionality to build:**

- **Message Signing**: Sign payloads using sender's private key
  - RSA-SHA256 or RSA-SHA512
  - Generate CMS/PKCS#7 `SignedData` structures
- **Signature Verification**: Verify received signatures against sender's public certificate
- **MIC Calculation**: Compute Message Integrity Check hash (SHA-256) of the original payload
  - The MIC is critical for MDN receipts and non-repudiation

### 4.4 Dual Non-Repudiation

AS2's non-repudiation is preserved and *enhanced* by the blockchain:

| Non-Repudiation Type | Traditional AS2 | KAS-EDI |
|---|---|---|
| **Non-Repudiation of Origin (NRO)** | S/MIME signature on message | S/MIME signature + Kaspa transaction signature (double proof) |
| **Non-Repudiation of Receipt (NRR)** | Signed MDN returned via HTTP | Signed MDN as on-chain Kaspa transaction (immutable proof) |
| **Audit Trail** | Stored locally by each party | Permanently on BlockDAG (tamper-proof, independently verifiable) |

### 4.5 Deliverables

| Component | Description |
|---|---|
| `CertificateManager` | X.509 cert generation, storage, import, validation, rotation |
| `SmimeEncryptor` | S/MIME encryption/decryption with CMS EnvelopedData |
| `SmimeSigner` | S/MIME signing/verification with CMS SignedData |
| `MicCalculator` | SHA-256 MIC computation for MDN verification |
| `CompressionEngine` | zlib compress/decompress for payload size optimization |
| `SecurityPipeline` | Orchestrates compress -> sign -> encrypt -> envelope flow |
| Unit tests | Round-trip encrypt/decrypt, sign/verify, MIC match tests |

---

## 5. Phase 3: EDI Message Handling

**Goal**: Parse, validate, generate, and translate EDI messages for logistics use cases.

### 5.1 EDIFACT Support

**Message types to support (logistics focus):**

| Message | Code | Description |
|---|---|---|
| Purchase Order | ORDERS | Buyer sends order to supplier |
| Order Response | ORDRSP | Supplier confirms/rejects order |
| Despatch Advice | DESADV | Shipping notification with tracking info |
| Receiving Advice | RECADV | Confirmation of goods receipt |
| Invoice | INVOIC | Request for payment |
| Delivery Forecast | DELFOR | Approximate supply plan |
| Delivery Just-in-Time | DELJIT | Exact shipping schedule (next 24h) |
| Transport Instruction | IFTMIN | Shipping instructions to carrier |
| Acknowledgement | APERAK | Functional acknowledgement |

**Functionality to build:**

- **EDIFACT Parser**: Parse UNA/UNB/UNH segment structure into structured objects
- **EDIFACT Generator**: Generate valid EDIFACT messages from structured data
- **EDIFACT Validator**: Validate against message-type-specific segment rules
- **Segment Library**: Define segment structures for each supported message type

### 5.2 X12 Support

**Message types to support (logistics focus):**

| Transaction Set | Code | Description |
|---|---|---|
| Purchase Order | 850 | Buyer sends order to supplier |
| Purchase Order Ack | 855 | Supplier confirms/rejects order |
| Advance Ship Notice | 856 | Shipping notification |
| Invoice | 810 | Request for payment |
| Planning Schedule | 830 | Delivery forecast |
| Shipping Schedule | 862 | JIT delivery schedule |
| Motor Carrier Load Tender | 204 | Transport instruction |
| Functional Ack | 997 | Receipt acknowledgement |

**Functionality to build:**

- **X12 Parser**: Parse ISA/GS/ST envelope structure into structured objects
- **X12 Generator**: Generate valid X12 transaction sets from structured data
- **X12 Validator**: Validate against transaction-set-specific segment rules

### 5.3 EDI Translation Layer

**Functionality to build:**

- **Internal Canonical Format**: Define a JSON-based internal representation for each logistics message type
- **EDIFACT <-> Canonical**: Bidirectional translation
- **X12 <-> Canonical**: Bidirectional translation
- **JSON/XML <-> Canonical**: Support modern formats alongside traditional EDI

This allows trading partners using different EDI standards to interoperate.

### 5.4 Deliverables

| Component | Description |
|---|---|
| `EdifactParser` | Parse EDIFACT messages into structured objects |
| `EdifactGenerator` | Generate EDIFACT messages from structured data |
| `EdifactValidator` | Validate EDIFACT messages against segment rules |
| `X12Parser` | Parse X12 transaction sets into structured objects |
| `X12Generator` | Generate X12 transaction sets from structured data |
| `X12Validator` | Validate X12 transactions against segment rules |
| `EdiTranslator` | Translate between EDIFACT, X12, and canonical JSON |
| `CanonicalModels` | TypeScript interfaces for each logistics message type |
| Unit tests | Parse/generate/validate round-trip for each message type |

---

## 6. Phase 4: MDN Receipt Mechanism

**Goal**: Implement Message Disposition Notifications as on-chain Kaspa transactions, providing immutable proof of receipt.

### 6.1 MDN Generation

When a KAS-EDI message is received and successfully processed, the receiver generates an MDN:

```
MDN Payload Structure:
  - Original Message ID (16 bytes): references the received message
  - Disposition: "automatic-action/MDN-sent-automatically; processed"
  - MIC Hash (32 bytes): SHA-256 of the received (decrypted, decompressed) payload
  - MIC Algorithm: SHA-256
  - Reporting UA: receiver's KAS-EDI identifier
  - Final Recipient: receiver's Kaspa address
  - Original Recipient: from the original message envelope
  - Status: processed | failed | error
  - Error Detail: (if failed) human-readable error description
```

### 6.2 MDN Signing & Transmission

1. The MDN payload is **signed** with the receiver's private key (S/MIME SignedData)
2. The signed MDN is wrapped in a KAS-EDI envelope with message type `0x02`
3. The envelope is embedded in a **return Kaspa transaction** from the receiver to the sender
4. The transaction is broadcast to the Kaspa network

### 6.3 MDN Verification

When the original sender receives the MDN transaction:

1. Extract KAS-EDI envelope, verify message type is `0x02` (MDN)
2. Verify the S/MIME signature using the receiver's public certificate
3. Compare the MIC hash in the MDN against the MIC of the original sent payload
4. If MIC matches and signature is valid: **non-repudiation of receipt is established**
5. Store the MDN transaction ID as proof of delivery (immutable on-chain reference)

### 6.4 MDN Modes

| Mode | Traditional AS2 | KAS-EDI |
|---|---|---|
| **Synchronous** | Same HTTP response | Next available Kaspa transaction (typically ~1-2 seconds) |
| **Asynchronous** | Separate HTTP callback | Separate Kaspa transaction (can be delayed) |

In practice, since Kaspa transactions confirm in ~1 second, the distinction between sync and async MDN is less significant than in AS2. However, the protocol supports both for semantic compatibility.

### 6.5 Negative MDN (Error Handling)

If the receiver cannot process the message (decryption failure, invalid signature, malformed EDI), a **negative MDN** is sent:

```
Disposition: "automatic-action/MDN-sent-automatically; failed/error"
Error: "decryption-failed" | "signature-invalid" | "edi-validation-error" | ...
```

### 6.6 Deliverables

| Component | Description |
|---|---|
| `MdnGenerator` | Generate MDN payloads with MIC, disposition, and metadata |
| `MdnSigner` | Sign MDN with receiver's private key |
| `MdnVerifier` | Verify MDN signature and MIC against original message |
| `MdnTracker` | Track pending MDNs, handle timeouts, retry logic |
| `MdnStore` | Persist MDN records with on-chain transaction references |
| Unit tests | Full MDN round-trip: send message -> receive -> generate MDN -> verify |

---

## 7. Phase 5: Trading Partner Management

**Goal**: Manage the identities, certificates, and capabilities of trading partners.

### 7.1 Partner Profile

Each trading partner has a profile containing:

```typescript
interface TradingPartner {
  // Identity
  partnerId: string;            // Human-readable AS2-style ID
  partnerName: string;          // Organization name
  kaspaAddress: string;         // On-chain identity

  // Certificates
  signingCertificate: X509Certificate;     // Partner's public signing cert
  encryptionCertificate: X509Certificate;  // Partner's public encryption cert

  // Capabilities
  supportedStandards: ('EDIFACT' | 'X12' | 'XML' | 'JSON')[];
  supportedMessageTypes: string[];  // e.g., ['ORDERS', 'DESADV', 'INVOIC']

  // Protocol Settings
  requestMdn: boolean;
  signedMdn: boolean;
  encryptionAlgorithm: string;  // e.g., 'AES-256-GCM'
  signingAlgorithm: string;     // e.g., 'RSA-SHA256'
  compressionEnabled: boolean;

  // State
  status: 'active' | 'suspended' | 'pending';
  lastActivity: Date;
  handshakeCompleted: boolean;
}
```

### 7.2 Partner Discovery & Handshake

**On-chain partner handshake protocol:**

1. **Initiation**: Partner A sends a KAS-EDI handshake transaction (type `0x03`) to Partner B's known Kaspa address containing:
   - Partner A's profile metadata
   - Partner A's public signing certificate
   - Partner A's public encryption certificate
   - Supported capabilities

2. **Acceptance**: Partner B sends back a handshake response containing the same information

3. **Verification**: Both parties verify received certificates and store partner profiles

4. **Ready**: Both partners can now exchange EDI messages

### 7.3 Certificate Rotation

When a partner needs to update their certificate:

1. Send a certificate exchange message (type `0x04`) with the new certificate
2. Include a transition period where both old and new certificates are accepted
3. Partner acknowledges the new certificate via MDN
4. Old certificate is deprecated after the transition period

### 7.4 Deliverables

| Component | Description |
|---|---|
| `PartnerRegistry` | CRUD operations for trading partner profiles |
| `HandshakeProtocol` | On-chain partner discovery and capability exchange |
| `CertificateExchange` | On-chain certificate exchange and rotation |
| `PartnerStore` | Persistent storage for partner profiles (local DB) |
| Unit tests | Handshake flow, certificate rotation, partner lookup |

---

## 8. Phase 6: SDK API & Service Layer

**Goal**: Expose a clean developer-facing API and a standalone service mode.

### 8.1 SDK API (Library Mode)

The SDK is usable as a library in Node.js/TypeScript applications:

```typescript
// Initialize the KAS-EDI client
const client = new KasEdiClient({
  wallet: { mnemonic: '...' },         // or privateKey, or keystore path
  kaspaNetwork: 'mainnet',              // 'mainnet' | 'testnet' | 'simnet'
  kaspaNodeUrl: 'grpc://localhost:16110',
  certificates: {
    signing: { cert: '...pem', key: '...pem' },
    encryption: { cert: '...pem', key: '...pem' },
  },
  partnerId: 'MY-COMPANY-AS2-ID',
  storage: { type: 'sqlite', path: './kas-edi.db' },
});

// Register a trading partner
await client.registerPartner({
  partnerId: 'PARTNER-AS2-ID',
  kaspaAddress: 'kaspa:qr...',
  signingCert: '...pem',
  encryptionCert: '...pem',
});

// Send an EDI message
const result = await client.sendMessage({
  to: 'PARTNER-AS2-ID',
  contentType: 'EDIFACT',
  payload: edifactMessageString,
  requestMdn: true,
  sign: true,
  encrypt: true,
  compress: true,
});

console.log(result.messageId);      // UUID
console.log(result.transactionId);  // Kaspa tx ID(s)

// Wait for MDN
const mdn = await client.waitForMdn(result.messageId, { timeout: 30000 });
console.log(mdn.disposition);       // 'processed'
console.log(mdn.micVerified);       // true

// Listen for incoming messages
client.on('message', async (message) => {
  console.log(message.from);        // sender's partner ID
  console.log(message.contentType); // 'EDIFACT'
  console.log(message.payload);     // decrypted EDI content
  console.log(message.signed);      // true
  console.log(message.signatureValid); // true
  // MDN is sent automatically if configured
});

// Listen for incoming MDNs
client.on('mdn', (mdn) => {
  console.log(mdn.originalMessageId);
  console.log(mdn.disposition);
  console.log(mdn.micVerified);
});
```

### 8.2 REST API (Service Mode)

For integration with existing systems, the SDK also runs as a standalone HTTP service:

```
POST   /api/v1/messages              - Send an EDI message
GET    /api/v1/messages              - List sent/received messages
GET    /api/v1/messages/:id          - Get message details + MDN status
GET    /api/v1/messages/:id/mdn      - Get MDN for a specific message

POST   /api/v1/partners              - Register a trading partner
GET    /api/v1/partners              - List trading partners
GET    /api/v1/partners/:id          - Get partner details
PUT    /api/v1/partners/:id          - Update partner profile
DELETE /api/v1/partners/:id          - Remove a trading partner

POST   /api/v1/handshake             - Initiate partner handshake
POST   /api/v1/certificates/rotate   - Rotate own certificates

GET    /api/v1/wallet/balance        - Check KAS balance
POST   /api/v1/wallet/fund           - Generate funding address

GET    /api/v1/health                - Service health check
GET    /api/v1/audit-log             - Query audit trail
```

### 8.3 CLI Tool

A command-line interface for operations and testing:

```bash
# Send an EDI file
kas-edi send --to PARTNER-ID --file ./order.edi --type EDIFACT

# Check message status
kas-edi status --message-id <uuid>

# List trading partners
kas-edi partners list

# Register a partner
kas-edi partners add --id PARTNER-ID --address kaspa:qr... --cert ./partner.pem

# Watch for incoming messages
kas-edi listen

# Export audit log
kas-edi audit --from 2026-01-01 --to 2026-02-19 --format csv
```

### 8.4 Deliverables

| Component | Description |
|---|---|
| `KasEdiClient` | Main SDK entry point, event-driven message handling |
| `RestApiServer` | Express/Fastify HTTP API for service mode |
| `CliTool` | Commander.js-based CLI for operations |
| `MessageStore` | Persistent storage for messages, MDNs, audit log |
| API documentation | OpenAPI/Swagger spec for the REST API |
| SDK documentation | TypeDoc-generated API reference |

---

## 9. Phase 7: Monitoring, Logging & Compliance

**Goal**: Provide enterprise-grade observability and compliance capabilities.

### 9.1 Audit Trail

Every operation is logged with:

- Timestamp
- Operation type (send, receive, MDN sent, MDN received, etc.)
- Message ID
- Partner ID
- Kaspa transaction ID(s)
- Signature verification result
- MIC verification result
- EDI message type and content hash

The on-chain nature of Kaspa provides an **independent, tamper-proof audit trail** that neither trading partner can alter.

### 9.2 Compliance Reporting

- **Non-repudiation report**: For any message, produce a report showing:
  - Sent transaction ID + block hash (proof of sending)
  - MDN transaction ID + block hash (proof of receipt)
  - Both digital signatures and their verification status
  - MIC match confirmation
- **Partner activity report**: Message volumes, success/failure rates per partner
- **Certificate expiry alerts**: Warn before certificates expire

### 9.3 Monitoring

- Transaction confirmation latency metrics
- Message throughput (messages/minute)
- KAS balance monitoring with low-balance alerts
- Failed message/MDN tracking
- Network connectivity health checks

### 9.4 Deliverables

| Component | Description |
|---|---|
| `AuditLogger` | Structured audit log with on-chain references |
| `ComplianceReporter` | Generate non-repudiation and activity reports |
| `MetricsCollector` | Prometheus-compatible metrics export |
| `AlertManager` | Configurable alerts for balance, certs, failures |

---

## 10. Phase 8: Testing & Certification

### 10.1 Test Strategy

| Test Level | Scope |
|---|---|
| **Unit Tests** | Individual components: crypto, parsing, building, validation |
| **Integration Tests** | Multi-component flows: send -> receive -> MDN |
| **End-to-End Tests** | Full flow on Kaspa testnet between two KAS-EDI instances |
| **Interoperability Tests** | Verify that KAS-EDI security layer output is valid S/MIME (verifiable by standard tools like OpenSSL) |
| **Load Tests** | Throughput testing: sustained EDI message exchange rates |
| **Security Audit** | Third-party review of cryptographic implementation |

### 10.2 Testnet Environment

- Deploy on **Kaspa testnet** for all integration and E2E tests
- Create test fixtures for each EDI message type (ORDERS, DESADV, INVOIC, etc.)
- Automated test suite runs against testnet

### 10.3 Compatibility Verification

- Verify S/MIME envelopes can be decrypted/verified by standard tools (OpenSSL, Bouncy Castle)
- Verify EDI output passes validation against standard EDIFACT/X12 validators
- Verify MDN structure matches AS2 MDN format semantics

### 10.4 Deliverables

| Component | Description |
|---|---|
| Test suite | Comprehensive unit, integration, and E2E tests |
| Testnet scripts | Automated testnet deployment and test execution |
| Test fixtures | Sample EDI messages for each supported type |
| Security audit report | Third-party cryptographic review |

---

## 11. Technical Challenges & Solutions

### 11.1 Message Size Limits

**Challenge**: Kaspa transaction payloads have size limits. EDI messages (especially with S/MIME wrapping) can exceed single-transaction capacity.

**Solution: Multi-Transaction Chunking**

```
Large EDI Message (e.g., 50KB after S/MIME encryption)
  -> Compress (zlib) -> ~15KB
  -> Split into chunks of [MAX_PAYLOAD_SIZE] bytes
  -> Each chunk gets a KAS-EDI envelope with:
       Message Type: 0x05 (Chunk)
       Chunk Index: 0, 1, 2, ...
       Total Chunks: N
       Parent Message ID: <original message UUID>
  -> Each chunk sent as a separate Kaspa transaction
  -> Receiver reassembles chunks by Parent Message ID + Chunk Index
  -> MDN sent only after all chunks received and reassembled
```

**Additional size optimization strategies:**
- **Aggressive compression** before encryption (zlib/brotli on EDI text, which compresses very well due to repetitive structure)
- **Hybrid mode** (future): Store large payloads off-chain (IPFS, Arweave) and put only the hash + encryption metadata on-chain
- **Reference mode** (future): Send only a hash on-chain with the encrypted payload available via a traditional channel, using Kaspa purely for non-repudiation

### 11.2 Transaction Costs

**Challenge**: Each transaction costs KAS. High-volume EDI exchange could accumulate costs.

**Analysis**:
- Kasia reports ~0.00001791 KAS per message (~$0.0000015 USD at current prices)
- Even at 1000 EDI messages/day with 5 chunks each = 5000 tx/day = ~0.09 KAS/day
- This is negligible compared to traditional VAN (Value-Added Network) costs of $0.05-$0.25 per kB

**Solution**:
- Pre-fund wallets with sufficient KAS
- Monitor balance and alert when low
- Optimize chunk sizes to minimize transaction count
- Consider batching small messages into fewer transactions

### 11.3 Message Ordering

**Challenge**: Kaspa's BlockDAG processes blocks in parallel. Transaction ordering is eventually consistent but not strictly sequential.

**Solution**:
- Each KAS-EDI envelope includes a **timestamp** and **sequence number**
- Chunked messages use **chunk index** for reassembly ordering
- The protocol layer handles reordering at the application level
- Kaspa's GHOSTDAG consensus provides a deterministic ordering within ~10 seconds

### 11.4 Privacy

**Challenge**: Kaspa is a public blockchain. Transaction metadata (sender/receiver addresses, timing, message sizes) is visible even if payloads are encrypted.

**Solution**:
- **Payload confidentiality**: S/MIME encryption ensures payload content is unreadable without the private key
- **Address rotation**: Use HD wallet derivation to generate fresh addresses per trading partner or per session
- **Stealth addresses** (future): If Kaspa adds stealth address support
- The same privacy model applies to traditional AS2 over the public internet (IP addresses, timing, and message sizes are also observable)

### 11.5 Kaspa Network Pruning

**Challenge**: Kaspa prunes old data. Full transaction history may not be available forever on all nodes.

**Solution**:
- **Local persistence**: All messages, MDNs, and audit records are stored locally in the SDK's database
- **Archive nodes**: Connect to archive nodes that retain full history
- **Proof snapshots**: At delivery confirmation, store the transaction ID, block hash, and Merkle proof as compact non-repudiation evidence
- **Off-chain backup**: Export audit logs periodically

---

## 12. Technology Stack

### Recommended Stack

| Layer | Technology | Rationale |
|---|---|---|
| **Language** | TypeScript (Node.js) | Broad ecosystem, Kaspa WASM SDK support, enterprise adoption |
| **Kaspa Integration** | `kaspa-wasm` (Rusty Kaspa WASM bindings) | Official Kaspa SDK, comprehensive wallet + RPC support |
| **Cryptography** | Node.js `crypto` + `@peculiar/x509` + `pkijs` | S/MIME, X.509, CMS/PKCS#7 support |
| **EDI Parsing** | Custom parsers or `edifact` npm package | EDIFACT segment parsing |
| **HTTP API** | Fastify | High performance, TypeScript-native, schema validation |
| **CLI** | Commander.js | Standard Node.js CLI framework |
| **Database** | SQLite (via `better-sqlite3`) | Embedded, zero-config, portable |
| **Testing** | Vitest | Fast, TypeScript-native test runner |
| **Build** | tsup or esbuild | Fast TypeScript compilation |
| **Package Manager** | pnpm | Fast, disk-efficient |
| **Documentation** | TypeDoc + OpenAPI | API reference generation |

### Project Structure

```
kaspa-AS2-AS3-service-SDK/
├── packages/
│   ├── core/                    # Core protocol + transport
│   │   ├── src/
│   │   │   ├── kaspa/           # Wallet, TxBuilder, TxMonitor, RPC
│   │   │   ├── protocol/        # KAS-EDI envelope, chunking, reassembly
│   │   │   ├── security/        # S/MIME, X.509, signing, encryption
│   │   │   ├── mdn/             # MDN generation, verification, tracking
│   │   │   └── types/           # Shared TypeScript interfaces
│   │   └── tests/
│   ├── edi/                     # EDI parsing, generation, validation
│   │   ├── src/
│   │   │   ├── edifact/         # EDIFACT parser, generator, validator
│   │   │   ├── x12/             # X12 parser, generator, validator
│   │   │   ├── canonical/       # Internal canonical format models
│   │   │   └── translator/      # EDIFACT <-> X12 <-> Canonical
│   │   └── tests/
│   ├── partners/                # Trading partner management
│   │   ├── src/
│   │   │   ├── registry/        # Partner CRUD, profiles
│   │   │   ├── handshake/       # On-chain handshake protocol
│   │   │   └── certificates/    # Certificate exchange + rotation
│   │   └── tests/
│   ├── service/                 # REST API service
│   │   ├── src/
│   │   │   ├── routes/          # API route handlers
│   │   │   ├── middleware/      # Auth, validation, error handling
│   │   │   └── server.ts        # Fastify server setup
│   │   └── tests/
│   └── cli/                     # Command-line interface
│       ├── src/
│       │   └── commands/        # CLI command implementations
│       └── tests/
├── docs/                        # Documentation
│   ├── protocol-spec.md         # KAS-EDI protocol specification
│   ├── api-reference.md         # REST API documentation
│   └── getting-started.md       # Quick start guide
├── examples/                    # Usage examples
│   ├── send-order.ts
│   ├── receive-invoice.ts
│   └── full-flow.ts
├── scripts/                     # Build, test, deploy scripts
├── package.json
├── pnpm-workspace.yaml
├── tsconfig.json
└── README.md
```

---

## 13. Appendix: AS2 vs KAS-EDI Comparison

| Feature | Traditional AS2 (HTTP) | KAS-EDI (Kaspa BlockDAG) |
|---|---|---|
| **Transport** | HTTP/HTTPS | Kaspa L1 transactions |
| **Infrastructure** | AS2 server + HTTPS endpoint | Kaspa wallet + node connection |
| **Encryption** | S/MIME (AES/3DES) | S/MIME (AES-256) -- identical |
| **Signatures** | RSA-SHA256 | RSA-SHA256 -- identical |
| **Certificates** | X.509 | X.509 -- identical |
| **MDN Receipts** | HTTP response or callback | On-chain transaction |
| **Non-Repudiation** | Signed MDN (stored locally) | Signed MDN on immutable BlockDAG |
| **Audit Trail** | Local logs (can be tampered) | On-chain (tamper-proof) |
| **Centralization** | Requires always-on server endpoint | Fully decentralized, no server needed |
| **Latency** | Milliseconds (network RTT) | ~1 second (block confirmation) |
| **Cost** | Server hosting + SSL certs + VAN fees | Minimal KAS per transaction |
| **Availability** | Server downtime = missed messages | BlockDAG stores messages until retrieved |
| **Firewall/NAT** | Complex port forwarding, DMZ setup | No inbound ports needed |
| **IP Whitelisting** | Common requirement | Not applicable |
| **Interoperability** | Drummond-certified implementations | New protocol (requires KAS-EDI on both sides) |

### Key Advantages of KAS-EDI over Traditional AS2

1. **No server infrastructure**: Trading partners don't need to run always-on HTTP servers with public endpoints
2. **No firewall configuration**: No inbound port forwarding, DMZ setup, or IP whitelisting
3. **Immutable audit trail**: Every message exchange is permanently recorded on the BlockDAG -- neither party can deny or alter the record
4. **Enhanced non-repudiation**: On-chain signed MDNs are independently verifiable by any third party
5. **Store-and-forward by default**: If a partner is offline, messages wait on-chain until they come online and scan
6. **Dramatically lower cost**: Kaspa transaction fees vs. VAN subscription fees ($500-$5000/month)
7. **Global accessibility**: Any party with a Kaspa wallet can participate -- no VPN, no dedicated lines

### Limitations to Acknowledge

1. **Message size**: On-chain payload limits require chunking for larger messages
2. **Latency**: ~1-10 seconds vs. sub-second for direct HTTP
3. **Adoption**: Requires both partners to run KAS-EDI (cannot interop with existing AS2 systems without a gateway)
4. **Privacy**: Public blockchain metadata (addresses, timing) is visible
5. **Regulatory**: Some industries may require specific transport protocols by regulation
6. **Kaspa dependency**: Relies on Kaspa network availability and continued development

### Future: Hybrid Gateway

A **gateway service** could bridge traditional AS2 and KAS-EDI:

```
Traditional AS2 Partner <-> AS2/HTTPS <-> KAS-EDI Gateway <-> Kaspa <-> KAS-EDI Partner
```

This would allow gradual adoption without requiring all partners to switch simultaneously.

---

## Implementation Priority & Phasing

| Phase | Components | Priority |
|---|---|---|
| **Phase 1** | Kaspa Transport Layer (wallet, tx builder, monitor) | **Critical** -- foundation |
| **Phase 2** | AS2/AS3 Security Layer (S/MIME, certs, signing) | **Critical** -- core security |
| **Phase 3** | EDI Message Handling (parsers, validators) | **High** -- business logic |
| **Phase 4** | MDN Receipt Mechanism | **High** -- non-repudiation |
| **Phase 5** | Trading Partner Management | **High** -- usability |
| **Phase 6** | SDK API & Service Layer | **Medium** -- developer experience |
| **Phase 7** | Monitoring & Compliance | **Medium** -- enterprise readiness |
| **Phase 8** | Testing & Certification | **Ongoing** -- quality assurance |

Phases 1-2 are the foundation and should be built first. Phases 3-5 can be developed in parallel once the foundation is stable. Phases 6-8 build on top of the complete system.
