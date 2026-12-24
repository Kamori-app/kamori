# ADR 0003: Signed encrypted operation log

Status: accepted

## Decision

Clients append canonical, device-signed encrypted envelopes with client-chosen
stream and operation identifiers. The server verifies admission and assigns an
atomic monotonic per-space sequence. MVP PIM payloads use versioned domain
operations; future document CRDT changes are separate codecs.

Operation identifiers are random. A stream identifier names one item and is
chosen by the client that creates it. Mobile uses a random one. Web derives it
from the random identifier of the item's first operation. The desktop DAV bridge
derives it from the space identifier and the DAV resource name (UUIDv5), so new
resources with the same name in a space get the same stream.

The stable single-parent PIM operation type carries its own field-schema
version. Schema 1 remains readable; schema 2 adds typed date/instant/zoned-time
records, multi-value records, reminders, recurrence, and richer task, event,
and contact fields. The Rust parser/materializer is the canonical lossless
iCalendar/vCard adapter and does not make DAV the data model.

## Consequences

Retries are idempotent, server sequence is only a transport cursor, semantic
metadata remains encrypted, and the storage layer is not coupled to DAV or a
specific CRDT.

The server sees stream identifiers in the clear, so it can count the items of a
space and tell which operations belong to one item. For a stream created by the
DAV bridge it can also confirm a guessed resource name, because it knows the
space identifier and the derivation uses no secret. DAV clients usually name a
resource after its UID. A random UID cannot be guessed; the UID of an invitation
or of a published calendar is known to others.
