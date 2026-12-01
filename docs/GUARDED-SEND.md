# Guarded command completion and observation

`LoxoneConnection.send_websocket_command(uuid, value, *, is_current=None, send_observer=None)` retains its ordinary enqueue-return behaviour when `is_current` is omitted. Existing callers need no changes.

A supplied `is_current` callback must remain true while the command is pending. The guarded call waits for that item's actual socket send to complete within one total 15-second deadline. Ownership, connection generation and deadline are checked after awaited acquisition and encryption preparation. Queue admission is not socket completion; socket completion is not a Miniserver acknowledgement or proof of a physical action.

Cancellation, timeout, connection close and queue discard settle the guarded completion. A potentially sent command must not be automatically replayed on the assumption it was rolled back.

The optional `SendObserver`/`SendObservation` interface provides bounded observation of the send lifecycle without changing the Miniserver receiver protocol. Keep callbacks short and non-blocking; observation is not command authority. See the exported types and `tests/guarded_api` for usage and failure cases.

The client retains ownership of authentication, token/bootstrap state, queueing and encryption. Consumers must not bypass those paths or modify private queue items to manufacture completion. The extension does not combine the Miniserver connection with a separate Audio Server connection.
