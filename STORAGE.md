# Conditional Cloud Storage requests

Use `gcs_request.h` from C++20 or build the small POSIX helper. The library
constructs HTTP/1.1 bytes through `httprequest.h`. The caller supplies a short-lived
OAuth access token, sends the bytes over verified HTTPS, and handles the response.
The helper opens no socket. Its output contains the bearer token and any upload.

## Build and verify offline

```sh
g++ -std=c++20 -O2 -Wall -Wextra -I. gcs_request.cpp -o gcs-request
python3 tests/gcs_request_pipe.py ./gcs-request -v
```

The normal CMake build also provides the `gcs_request` interface target,
`gcs-request` executable and `request_framing` test. With Python 3.8 or later
CTest exercises the full helper as `gcs_request_pipe` using synthetic inputs.

## Operations

| C++ call in namespace `gcs` | Helper arguments after `gcs-request` | Result requested from Cloud Storage |
| --- | --- | --- |
| `GetMetadata(bucket, object, token)` | `stat BUCKET OBJECT` | JSON containing generation, size and CRC32C |
| `GetMedia(bucket, object, token)` | `get BUCKET OBJECT` | Current object bytes |
| `GetMedia(bucket, object, token, generation)` | `get BUCKET OBJECT GENERATION` | Object bytes only if the live generation still matches |
| `GetMediaIfNotGeneration(bucket, object, token, generation)` | `get-if-changed BUCKET OBJECT GENERATION` | Object bytes only if the live generation differs (HTTP 304 if unchanged) |
| `PutMedia(bucket, object, token, generation, data)` | `put BUCKET OBJECT GENERATION` | Conditional media POST returning generation, size and CRC32C |
| `DeleteObject(bucket, object, token, generation)` | `delete BUCKET OBJECT GENERATION` | Conditional DELETE removing only the exact positive live generation |

Give the raw UTF-8 object name once. The helper encodes the name as a single path
component or query value, including any slash or literal percent sign. The supported
subset uses flat names of 1–1024 bytes without ASCII control characters. The caller
must supply valid UTF-8 and an existing bucket. Cloud Storage enforces service-specific
naming and namespace rules. Keep identifiers on the command line free of private data.

Generations are canonical nonnegative decimal strings through 9223372036854775807.
A write with `0` creates only if there is no live object. A positive generation
allows a read, replacement, or deletion only while that generation is live.
`get-if-changed` accepts only a positive generation and avoids transferring an
unchanged object body when Cloud Storage responds with HTTP 304 Not Modified.
Every write and delete requires an explicit generation precondition. For a
read-modify-write, request metadata first, use its generation for both the read
and the replacement, and restart from metadata on HTTP 412. If a response is lost,
verify the live contents and generation before retrying. An existing object alone
cannot establish success.

For a snapshot, publish immutable pieces with create-only requests and verify
their contents before conditionally replacing the single manifest. Readers should
verify the referenced data against the committed manifest before importing it.
Keep write access narrow. Reads require `storage.objects.get`, creates require
`storage.objects.create`, and replacements or deletions also require
`storage.objects.delete`. Scope replacement and delete permission to mutable objects
or dedicated cleanup identities.

## Private pipe protocol

Launch the helper directly, with dedicated pipes on stdin and stdout. Supply
one [bearer token](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) of at most
16 KiB followed by one LF byte. Reject embedded line breaks before framing.
For `put`, append 0–16 MiB of binary data. Close stdin for every operation.
These bounds limit in-memory serialization in this helper. For larger objects use
a suitable resumable client or an independently verified multipart design.

```python
import subprocess

def request_bytes(args, token, data=b""):
    if b"\n" in token or b"\r" in token:
        raise ValueError("Expected a single token")
    result = subprocess.run(
        ["/opt/bin/gcs-request", *args], input=token + b"\n" + data,
        capture_output=True, timeout=10, check=True,
    )
    return result.stdout
```

Discard all output on failure. Success means the helper serialized a request.
Send that complete byte string only to `storage.googleapis.com` over TLS with
certificate and hostname verification, bounded timeouts and response sizes.
Disable redirects and request logging. Keep the output away from terminals, files,
traces, the demo socket and any untrusted process. Validate the HTTP status,
generation and integrity metadata before accepting success.

## Framing regression

On earlier revisions, constructing a POST with `"initial"` and then replacing
its body with three binary bytes left the request advertising seven bytes.
`httprequest::ToString` now throws `std::invalid_argument` on a stale, duplicate
or invalid length and when both length and transfer encoding are supplied.
Build the request with the final bytes or update the length together with the body.
Callers using transfer encoding alone remain responsible for encoding the body.

## Protocol references

- [Cloud Storage objects.get](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/get)
- [Cloud Storage objects.insert](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/insert)
- [Request preconditions](https://docs.cloud.google.com/storage/docs/request-preconditions)
- [Endpoint and component encoding](https://docs.cloud.google.com/storage/docs/request-endpoints)
- [Partial responses](https://docs.cloud.google.com/storage/docs/json_api)
- [HTTP/1.1 message framing](https://www.rfc-editor.org/rfc/rfc9112#section-6.2)
