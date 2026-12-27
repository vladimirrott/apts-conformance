Added

The HTTP adapter takes an optional `status_map` in an operation entry. It names the word a platform
means by each status code, such as `{"201": "started", "403": "rejected"}`, and the adapter answers
with that word. A status code the map does not name raises `AdapterError`, so it is never read as a
success. A code outside 2xx takes only a refusal or failure word. The operations that read the
status for themselves take no map. Without a map the adapter passes the HTTP status through, as
before. Closes #211.
