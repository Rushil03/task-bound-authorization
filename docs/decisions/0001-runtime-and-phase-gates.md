# 0001 — Runtime and initial verification boundary

Status: accepted for implementation; runtime checks recorded in the delivery ledger.

Use CPython 3.14.7 and a committed uv lock for Python dependencies. The [Python support table](https://devguide.python.org/versions/) lists 3.14 in bugfix support, and the [3.14.7 release announcement](https://blog.python.org/2026/08/python-3147-31315/) identifies the current selected patch. Install/import/build tests establish dependency compatibility; a version claim alone does not.

Use `uv sync --locked` so stale dependency declarations fail rather than silently change the lock ([uv synchronization documentation](https://docs.astral.sh/uv/concepts/projects/sync/)). The existing global uv can consume the lock; the task invoked uv 0.12.15 to install Python 3.14.7 because the older installed uv's download catalog lacked it.

Pin the official `python:3.14.7-slim-bookworm` image to the registry-verified OCI index digest `sha256:9ab8d9c8514b44f90cf0029dd42fdd7e9e211e639c8b995304cc04568dee900f`. This is image identity evidence, not proof that the image builds or runs this application. Local Docker is absent; CI/container execution must be separately verified.

No LLM provider adapter or funded commands will be enabled by the bootstrap. Future phases must fail explicitly when requested but unimplemented. Passing P01 tests will not claim an operating authorization gateway or container isolation.
