# gfprsshared

Shared code for the GFModules Pseudoniemendienst applications. The applications
in `apps/` (and, during the migration, `app/`) depend on this package; it must
not depend on them.

## Design decisions

### No web framework dependency (`models/auth/headers.py`)

`AuthHeaders.from_request` originally took a `fastapi.Request`. FastAPI is only
used there to read `request.headers`, so declaring FastAPI as a dependency of
this shared package would drag a whole web framework (and Starlette, AnyIO, …)
into a package that otherwise only needs `pydantic`.

Instead, `from_request` accepts a `HasHeaders` `typing.Protocol` that only
requires a `headers: Mapping[str, str]` attribute. `fastapi.Request` satisfies it
structurally, so application call sites are unchanged, while this package stays
free of any framework dependency. Keep new code in this package framework-free;
put framework-specific glue in the application layer.
