# GFModules Pseudoniemendienst

This app is the 'Pseudoniemendienst' and is part of the 'Generieke Functies, lokalisatie en addressering' project of the
Ministry of Health, Welfare and Sport of the Dutch government.

The Pseudoniemendienst is a **Proof of Concept** application that explores the functionality and requirements of a
pseudonymization service for pseudonymizing the **Dutch citizen number (BSN)** in various healthcare applications.

The Pseudoniemendienst is used in the [Nationale Verwijsindex](https://github.com/minvws/gfmodules-nationale-verwijsindex), by the
**Vertrouwde Authenticatie Dienst (VAD)** and in the
[MedMij afsprakenstelsel](https://medmij.nl/medmij-afsprakenstelsel/).

## Security & trust model

The PRS does not authenticate callers itself. Caller identity is verified by a
separate upstream system (the OIN-verifier) that injects trusted headers, which
the PRS trusts as-is. This means the PRS must never be reachable without that
proxy in front of it. See [docs/trust-model.md](docs/trust-model.md) for the
full trust model, the headers involved, and the deployment invariants that must
hold.

## Development setup

This project can be setup and tested either as a python application directly on an operating system or in a Docker
environment.

> **Quickstart**
>
> The easiest way is to start the docker-compose project by running:
>
> ```bash
> docker compose up
> ```
>
> This will start the project on '<http://localhost:6502>'
>

### Docker development setup

The docker compose file contains the postgres database and the python app itself. Start both by running:

```bash
docker compose up
```

This will start the project on '<http://localhost:6502>'. On first start the entrypoint creates `app.conf` from
`app.conf.example` with a fresh master key, generates the OPRF server key, runs the database migrations and seeds a
test organization (see `docker/init.sh`).

#### Authentication in development

The PRS does not terminate mTLS or validate tokens itself. In a deployment the OIN-verifier proxy does that and
passes the verified caller to the PRS in `x-gf-*` headers (see [docs/trust-model.md](docs/trust-model.md)). When you
run the PRS on its own there is no proxy, so you send those headers yourself:

| Header          | Value                                                                        |
|-----------------|------------------------------------------------------------------------------|
| `x-gf-sub`      | OIN of the calling organization, e.g. `00000003123456780000`                 |
| `x-gf-act-sub`  | OIN of the acting client, e.g. `00000003123456780000`                        |
| `x-gf-act-cn`   | Common name of the client, e.g. `prs.local`                                  |
| `x-gf-audience` | Must match `authorization_headers.expected_audiences` in `app.conf`          |
| `x-gf-scope`    | Space separated scopes, e.g. `prs:administration prs:oprf-pseudonym`         |

The Swagger UI on <http://localhost:6502/docs> offers input fields for these headers when `document_gf_headers = True`
is set in the `[uvicorn]` section of `app.conf` (the default in `app.conf.example`).

## Poetry development setup

Sometimes it's required, or easier to run the application natively on an operating system. To run and test the
application on an operating system Poetry is used. Before you're able to install this project, the following
requirements needs to be available:

- [Poetry](#poetry)
- [pkgconf](#pkgconf)
- [libsodium-dev](#libsodium-dev)
- [liboprf](#liboprf)

### Poetry Development dependencies

#### Poetry

Please see the [official docs](https://python-poetry.org/docs/#installation) to follow the Poetry installation process.

#### pkgconf

This is required to build [liboprf](#liboprf).

You can check if [pkgconf](https://github.com/pkgconf/pkgconf) is installed by running:

```bash
which pkgconf
```

Installation instructions vary depending on the operating system and available package managers.

#### Libsodium-dev

This is required by [liboprf](#liboprf).

You can check if libsodium is installed by running:

```bash
pkgconf --modversion libsodium
```

See the [official installation instructions](https://doc.libsodium.org/doc/installation) to install libsodium.

#### liboprf

Liboprf is used by the OPRF functionality of the Pseudoniemendienst.

See the [installation instructions](https://github.com/stef/liboprf?tab=readme-ov-file#installation)
how to install this library.

After installing update the shared library cache by running:

```bash
sudo ldconfig
```

### Running the application natively

The container entrypoint (`docker/init.sh`) prepares everything automatically. When running natively you do the same
steps by hand, with a database available (for example `docker compose up -d postgres`):

1. Create `app.conf` from `app.conf.example` and set `local_keys.master_key` to a base64 encoded key of at least 32
   bytes, for example the output of `openssl rand -base64 32`. The example enables the local keys
   (`local_keys.enabled=True`); without an `hsm.url` and with local keys disabled, the service refuses to start.
2. Generate the OPRF server key: `poetry run python app/generate_oprf_key.py > secrets/oprf-server.key`
3. Run the database migrations:

   ```bash
   DSN=postgresql://postgres:postgres@localhost:5432/postgres tools/migrate_db.sh
   ```

4. Seed a test organization (OIN `00000003123456780000`, allowed to request and receive OPRF pseudonyms):

   ```bash
   poetry run python -m tools.seed
   ```

5. Start the application: `poetry run python -m app.main`

### Poetry pytest

The tests have a dependency on a postgres database. You can easily setup a database with docker:

```bash
docker compose up -d postgres
```

Now you're able to run the pytest in poetry:

```bash
poetry run pytest
```

## Docker container builds

There are two ways to build a docker container from this application. The first is the default mode created with:

```bash
docker build \
  --build-arg="NEW_UID=1000" \
  --build-arg="NEW_GID=1000" \
  -f docker/Dockerfile \
  -t gfmodules-pseudoniemendienst \
  .
```

This will build a docker container that will run its migrations to the database specified in app.conf.

The second mode is a "standalone" mode, where it will not run migrations, and where you must explicitly specify
an app.conf mount.

```bash
docker build \
  --build-arg="standalone=true" \
  -f docker/Dockerfile \
  -t gfmodules-pseudoniemendienst \
  .
```

Both containers only differ in their init script and the default version usually will mount its own local src directory
into the container's /src dir.

```bash
docker run -ti --rm -p 6502:6502 \
  --mount type=bind,source=./app.conf.example,target=/src/app.conf \
  --mount type=bind,source=./secrets,target=/src/secrets \
  gfmodules-pseudoniemendienst
```

## Testing

See [OPRF testing](docs/tests.md#oprf-testing) for the full setup and request flow.

## max-key-usage

The max-key-usage is a property that defines what kind of pseudonyms an organization can create and reverse.

There are 3 levels of max_key_usage:

- BSN - can create reversible and irreversible pseudonyms, and can reverse reversible pseudonyms back to BSN
- RP (Reversible Pseudonym) - can create reversible and irreversible pseudonyms, but cannot reverse any pseudonyms
- IRP (Irreversible Pseudonym) - can only create irreversible pseudonyms, and cannot reverse any pseudonyms

The "RP" level is mainly intended for organizations that need to create reversible pseudonyms for other organizations,
but is not allowed to reverse them back to BSN itself.

The "IRP" level is intended for organizations that only need to create irreversible pseudonyms, and do not have access to
BSN information at all.

## Personal ID type authorizations

An organization carries two administrator-managed lists of personal ID types (`oprf`, `reversible_pseudonym`,
`irreversible_pseudonym`, `personal_id`; there is no self-service for them), following the "dubbele
bevoegdheidscontrole" of the technical design:

- the types it may *request*: checked against the verified caller (`x-gf-sub`). Handing a personal ID or a reversible
  pseudonym to the PRS on `POST /exchange/reversible-pseudonym` requires `reversible_pseudonym` here.
- the types it may *receive*: checked against the recipient organization of an exchange. Receiving a reversible
  pseudonym requires `reversible_pseudonym` here.

Turning a reversible pseudonym back into its personal ID on `POST /exchange/personal-id` requires `personal_id` in
both lists: the caller must be allowed to request it and the recipient must be allowed to receive it.

## Contribution

As stated in the [Disclaimer](#disclaimer) this project and all associated code serve solely as documentation and
demonstration purposes to illustrate potential system communication patterns and architectures.

For that reason we will only accept contributions that fit this goal. We do appreciate any effort from the
community, but because our time is limited it is possible that your PR or issue is closed without a full justification.

If you plan to make non-trivial changes, we recommend to open an issue beforehand where we can discuss your planned changes. This increases the chance that we might be able to use your contribution (or it avoids doing work if there are reasons why we wouldn't be able to use it).

Note that all commits should be signed using a gpg key.

> [!CAUTION]
>
> ## Disclaimer
>
> This project and all associated code are currently in active development in
> preparation for the generic functions specifications. This codebase does
> **not** represent a final or normative specification and is subject to
> breaking changes. It should **not** be considered feature complete or fully
> tested.
>
> This codebase is **not** intended or designed for deployment or operation by
> third parties. **No** assurance is provided that this codebase is suitable for
> production use by any party other than the authors themselves. Any
> deployment, operation, or use of this codebase by third parties is undertaken
> at that party's own risk.
>
> The code in this repository is provided "as-is" without any warranties,
> subject to the terms and conditions of the European Union Public Licence
> (EUPL) v1.2 (see the [License](./LICENSE.md)). By using, referencing, or
> reusing any part of this code, you acknowledge that you do so entirely at your
> own risk and responsibility. The authors and maintainers assume no liability
> for any direct or indirect consequences, damages, or issues resulting from the
> use or reuse of this codebase, except to the extent provided under applicable
> law and the EUPL v1.2.
