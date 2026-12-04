# Launcher port management

The launcher owns one public listener and a small, persisted port block per
environment. Process components (currently the backend) use a port inside that
block. Static components (manager, mobile, kiosk) do not consume ports; the
launcher serves them on the public listener.

## Defaults

```text
SMA_PORT_RANGE=41000-41999
SMA_PORT_BLOCK_SIZE=8
```

```text
cnu-prod   41000-41007   backend 41000
cnu-test   41008-41015   backend 41008
hanbat     41016-41023   backend 41016
```

The public listener is independent:

```text
--listen 127.0.0.1:8080
```

Changing it requires a restart. If the address is already in use, the launcher
fails with the address and the process hint instead of starting on another port.

## State

The block base is stored on the environment record (`environments.port_base`),
not in the environment JSON document. `components.port` stores the active port.
Deleting an environment releases its block.

An existing environment without a block gets one on its next component start.

## Allocation rules

- Create: the first block whose ports are all bindable is reserved. A manual
  block is accepted if it is aligned, inside the range, does not overlap another
  environment, and every port in it is free. Otherwise the request returns a
  conflict with the exact block and a `port set` hint.
- Start: the component reuses its previous port when it is inside the block and
  free; otherwise the launcher takes another free port in the block.
- Blue/green update: the candidate starts on another free port in the same
  block; both processes coexist; the old port is released after the switch.
- A block is never silently replaced with a random port.
- The launcher checks bindability, but there is still a small check-to-spawn
  window; a lost race fails loudly with the port name.

## CLI

```bash
sma-launcher port list
sma-launcher port check --base 41000
sma-launcher port set --slug cnu-prod --base 41000
sma-launcher port free --slug cnu-prod
sma-launcher doctor
```

`port list` prints blocks, active component ports, and external conflicts.
`port set` requires the environment to be stopped. `port free` releases the
block; it is allocated again on next start. `doctor` checks the listener, state
database, artifact/log directories, port conflicts, and Artifact Keeper settings.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/neosco-launcher/api/v1/ports` | all blocks, active ports, conflicts |
| `GET` | `/neosco-launcher/api/v1/environments/{slug}/ports` | one environment |
| `PUT` | `/neosco-launcher/api/v1/environments/{slug}/ports` | `{"base":41000}` or `{"base":null}` |
| `POST` | `/neosco-launcher/api/v1/ports/check` | `{"base":41000}` availability/overlap |
| `GET` | `/neosco-launcher/api/v1/doctor` | full doctor report |

## UI

The environment card shows `Ports 41000–41007` and the active backend port. A
**Ports** panel lists every block, active ports, and conflicts, with a block
change form. The **System check** panel runs the doctor. The create form accepts
an optional `port block base`; leaving it empty auto-allocates.

## Tests

- `src/ports.rs` unit tests cover parsing, alignment, overlaps,
  block allocation, and in-block allocation.
- The API smoke test creates two environments (41000/41008), checks 41016,
  changes one block, rejects an overlap with 409, and verifies deletion frees the
  block.
