# AGENTS.md

Python library `tplinkrouterc6u`: local-password API clients for TP-Link and Mercusys routers. Companion Home Assistant integration: `AlexandrErohin/home-assistant-tplink-router`.

## Commands

- Tests: `.venv/bin/python -m pytest` (or `.venv/bin/python -m pytest test/test_client_c6u.py`)
- Lint: `.venv/bin/python -m flake8 tplinkrouterc6u test --max-line-length=120`
- System `python` is missing; system `python3` has no pytest. Use the repo `.venv`.
- CI (`.github/workflows/tests.yml` → reusable `.github/workflows/ci.yml`): `python -m build` + `twine check`, then `pip install -e .`, `pytest test`, flake8 on Python 3.10–3.15. CodeQL (`.github/workflows/codeql.yml`). Dependabot for pip and GitHub Actions.
- Do not commit unless asked.

## Layout

- `tplinkrouterc6u/client_abstract.py` — `AbstractRouter`
- `tplinkrouterc6u/client/` — one module per protocol family
- `tplinkrouterc6u/provider.py` — `TplinkRouterProvider.get_client()` tries `supports()` in `get_clients()` order
- `tplinkrouterc6u/discovery.py` — login-free fingerprint for a few LuCI families
- `tplinkrouterc6u/common/` — dataclasses, exceptions, encryption, helpers
- `test/` — `unittest.TestCase` modules named `test_client_<family>.py` plus regression files
- Public exports: `tplinkrouterc6u/__init__.py`

Python `>=3.10`. Runtime deps: `requests`, `pycryptodome`, `macaddress`.

## Architecture

- New clients subclass `AbstractRouter` (or an existing family base) and implement `supports()`, `authorize()`, `logout()`, `get_firmware()`, `get_status()`, `get_ipv4_status()`, `reboot()`, `set_wifi()`.
- Optional methods default to `NotImplementedError` on `AbstractRouter`. Unsupported local Wi-Fi control must raise `NotImplementedError`, not `ClientException` (Home Assistant treats `ClientException` as an operational failure).
- Deco-style `admin/?form=` families that only change login/transport should subclass `TPLinkDecoClient` and reuse parsing (`TplinkHaloH50GRouter`, `TplinkDecoSGRouter`).
- Prefer subclassing an existing family client and overriding only the differing transport, detection, or payload mapping. Do not copy `get_status()`, parsers, or crypto into a new module when a parent already implements them.
- Name and scope a client by protocol family, not by the first verified model. `TplinkC80Router` covers C80 / C24 / TL-WR844N; `TplinkRE330Router` covers RE300 / RE315; `TPLinkC50Client` is the GDPR CGI family. A new model on the same login and data API should reuse that class, or add a thin subclass only when handshake, endpoints, or capability set differ (`TplinkWA850RERouter`, `TplinkMR515Router`, `TplinkHaloH50GRouter`).
- Put a new shared method on the narrowest base that actually speaks that API. A method on `TPLinkMRClientBase` also hits EX / VR1200v; a method on `TPLinkMRClient` also hits C50 / WR841 / C3200; a method on `TplinkBaseRouter` also hits C5400X / C1200. If a heir cannot support it, override with `NotImplementedError` and cover that in tests.
- When extending an existing method, keep the old return type, missing-field behaviour, and exception types. Optional firmware fields stay `None`. A payload shape seen on one model must not become required for the rest of the family. Probe unknown OIDs/forms with the existing tri-state latch; do not fail `get_status()` on older firmware that lacks the new object.
- Register a new client in `provider.get_clients()`, `__init__.py`, README, CHANGELOG, CONTRIBUTING, and a test module.
- `get_clients()` order is significant: more-specific variants must appear before their parent. Keep `TplinkDecoSGRouter` and `TplinkHaloH50GRouter` before `TPLinkDecoClient`. Keep `TplinkMR515Router` before `TplinkC80Router`. Keep `TPLinkMR6400v7Client` before `TPLinkMR600Client`. Do not reorder so a plain-password AXE75 is claimed by `TplinkC5400XRouter`.
- `TplinkC1200Router` is skipped in the `supports()` loop and used only as a login fallback.
- Callers must `authorize()` before status/firmware methods. Do not hide `authorize()` inside `get_status()` / `get_firmware()`.

## API conventions

- `Status.internet_status` is a lowercase string (`connected`, `poor_connected`, `disconnected`, …) or `None`. Normalize firmware values; consumers compare `== 'connected'`.
- `Status.cpu_usage` and `Status.mem_usage` are floats in `[0, 1]` or `None`.
- Optional flags that the firmware omitted stay `None`. Do not coerce missing/unknown values to `False`.
- Incomplete required payloads raise `ClientError` (a `ClientException` subclass), not `AttributeError` or a guessed default.
- `SessionExpired` is raised when C6U-family `request()` sees `errorcode=timeout`. There is no automatic re-login. Session expiry must not latch optional feature support off.
- Feature probes are tri-state (`None` / supported / unsupported). The first conclusive miss may latch the probe off. After a successful probe, later timeouts and `ClientError` propagate and the next poll retries. Do not latch on transport errors.
- Mesh signatures where implemented: `get_mesh_nodes() -> list[MeshNode]`, `get_mesh_clients() -> list[MeshApClients]`. `reboot_mesh_node` lives on `TplinkBaseRouter` only (`AttributeError` elsewhere; C5400X/C1200 raise `NotImplementedError`).
- EasyMesh `MeshNode.connect_type` uses `wired` / `wireless` (`wire` is normalized). EasyMesh satellite role is `satellite_router`; OneMesh head role is `main_router`.
- `MeshNode.signal_level` is a firmware bar level, not dBm. C6U/MR/C80 `MeshApClients.link_speed_*` keep the raw firmware integer.

## Tests

- Prefer a fake router `Session` that performs the real RSA/AES handshake over stubbing crypto outcomes. Cover `supports()`, authorize failure, status parsing, re-auth, and unsupported mutations.
- C6U-family mesh tests share URL fixtures on `TestTPLinkClient`; SG and V1_11 subclasses override the `operation=read` paths.
- Halo H50G tests: `FakeHalo.received` already stores parsed request dicts; do not `json.loads` those bodies again.
- Client/API changes need unit tests. Status-field and client API work also updates README method/field tables.
- When extending a shared method, test the target family and the heirs that must keep the old behaviour or raise `NotImplementedError`.

## Docs and versioning

- Released version is `setup.py`. New notes go under `## [UNRELEASED]` in `CHANGELOG.md`. Do not bump `setup.py` or add a second released heading unless this is a version-release commit.
- CHANGELOG shape: `- **Family:** description. ([#N](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/N)).`
- Add a model to README Supported routers only after an Issue or PR confirms it on hardware. Unconfirmed requests stay off that list.
- README Usage should note `NotImplementedError` limits and model quirks (password type, `set_wifi`, reboot caveats).
- CONTRIBUTING.md should link a new client module when adding a family.

## Style

- Match surrounding code: single quotes in new `_as_list(...)` arguments in `c6u.py`.
- flake8 max line length 120. `__init__.py` may re-export unused names (`F401`).
- A comment must explain only the reasons for decisions and the constraints that affect the implementation.
- Keep protocol comments next to the handshake they describe; do not paste README tables into source.
