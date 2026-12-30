# Assurance-lab patch: Modbus proxy changes

This patch lets the Industrial Assurance lab (`aegis-assurance`) use the real Modbus proxy in `dpi_multi_proxy.py` as its enforcement point. It also fixes two bugs in the built-in rules. BACnet/IP and EtherNet/IP handling is unchanged.

## Security fixes in the built-in Modbus rules

These apply with or without `--policy`.

| Bug | Effect before | Fix |
| --- | --- | --- |
| Any function code not on the write list was treated as a read | From an authorized source, FC8 Diagnostics (sub-function 4 forces listen-only mode), FC90 vendor programming, FC43 and FC17 were allowed as "authorized read" | Codes outside the read and write lists are denied (rule `modbus_fc`) |
| The value of a single-register or single-coil write (FC6, FC5) was read as a register count | A write of 600 to register 40 was checked as registers 40 to 639 and refused as out of range; FC5 writes were never allowed | Requests are fully parsed; single writes cover one register or coil |

## New options

| Option | Default | Purpose |
| --- | --- | --- |
| `--policy FILE` | built-in rules | Load a compiled assurance-profile policy (`aegis-assurance compile`) for Modbus decisions |
| `--ban-mode all\|unknown\|none` | `all` | `all` bans the source on every deny (original behaviour). `unknown` bans only undeclared sources; declared actors get a Modbus exception and stay connected. `none` never bans |
| `--protocols LIST` | `modbus,bacnet,enip` | Serve only the listed protocols |
| `--modbus-listen ADDR` | `0.0.0.0` | Address the Modbus listener binds to |
| `--client-idle-timeout S` | `10` | Seconds an idle client connection stays open |
| `--quiet` | off | No per-request console output |

With no new options, the proxy behaves as before, apart from the two fixes above.

## Profile policy (`profile_policy.py`)

Decision order, first match wins: undeclared source (`unknown_actor`); forbidden function code (`forbidden_function`); no allow-list rule for this actor, function code and every addressed register (`not_authorized`); written value outside its range (`out_of_range`); current value not yet seen when a step limit applies (`current_value_unknown`); step too large (`step_exceeded`); rate exceeded (`rate_limited`); otherwise `allowed`. The proxy learns current register values from allowed reads and acknowledged writes.

## Ledger changes

- A `SESSION_START` entry opens each session, recording the policy source (built-in or profile id, version and SHA-256), the ban mode and the enforcement mode.
- Every Modbus decision is written **before** the request is forwarded or refused, and carries `tid` (MBAP transaction id), `unit_id`, `fc`, `address`, `quantity`, `values`, `reason_code`, and `actor` and `boundary` where they apply. The transaction id lets a decision be matched to the request the device received.
- Denials without a ban are recorded with `action: "DENY"`; bans keep `action: "BAN"`.
- The hash rule is unchanged, so existing verifiers still work.

`compliance_report.py` skips the `SESSION_START` entry when counting, and maps profile-mode denials to IEC 62443 SRs by `reason_code`, following the conventions of the built-in rules.

## Tests

```bash
cd test && python3 -m pytest -q test_profile_policy.py
```

`fixtures/hx200.policy.json` is the compiled policy of the lab's HX-200 example profile.

## Running the assurance lab against this proxy

```bash
aegis-assurance run examples/hx200-heater-controller.profile.yaml --out runs/hx200-aegis \
    --enforcer aegis --aegis-proxy /path/to/this/repo/test/dpi_multi_proxy.py
```

The lab starts the proxy with `--policy`, `--protocols modbus`, `--ban-mode unknown` and a fresh ledger, then scores from that ledger. Without loaded XDP maps, the proxy bans in its in-memory fallback; the scorecard says so.
