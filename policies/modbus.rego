# Aegis Forge Edge — Modbus TCP Zero Trust Policy
#
# This policy implements IEC 62443 zone/conduit principles as code.
# Every Modbus transaction is evaluated against these rules before
# being allowed through the edge device.
#
# Key principle: DENY by default. Only explicitly allowed function codes,
# from explicitly allowed source IPs, to explicitly allowed unit IDs,
# within explicitly allowed register ranges, during explicitly allowed
# time windows, are permitted.
#
# Design partners customize this file for their environment.

package modbus

import rego.v1

# ─── Default Deny ─────────────────────────────────────────────────────
# Everything is denied unless a rule below explicitly allows it.
default allow := false
default alert := false

# ─── Configuration Data ──────────────────────────────────────────────
# In production, this comes from the aegis.yaml config pushed to OPA.
# For MVP, it's inline. Design partners will customize these blocks.

# Authorized HMI/SCADA sources that may talk Modbus
authorized_sources := {
    "10.0.1.10",    # HMI-01 (main operator station)
    "10.0.1.11",    # HMI-02 (backup operator station)
    "10.0.1.20",    # SCADA server
    "10.0.1.30",    # Engineering workstation
}

# Engineering workstations (allowed to write during maintenance windows)
engineering_sources := {
    "10.0.1.30",    # Engineering workstation
}

# Read-only function codes (safe for all authorized sources)
read_function_codes := {
    1,   # Read Coils
    2,   # Read Discrete Inputs
    3,   # Read Holding Registers
    4,   # Read Input Registers
    7,   # Read Exception Status
}

# Write function codes (restricted to engineering + maintenance windows)
write_function_codes := {
    5,   # Write Single Coil
    6,   # Write Single Register
    15,  # Write Multiple Coils
    16,  # Write Multiple Registers
}

# Allowed register ranges per unit ID
# Unit 1: Temperature controller — registers 0-99 readable, 40-49 writable
# Unit 2: Pressure sensor — registers 0-49 readable, no writes
# Unit 3: Motor drive — registers 0-199 readable, 100-119 writable
allowed_read_ranges := {
    1: [{"start": 0, "end": 99}],
    2: [{"start": 0, "end": 49}],
    3: [{"start": 0, "end": 199}],
}

allowed_write_ranges := {
    1: [{"start": 40, "end": 49}],
    3: [{"start": 100, "end": 119}],
}

# Maintenance window: Mon-Fri 06:00-18:00 (writes only during this window)
maintenance_days := {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"}
maintenance_start_hour := 6
maintenance_end_hour := 18

# ─── Rule: Allow reads from authorized sources ──────────────────────
allow if {
    # Source must be authorized
    input.src_ip in authorized_sources

    # Must be a read function code
    input.function_code in read_function_codes

    # Register range must be within allowed bounds for this unit
    ranges := allowed_read_ranges[input.unit_id]
    some range in ranges
    input.start_address >= range.start
    input.start_address + input.quantity - 1 <= range.end
}

# ─── Rule: Allow writes from engineering during maintenance ──────────
allow if {
    # Source must be engineering workstation
    input.src_ip in engineering_sources

    # Must be a write function code
    input.function_code in write_function_codes

    # Must be within maintenance window
    input.day_of_week in maintenance_days
    input.hour_of_day >= maintenance_start_hour
    input.hour_of_day < maintenance_end_hour

    # Register range must be within writable bounds
    ranges := allowed_write_ranges[input.unit_id]
    some range in ranges
    input.start_address >= range.start
    input.start_address + input.quantity - 1 <= range.end
}

# ─── Rule: Alert on any write attempt (even if allowed) ──────────────
alert if {
    input.is_write == true
}

# ─── Rule: Alert on unknown function codes ───────────────────────────
alert if {
    not input.function_code in read_function_codes
    not input.function_code in write_function_codes
}

# ─── Rule: Alert on access to unknown unit IDs ──────────────────────
alert if {
    not allowed_read_ranges[input.unit_id]
}
