# Palo Alto Firewall AI Agent V5

Offline NAT and threat-prevention policy review prototype in Python. No LLM, firewall connection, configuration writes or automated remediation.

## Checks
- Allow rules with explicitly missing security profiles (high)
- Allow rules with logging disabled (medium)
- NAT rules with broad source and destination scope (medium)
- Missing values and unknown rule types (informational)

## Run
```bash
python agent.py sample_policy.csv
python -m unittest discover -s tests -v
```
Python 3.9+, standard library only.

## Input
Custom normalized CSV, not native PAN-OS XML. Columns: kind,name,action,source,destination,security_profile,log_end,translation. Use security or nat for kind; yes/no for logging; none explicitly indicates no profile. Sample is synthetic.

## Architecture
Normalized CSV -> Python CLI -> Deterministic checks -> JSON findings -> Human review (external).

## Limitations
No native export parsing, Panorama, threat logs, actual profile content validation, NAT overlap analysis, object expansion, approval workflow, or production testing. Broad NAT is a review candidate, not proof of a flaw. Do not treat this as a production security control. Validate all findings manually.

Independent demonstration; not affiliated with Palo Alto Networks.
