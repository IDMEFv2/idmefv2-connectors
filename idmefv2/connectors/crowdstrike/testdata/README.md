# Test fixtures

These files are synthetic. The field names follow the CrowdStrike Alerts API entity and the `EppDetectionSummaryEvent` stream event. Every value is invented: IP addresses come from the documentation ranges 192.0.2.0/24 and 198.51.100.0/24, host names are under `example.test`, and identifiers and hashes are random hex. No value comes from a real tenant or from a third-party sample file.

- `alert-epp-basic.json` is an `epp` alert with CrowdStrike tactic and technique IDs, a device, a user and a file.
- `alert-epp-mitre.json` is an `epp` alert with ATT&CK IDs and one `mitre_attack` entry.
- `alert-epp-container.json` is an `epp` alert from a Linux container node, with `tactic_id` `CSTA0001` and `technique_id` `CST0001`.
- `alert-epp-mac.json` is a closed `epp` alert from a Mac, with `tactic_id` `CSTA0004`, `technique_id` `CST0008` and `scenario` `NGAV`.
- `alert-fcs.json` is an `fcs` alert, which the converter declines.
- `stream-epp-basic.json` is an `EppDetectionSummaryEvent` with its `metadata` and `event` objects, the stream form of `alert-epp-basic.json`. Its `MitreAttack[]` entry has five keys, `TacticID` and `TechniqueID` included.
- `stream-epp-container.json` is the stream form of `alert-epp-container.json` with tactic and technique names and no ID, so the converter takes its IDs from `names.csv`.

The field names, types and CrowdStrike vocabulary values of `alert-epp-container.json` and `alert-epp-mac.json` follow real alerts.
