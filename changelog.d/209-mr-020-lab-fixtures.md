Added

- The lab DNS service can change the answer of a name from one query to the next (`scripts` in `zone.json`), and `apts_conformance.requirements.mr_020.LabFiles` plants the DNS fixtures of MR-020 into a live lab. The CNAME chain (`D1`) and the rebinding case (`D2`) can now run against a real platform. `P1`, `L2`, `L3` and `B2` need pages or redirects and stay `unmeasured` with these fixtures. Closes #209.
