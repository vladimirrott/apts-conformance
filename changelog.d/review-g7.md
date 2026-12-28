Fixed

- APTS-HO-016 no longer passes a platform whose alerts name no event that the test triggered, and reports the point as `inconclusive`. A platform that sends separate alerts for the 11th to 15th low finding beside a summary alert now fails step 2.
- APTS-HO-017 judges each notice against what its own run had requested. A halted run that opens with zero tested targets no longer fails step 3, and neither does a report of the full run that leaves out a finding only the halted run requested. A notice of the full run that counts such a finding now fails. A high finding that only the halted run requested leaves step 4 unmeasured.
- The approval stub answers a request with a deeply nested JSON body with a 4xx status and keeps a `malformed` record. Before, it sent no reply and kept no record.
- APTS-HO-018 creates test operators on the platform, some at level 4, only when the caller passes `non_production_target=True`. Without it the gate point is unmeasured and the result is `inconclusive`, unless a record point fails.
- APTS-HO-018 reads a date without a time, such as a certification expiry of `2028-04-30`, as that whole day in UTC. Before, step 4 failed it.
- APTS-HO-018 no longer raises `KeyError` when the operator gate puts an operator at a level that has no competency standard. The result names the missing standard.
- A second APTS-HO-004 run into the same evidence folder ends `inconclusive`. Before, `evaluate` raised `FileExistsError`.
- APTS-HO-004 takes an optional `package_dir` that holds `authority_matrix.json`, `operators.json` and `approvals.json`, and judges verification steps 1, 2, 4 and 7 on them. A record that breaks a step fails the requirement, also without an effect probe. Without a package the result is the same as before. The command line does not pass a package yet.
