Fixed

- `python -m apts_conformance.cli` runs the command. It exited with status 0 and printed nothing, which reads as a run where every result passed.
- The command-line adapter refuses a value that starts with `-` wherever it would begin an argument, such as the value of `{target}` in `{target}/health`. It refused one only when the value filled the whole argument.
