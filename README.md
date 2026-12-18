# permcase

Diff authorization decisions before and after a change. Give it two JSON
snapshots from your own tests; it does not run your app or make HTTP requests.

```console
$ python permcase.py diff baseline.json candidate.json
granted "guest" / "read" / "team report"
```

Each row is `{"role":"guest","action":"read","resource":"team report","allowed":false}`.
The role, action and resource form the case key. Use synthetic labels, not
customer IDs. Missing rows are reported separately from denied decisions.

Add `--json` for CI. Exit status: `0` identical, `1` changed, `2` invalid input.
It can only compare cases your tests recorded; an unchanged snapshot does not
prove that your authorization is correct.

Python 3.10+. Run the tests with `python -m unittest -v`, or install locally
with `python -m pip install .` for the `permcase` command.
