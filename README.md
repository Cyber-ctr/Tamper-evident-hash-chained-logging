# Tamper-evident logging: starter code (Group 09, Variant B)

Compares four loggers: plain file (control), hash chain, Merkle tree, signed log,
each with an external anchor. Tested here: unit tests, the tamper battery, the
benchmark, the validator and the analysis, all on ONE machine (anchors go to a
local file). `SshSink` (real anchor VM) is NOT tested here: test it in your lab.

    make setup      # install dependencies
    make test       # 14 unit tests
    make quick      # small end-to-end run (a few minutes)
    make all        # full run: N=10000 K=1000 TAIL=500 TRIALS=10 (hours)

Files: src/tel/{common,anchors,schemes,verify,attacks,gen_logs,battery,bench,validate_csv,analyze}.py
Sample outputs from the sandbox run are in samples/ (NOT your data: do not
copy them into data/results/).
