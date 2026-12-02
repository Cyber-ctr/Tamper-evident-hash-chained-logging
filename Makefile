.PHONY: setup test attack bench validate figures all quick clean
# One-command demo that runs on ONE machine (anchors go to a local file).
# For the real lab, switch the anchor sink to SshSink (see docs) and raise the sizes.
PY       ?= python3
export PYTHONPATH := src
N        ?= 10000
K        ?= 1000
TAIL     ?= 500
TRIALS   ?= 10
RATES    ?= 100 1000 5000 10000
SECONDS_ ?= 60
WARMUP   ?= 10

setup:
	$(PY) -m pip install -r requirements.txt --break-system-packages

test:
	$(PY) -m pytest -q

attack:            # S3: tamper battery -> data/results/detection.csv
	$(PY) -m tel.battery --n $(N) --k $(K) --tail $(TAIL) --trials $(TRIALS)

bench:             # S4: overhead benchmark -> data/results/overhead.csv
	$(PY) -m tel.bench --rates $(RATES) --seconds $(SECONDS_) --warmup $(WARMUP) --trials $(TRIALS) --anchor-every $(K)

validate:          # S3+: data-quality gate
	$(PY) -m tel.validate_csv --overhead data/results/overhead.csv --detection data/results/detection.csv --trials $(TRIALS)

figures:           # S4: tables + figures
	$(PY) -m tel.analyze

all: test attack bench validate figures

quick:             # small configuration, about a few minutes
	$(MAKE) all N=2000 K=200 TAIL=50 TRIALS=3 RATES="200 2000" SECONDS_=4 WARMUP=1

clean:
	rm -rf data/work data/results/*.csv figures/*.png
