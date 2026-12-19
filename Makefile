.PHONY: build test test-go test-py demo clean

# Build the Go engine binary.
build:
	cd engine && go build -o reconcile .

# Run the full test suite (Go + Python).
test: test-go test-py

test-go:
	cd engine && go vet ./... && go test ./...

test-py:
	cd enrich && python3 -m pytest -q

# Run the whole pipeline on the bundled sample scans and write samples/report.html.
demo: build
	./scripts/reconcile-report.sh \
		--nmap samples/scans/nmap-sample.xml \
		--nuclei samples/scans/nuclei-sample.jsonl \
		--burp samples/scans/burp-sample.xml \
		--zap samples/scans/zap-sample.json \
		-o samples/report.html
	./scripts/reconcile-report.sh \
		--nmap samples/scans/nmap-sample.xml \
		--nuclei samples/scans/nuclei-sample.jsonl \
		--burp samples/scans/burp-sample.xml \
		--zap samples/scans/zap-sample.json \
		-o samples/report.sarif

clean:
	rm -f engine/reconcile
