VERSION=0.0.4

check:
	go test -v .
	go test -race

lint:
	golangci-lint run ./...