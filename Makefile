VERSION=0.0.3

check:
	go test -v .
	go test -race

lint:
	golangci-lint run ./...