VERSION=0.0.2

check:
	go test -v .
	go test -race

lint:
	golangci-lint run ./...