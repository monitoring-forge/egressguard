VERSION=0.2.16

check:
	go test -v .
	go test -race

lint:
	golangci-lint run ./...