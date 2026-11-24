# Contributing to `sec-scan`

Thank you for helping improve `sec-scan`! Follow these steps to submit changes cleanly:

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Format all Go files using standard formatting (`gofmt -s -w .`).
3. Run `go vet ./...` and `go test -v ./...` to ensure all checks and unit tests pass.
4. On Linux/macOS, run `make test` to verify race detection and build targets before opening a pull request.
5. Keep pull requests focused, atomic, and well-documented.
