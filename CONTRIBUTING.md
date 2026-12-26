# Contributing to local-ai-monitor

Thank you for your interest in contributing to local-ai-monitor!

## Contributor License Agreement (CLA)

**All contributors must sign our Contributor License Agreement (CLA)** before
any Pull Request can be merged.

- You retain full ownership of the copyright in your contributions.
- You grant the project maintainer a broad license to use, distribute, and
  relicense your contribution as part of local-ai-monitor.
- When you open your first Pull Request, our automated CLA bot will post a
  comment with a link to review and sign the agreement in one click.

You can read the full text of the agreement in [CLA.md](./CLA.md).

## Guidelines for Pull Requests

1. Fork the repository and create your branch from `main`.
2. Make sure `make test` passes (`go vet` and `go test -race ./...`), and run
   `gofmt` on changed Go files. If you change the UI, run `make ui`.
3. Start every new source file with the license header:

   ```go
   // Copyright (c) 2026 Andrej Kaločanj Mohači
   // SPDX-License-Identifier: AGPL-3.0-only
   ```

   `make legal-check` reports files without it.
4. Do not include any proprietary or third-party code with incompatible licenses.
5. Keep PRs focused on a single bug fix or feature.
