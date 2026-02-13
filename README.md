# Trivy Scanner API

A backend service that wraps the Trivy security scanner.

## Notes

- No authentication, rate limiting, error tracking, log aggregation, metrics, or security headers. These are omitted for brevity.
- No dependency injection framework. Dependencies are wired manually in `main.ts` for more control and type safety.

## Quick Start

Prerequisites:

- Node.js 22+
- Docker

```bash
npm install
npm run dev:start  # Start containers, run migrations, and start app
```

The service will be available at `http://localhost:3000`.

Note: Trivy runs in a Docker container, so no local installation required. All tests mock Trivy.

## Development

```bash
npm run dev:start    # Start containers, run migrations, start app with hot-reload
npm run dev:stop     # Stop containers
npm run dev:cleanup  # Stop containers and remove images, volumes, and scan data
npm run db:generate  # Generate migrations after schema changes
npm run db:studio    # Database explorer
npm run test         # Run tests
npm run typecheck    # Type checking
npm run lint         # Linting
```

## API Endpoints

### Create Scan

```bash
curl -X POST http://localhost:3000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"repoUrl": "https://github.com/OWASP/NodeGoat"}'
```

Response (202 Accepted):

```json
{
  "scanId": "550e8400-e29b-41d4-a716-446655440000",
  "status": "Queued"
}
```

### Get Scan Status

```bash
curl http://localhost:3000/api/scan/550e8400-e29b-41d4-a716-446655440000
```

Response:

```json
{
  "scanId": "550e8400-e29b-41d4-a716-446655440000",
  "status": "Finished",
  "vulnerabilities": [
    {
      "cveId": "CVE-2021-44228",
      "target": "package-lock.json",
      "package": "log4j-core",
      "version": "2.14.1",
      "fixedVersion": "2.17.0",
      "severity": "CRITICAL",
      "title": "Remote code execution in Log4j",
      "description": "..."
    }
  ]
}
```

Statuses: `Queued`, `Scanning`, `Finished`, `Failed`

### Health Checks

```bash
curl http://localhost:3000/health/live   # Liveness probe (always OK)
curl http://localhost:3000/health/ready  # Readiness probe (checks DB connection)
```

## Configuration

Environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | 3000 | HTTP server port |
| `POSTGRES_URL` | localhost | PostgreSQL connection string |
| `SCAN_JOB_ATTEMPTS` | 3 | Max retry attempts |
| `SCAN_JOB_BACKOFF_SECONDS` | 5 | Initial backoff delay |
| `SCAN_JOB_TIMEOUT_MINUTES` | 10 | Job timeout |
| `SCAN_CONCURRENCY` | 2 | Concurrent scan workers |

For local development, copy `.env.example` to `.env` or use defaults.
