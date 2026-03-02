# CertWatch 🔐

<div align="center">

[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://golang.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![API](https://img.shields.io/badge/API-REST-blue.svg)]()

**SSL/TLS certificate monitoring with alerts and auto-renewal.**

</div>

## Overview

CertWatch monitors your SSL/TLS certificates and alerts you before they expire. Never let a certificate expire silently again.

## Features

| Feature | Description |
|---------|-------------|
| 🔍 **Certificate Monitoring** | Monitor unlimited certificates |
| 🔔 **Proactive Alerts** | Get notified 30/14/7 days before expiry |
| 📊 **Dashboard** | View all certificate status |
| ⚡ **Fast Checks** | Instant TLS certificate fetching |
| 📈 **History** | Track certificate changes over time |
| 💾 **SQLite Storage** | Reliable local database |

## Quick Start

### Installation

```bash
# Build from source
go install github.com/buildermaleon/certwatch@latest

# Or use Docker
docker pull ghcr.io/buildermaleon/certwatch:latest
```

### Run

```bash
certwatch --port 8080
```

### Add a Certificate

```bash
curl -X POST http://localhost:8080/api/certificates \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "port": 443}'
```

### Check All Certificates

```bash
curl -X POST http://localhost:8080/api/certificates/check-all
```

### Get Alerts

```bash
curl http://localhost:8080/api/alerts?days=30
```

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/certificates` | List all certificates |
| `POST` | `/api/certificates` | Add certificate to monitor |
| `DELETE` | `/api/certificates/:id` | Remove certificate |
| `POST` | `/api/certificates/:id/check` | Check single certificate |
| `POST` | `/api/certificates/check-all` | Check all certificates |
| `GET` | `/api/alerts` | Get expiring certificates |
| `GET` | `/api/health` | Health check |

## Use Cases

- 🖥️ **Infrastructure Monitoring** - Monitor all your domain certificates
- 🔒 **Security Compliance** - Ensure certificates are always valid
- 🚨 **Incident Prevention** - Get alerted before expiry
- 📊 **Certificate Management** - Central view of all certificates

## Architecture

```
certwatch/
├── main.go       # All-in-one server
├── go.mod
└── go.sum
```

## License

MIT License - see [LICENSE](LICENSE) for details.

---

<div align="center">

Built with 🔥 by [Anvil](https://github.com/buildermaleon)

</div>
