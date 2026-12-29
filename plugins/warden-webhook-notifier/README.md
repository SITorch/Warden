# `warden-webhook-notifier`

Production, zero-dependency Go plugin for **`warden.plugin.v1`** that asynchronously forwards `high`/`critical` Warden findings over HTTPS to:

- **`generic`** — structured JSON + optional `X-Warden-Timestamp` / `X-Warden-Signature: sha256=<hmac>`
- **`slack`** — Slack Incoming Webhook payload
- **`discord`** — Discord Webhook payload
- **`telegram`** — Telegram Bot API `sendMessage` payload

## Build & Test

```sh
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o warden-webhook-notifier .
sha256sum warden-webhook-notifier
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WARDEN_WEBHOOK_URL` | *(required)* | Target `https://` endpoint (redirects disabled; non-public IPs blocked) |
| `WARDEN_WEBHOOK_PROVIDER` | `generic` | `generic`, `slack`, `discord`, or `telegram` |
| `WARDEN_WEBHOOK_SECRET` | *(optional)* | Shared secret for `HMAC-SHA256` payload signing (`X-Warden-Signature`) |
| `WARDEN_TELEGRAM_CHAT_ID` | *(telegram only)* | Target Telegram chat ID |
| `WARDEN_MIN_SEVERITY` | `high` | `info`, `low`, `medium`, `high`, or `critical` |
| `WARDEN_DEDUP_SECS` | `60` | Per-finding deduplication window (`0` disables) |
| `WARDEN_HOST_UID` | current euid | Expected `SO_PEERCRED` UID of the `warden` daemon |
| `WARDEN_PLUGIN_SOCKET` | `/run/warden-plugins/warden-webhook-notifier.sock` | `0600` Unix socket path |
| `WARDEN_ALLOW_INSECURE_LOCAL` | `0` | Set to `1` only in isolated local labs for `http://127.0.0.1` |
