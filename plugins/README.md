# Official Warden Plugins (`warden.plugin.v1`)

Production-ready, zero-dependency out-of-process plugins for **Warden Agent**. Every plugin speaks `warden.plugin.v1` over a hardened `0600` `AF_UNIX` socket with kernel `SO_PEERCRED` peer authentication and least-privilege manifest capabilities.

| Plugin | Language | Purpose |
| :--- | :--- | :--- |
| [`warden-webhook-notifier`](warden-webhook-notifier/) | Go (stdlib only) | Delivers `high`/`critical` findings over HTTPS to Generic Webhooks (HMAC-SHA256), Slack, Discord, or Telegram with SSRF protection, severity filtering, and deduplication. |

For minimal protocol learning examples (Python & Go), see [`../examples/plugins/`](../examples/plugins/).
