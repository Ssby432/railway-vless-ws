# railway-vless-ws

Minimal Node.js service:

- `GET /` returns `ok`
- `GET /ws` upgrades to WebSocket and speaks VLESS (TCP) authenticated by the `UUID` environment variable
- `GET /sub?token=<SUB_TOKEN>` returns a base64-encoded VLESS subscription

Environment variables:

- `PORT` (default `8080`)
- `UUID` (required, keep it out of the repo)
- `SUB_TOKEN` (recommended; required as `?token=` on `/sub` when set)
- `NODE_US_HOST`, `NODE_SG_HOST` (public hostnames listed in the subscription)

Run locally:

```bash
npm install
UUID=<uuid> SUB_TOKEN=<token> npm start
```
