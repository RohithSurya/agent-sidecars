# agent-sidecars

Small gatekeeper services that let an AI agent use my email, smart home, photos and Docker without ever holding the keys to them.

The agent is [Hermes Agent](https://github.com/NousResearch/hermes-agent), an open-source project by Nous Research that I run as a daily assistant. I didn't write Hermes, and none of its code is here. This is the control layer I put around it.

## Why this is a public copy

This is a public copy of code from a private repository. The private one is wired to my own accounts and home, so it holds phone numbers, network addresses and device names, and it stays private. Names, addresses and device IDs here are placeholders, the readings in the health tests are invented, some services are left out, and the history starts fresh.

## How it works

```mermaid
flowchart LR
  M[Message or scheduled job] --> H[Access hook: who is asking?]
  H --> A[Hermes Agent]
  A -->|sidecar token only| S[Sidecar]
  V[(Vault)] -->|service credential| S
  S --> R{On the allowlist, within limits?}
  R -- yes --> X[Gmail, Home Assistant, Immich, Docker]
  R -- no --> N[Refused]
  S --> L[(Audit log)]
```

A prompt can ask a model to be careful. A sidecar enforces the limit even when the model gets it wrong.

| Sidecar | What the agent can do | What it can't do |
|---|---|---|
| `gmailops` | Read mail, write drafts, send a draft the sidecar created, label and archive | Delete, trash, forward or change settings. At most 10 sends an hour and 30 a day. |
| `haops` | Control listed lights, plugs, speakers and the vacuum; set the thermostat from 60 to 80 °F | Touch locks, alarms, automations or Home Assistant itself. At most 120 actions an hour. |
| `photoops` | Search and view photos, add to albums, upload, share a link that expires | Delete or edit a photo |
| `homeops` | Read container status, logs and listed files; restart listed containers | Stop, delete or create anything, or see environment variables. At most 3 restarts an hour per container. |
| `healthops` | Read files of daily health data | Reach the health API. The sidecar has read-only access and opens no port. |

Every change is rate-limited and written to an audit log. The email, photo and smart home sidecars also refuse a change that comes without a reason.

`hooks/sender_access` runs before every tool call. The owner gets everything, a guest gets only the toolsets listed for them, and any error blocks the call.

## Why the limits matter

The agent once got stuck in a loop and sent about 110 light commands in 8 minutes, until the hourly limit cut it off. Afterwards I added a party mode, where the sidecar runs the light show itself and it counts as one action.

## Run the tests

```bash
pip install pillow   # optional: one photo test needs it
./run-tests.sh
```

There are 88 tests. Each external service is stubbed, so you don't need accounts or keys. `docker-compose.yaml` shows how the containers fit together.

## Limits

- The agent is told to show me the exact email and wait for my yes before sending. That part is an instruction. The code guarantees only that a sent email is a draft the sidecar created, within the limits.
- Reading is broad. The email and photo sidecars can read the whole mailbox and library.
- All the sidecars share one token, so the agent can call any of them.
- `homeops` holds the Docker socket, which is as powerful as root. It is small for that reason.
- The images that use the Bitwarden CLI are arm64 only.
- The access hook is a more general version of my private one. This copy passes its tests, but I haven't deployed it as it stands.

## License

[MIT](LICENSE)
