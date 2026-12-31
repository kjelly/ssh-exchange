# ssh-exchange

Linux-only memory-backed, one-time string exchange over OpenSSH. No FreeIPA, Pilot or database runtime dependency. The optional local encryption client uses age. FreeIPA/SSSD can later supply NSS identities and SSH authentication.

## Build

Install mise, then run:

```sh
mise trust
mise install
mise run check
mise run build
```

## Deploy on a dedicated Linux VM

Create an exchange-users group, a non-login service user ssh-exchange, and separate login users (e.g. alice and bob). Add login users to exchange-users. Configure their SSH keys normally. Install bin/ssh-exchange to /usr/local/bin/ssh-exchange (root-owned, 0755), and deploy/ssh-exchange.service to /etc/systemd/system/. Run systemctl daemon-reload and systemctl enable --now ssh-exchange.

Append deploy/sshd_config.conf to the end of the dedicated sshd configuration. Restrict login to intended users via AllowGroups exchange-users (global setting before Match); exclude the service account with DenyUsers ssh-exchange. Validate with sshd -t before reload. Keep a separate administrative access path. Disable passwords if using public keys only. Disable swap or use encrypted swap; ensure core dumps and external session recording cannot capture secrets.

## Usage

```sh
ssh -T alice@exchange send bob 10m < secret.txt
ssh -T bob@exchange inbox
ssh -T bob@exchange read MESSAGE_ID
ssh -T alice@exchange sent
ssh -T alice@exchange revoke MESSAGE_ID
```

All messages are one-time read, default TTL 10m, maximum TTL 1h. Payloads up to 64 KiB; 32 pending outgoing and incoming messages per UID, 1024 globally. Inbox and sent list metadata only (numeric UIDs). Payload bytes are never intentionally persisted; daemon restarts lose all messages. Read consumes before delivery: connection failure can lose a message. Audit logs contain UID, operation and success only. Go memory clearing is best effort, not guaranteed secure erasure. Root and host administrators can access process memory. Legacy raw SSH commands do not provide end-to-end encryption; use the local encryption client for encrypted messages. UID reuse must be avoided during message lifetime. All users with socket access are eligible senders; manage membership through the OS. Only send to authorized accounts.

Pilot integration: deploy binary and systemd unit using Ansible; manage group, SSH host and HBAC via FreeIPA. No runtime dependency on Pilot.

MVP: command interface only; interactive TUI and HA are deferred.

## Encrypted messages

See [client-side encryption](docs/encryption.md) for the new local `exchange` binary and file, GitHub, authorized_keys and SSSD providers.

## Development without sshd

Run `mise run dev` (requires local ssh-keygen, not sshd). Generates ignored test keys in .dev and listens only on 127.0.0.1:2222. In another terminal:

    echo hello | ssh -F .dev/alice.conf exchange-dev send bob
    ssh -F .dev/bob.conf exchange-dev inbox
    ssh -F .dev/bob.conf exchange-dev read MESSAGE_ID

Static Alice/Bob identities and host key are for development only. Never distribute test private keys or deploy exchange-dev to Pilot production. Production continues to use OpenSSH and SO_PEERCRED. Both transports share the core store and command parsing. Use mise run test for SSH integration tests; PAM/HBAC require separate production tests.
