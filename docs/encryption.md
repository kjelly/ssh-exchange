# Client-side SSH-key encryption

Build with mise run build. The new bin/exchange is installed on sender and recipient workstations, not on the server. Existing ssh-exchange daemon and protocol are unchanged.

Verify the recipient's SHA256 fingerprint over an independent trusted channel, e.g. ssh-keygen -lf bob.pub. Never obtain the pin from the same untrusted lookup.

Examples (flags precede positional arguments):

    exchange send -host alice@exchange -provider file -source bob.pub -fingerprint SHA256:VERIFIED bob < secret.txt
    exchange send -host alice@exchange -provider github -source bob-github -fingerprint SHA256:VERIFIED bob < secret.txt
    exchange send -host alice@exchange -provider authorized_keys -source ./bob-authorized_keys -fingerprint SHA256:VERIFIED bob < secret.txt
    exchange send -host alice@exchange -provider sssd -fingerprint SHA256:VERIFIED bob < secret.txt
    exchange inbox -host bob@exchange
    exchange read -host bob@exchange -identity ~/.ssh/id_ed25519 MESSAGE_ID

The GitHub mapping is explicitly supplied by the sender. The authorized_keys provider reads a local file accessible to the sender; it does not read another user's remote home. The SSSD provider executes /usr/bin/sss_ssh_authorizedkeys on the sender's workstation, which must be enrolled in FreeIPA or otherwise configured for SSSD. No automatic provider fallback. SSH uses the local OpenSSH configuration and requires a pre-established trusted host key.

Only the pinned RSA or Ed25519 key is selected. SSH login keys should ideally be distinct from encryption keys. agessh is a compatibility mechanism and not post-quantum. Passphrase-encrypted OpenSSH keys use a local TTY prompt when supported by the parser; SSH agents and hardware keys are not supported.

The server stores age ciphertext only when this client is used. Legacy raw SSH send still accepts plaintext; this is not an enforced encryption-only server. Ciphertext including age overhead must fit 64 KiB. Read is destructive before decryption: a wrong private key, wrong passphrase or network failure may lose the message. Encryption authenticates ciphertext integrity, not the sender independently of server metadata. Server can still observe metadata, drop or substitute messages. Private keys never travel over SSH.

For Pilot, provision trusted fingerprint mappings and configure FreeIPA/SSSD on sender workstations. No FreeIPA dependency for local or GitHub development.

Dependency checksums must be generated with mise run deps and committed before production release; the initial branch allows Go to resolve modules via -mod=mod.
