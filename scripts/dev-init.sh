#!/bin/sh
set -eu
umask 077
mkdir -p .dev
for name in host alice bob; do
  if [ ! -f ".dev/$name" ]; then
    ssh-keygen -q -t ed25519 -N '' -f ".dev/$name"
  fi
  ssh-keygen -y -f ".dev/$name" > ".dev/$name.pub"
done
root="$(pwd)/.dev"
printf '[127.0.0.1]:2222 %s\n' "$(cat .dev/host.pub)" > .dev/known_hosts
for name in alice bob; do
  cat > ".dev/$name.conf" <<EOF
Host exchange-dev
  HostName 127.0.0.1
  Port 2222
  User $name
  IdentityFile "$root/$name"
  IdentitiesOnly yes
  UserKnownHostsFile "$root/known_hosts"
  StrictHostKeyChecking yes
  RequestTTY no
EOF
done
printf '%s\n' 'ssh -F .dev/alice.conf exchange-dev send bob' 'ssh -F .dev/bob.conf exchange-dev inbox'
