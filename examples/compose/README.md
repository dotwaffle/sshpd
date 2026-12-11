# Example Docker deployment

The `compose.yaml` file runs `sshpd` behind `caddy-docker-proxy`.
Its labels configure only the hostname and upstream route.
It does not publish an application port on the host.

The sample configuration uses `ssh.example.com` as the public origin and RP ID.
It forwards `ssh.example.com:22` to `host.docker.internal:22` through Docker's host-gateway mapping.

Copy this directory to `deploy/` (ignored by Git) or a private directory outside the repository before editing it.
Replace the example hostname in `deploy/sshpd.json` and the Caddy label in `deploy/compose.yaml`.
Set the external network name in `deploy/compose.yaml` to your proxy network.
Set the backend host and port for your SSH destination.

## Build the local image

Run these commands from the repository root:

```sh
sshpd_image=$(mise exec -- ko build --local --platform=linux/amd64 --tags=local ./cmd/sshpd)
docker tag "$sshpd_image" sshpd:local
```

`ko` loads the image into the local Docker daemon without pushing to a registry.
The image contains one Go binary and embedded web assets.

## Initialize state and start

The `sshpd_state` volume stores the SQLite database, backups, and private admin socket.
The volume root must have owner `1000:1000` and mode `0700` before startup.
The container runs as UID `1000` with a read-only root filesystem, no Linux capabilities, and a 512 MiB memory limit.
`automemlimit` derives the Go memory limit from the container limit.

Copy the template, initialize a new volume once, validate the Compose file, and start the container:

```sh
cp -R examples/compose deploy
docker volume create --label com.docker.compose.project=sshpd --label com.docker.compose.volume=state sshpd_state
docker run --rm --network=none --read-only --cap-drop=ALL --cap-add=CHOWN --cap-add=FOWNER --security-opt=no-new-privileges:true --entrypoint /bin/sh --mount type=volume,source=sshpd_state,target=/state busybox:1.37.0 -ec 'chown 1000:1000 /state; chmod 0700 /state'
docker compose -f deploy/compose.yaml config --quiet
docker compose -f deploy/compose.yaml up -d --no-build --pull never
```

The initializer uses `busybox:1.37.0` and exits after setting permissions.
The proxy discovers the container through the configured external network and labels.

## Administration and reload

Run administration commands through the private Unix socket inside the container:

```sh
docker exec sshpd /ko-app/sshpd admin --socket /var/lib/sshpd/admin.sock user list
```

Use the same prefix for the other administration commands in the main README.
The private socket checks the peer UID and is not exposed through Caddy.

After changing only `destinations` or `drop_removed` in `deploy/sshpd.json`, send `SIGHUP`:

```sh
docker kill --signal HUP sshpd
```

Other configuration changes require a container restart.
Restarting or replacing the container ends existing relay streams.

## Stop or remove the deployment

```sh
docker compose -f deploy/compose.yaml stop
docker compose -f deploy/compose.yaml down
```

Neither command deletes the `sshpd_state` volume.
Do not pass `--volumes` to `down` unless you intend to delete users, passkeys, and backups.

## Verify the deployment

1. Confirm HTTPS discovery responds on your configured origin.
2. Create an account through the private admin socket and enroll a passkey.
3. Connect over SSH through the relay and verify that the session survives a brief client disconnect.
