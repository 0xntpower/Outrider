<p align="center">
  <img src="assets/outrider.svg" alt="Outrider icon" width="120">
</p>

# Outrider

Outrider is a self-hosted website security scanning orchestrator. It runs several popular web security scanners as one scan, uses each for what it does best, and gives you one report that is easy to read. It ships as a Docker Compose app for x86-64 (amd64) Docker hosts, Unraid included. There is no arm64 image yet.

## Status

Outrider is early. The server, its image and the release pipeline work, and the dashboard is a placeholder page. Nothing scans yet.

## Keep it private

Outrider sends requests to any address it is given. Anyone who can reach its dashboard can use it to send requests from inside your network: to your router, your other services, or anything else the host can reach. Never expose it to the internet or to people you do not trust.

`compose.yaml` publishes the dashboard on `127.0.0.1` only, through `OUTRIDER_BIND`. Leave that default alone. To use Outrider from another machine, open an SSH tunnel to the Docker host instead of changing the bind address:

```sh
ssh -L 8730:127.0.0.1:8730 user@docker-host
```

Then open http://127.0.0.1:8730 on the machine you ran it from.

## Install with Docker Compose

You need an x86-64 (amd64) host with Docker and the Compose plugin. Make a directory for Outrider and download `compose.yaml` into it:

```sh
mkdir outrider && cd outrider
curl -fsSL -o compose.yaml https://github.com/0xntpower/Outrider/releases/latest/download/compose.yaml
```

Every setting has a default. To change one, download the settings template as `.env` beside `compose.yaml` and edit it:

```sh
curl -fsSL -o .env https://github.com/0xntpower/Outrider/releases/latest/download/env.example
```

| Variable | Default | What it sets |
|----------|---------|--------------|
| `OUTRIDER_VERSION` | `latest` | The image tag: a release version such as `0.1.0`, or `latest` |
| `OUTRIDER_BIND` | `127.0.0.1` | The host address the dashboard is published on |
| `OUTRIDER_PORT` | `8730` | The host port the dashboard is published on |
| `OUTRIDER_DATA` | `./data` | The host directory Outrider keeps its state in |

Outrider runs as uid 65532, so create the data directory with that owner. If you changed `OUTRIDER_DATA`, use that path instead of `data`:

```sh
mkdir -p data && sudo chown 65532:65532 data
```

Start it:

```sh
docker compose up -d
```

Open http://127.0.0.1:8730. From a shell, `curl http://127.0.0.1:8730/healthz` returns the running version.

## Install on Unraid

Outrider runs on Unraid through the Compose Manager plugin.

1. Install **Compose Manager** from the Apps tab.
2. Open the Unraid terminal and create the data directory:

   ```sh
   mkdir -p /mnt/user/appdata/outrider/data && chown 65532:65532 /mnt/user/appdata/outrider/data
   ```

3. On the Docker tab, in the Compose section, click **Add New Stack** and name it `outrider`.
4. Click the gear icon next to the stack, then **Edit Stack**, then **Compose File**. Paste the contents of `compose.yaml` from the [latest release](https://github.com/0xntpower/Outrider/releases/latest) and click **Save Changes**.
5. Open **Edit Stack** again, choose **ENV File**, enter this line and save:

   ```
   OUTRIDER_DATA=/mnt/user/appdata/outrider/data
   ```

   Without it, `./data` resolves to the stack's folder on the flash drive. The other variables in the table above go in the same file.
6. Click **Compose Up**. Turn on **Auto Start** if Outrider should start with the array.

The dashboard listens on the server's own `127.0.0.1:8730`. Reach it with the SSH tunnel from [Keep it private](#keep-it-private), using your server's name or address, for example `ssh -L 8730:127.0.0.1:8730 root@tower`. SSH has to be turned on under Settings > Management Access.

## Updating

Pulling brings new images, never a new `compose.yaml`, so update in this order, from the directory that holds `compose.yaml`:

1. Read the [release notes](https://github.com/0xntpower/Outrider/releases) of each release since yours. The same notes are in [CHANGELOG.md](CHANGELOG.md).
2. When a release changes `compose.yaml`, the top of its notes says so and gives the step to fetch the new file, which is usually:

   ```sh
   curl -fsSL -o compose.yaml https://github.com/0xntpower/Outrider/releases/latest/download/compose.yaml
   ```

   Your `.env` stays as it is.
3. If `.env` pins `OUTRIDER_VERSION` to a release, set the new version there.
4. Pull the new images and recreate the containers:

   ```sh
   docker compose pull
   docker compose up -d
   ```

On Unraid, read the notes first as well. When a release changes `compose.yaml`, paste the new file under **Edit Stack** > **Compose File**. Then click **Update Stack**, which pulls the images and recreates the containers whose image changed.

## Developing

You need an x86-64 (amd64) machine with Docker, and Python 3.11 or later. `make.py` runs every build, lint and test step inside a pinned build container, which it builds on first use, so the first run takes several minutes.

```sh
git clone https://github.com/0xntpower/Outrider.git
cd Outrider
python make.py -h
python make.py check all
```

Use `python3` where `python` is not on your path. `dev` is the default branch. Branch from it, and run `python make.py check all` before your work merges back. The conventions are in [CLAUDE.md](CLAUDE.md) and the coding standards in [docs/standards](docs/standards).

## License

Apache License 2.0. See [LICENSE](LICENSE).
