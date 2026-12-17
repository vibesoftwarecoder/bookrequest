# BookRequest

A small self-hosted web app for requesting books. Users sign in, search or browse
books, and send requests to [Readarr](https://readarr.com/). Admins can manage
users and see all requests.

## Features

- Search and browse books (Open Library, Goodreads shelves) with cover art
- One-click requests that add the book to Readarr
- Per-user accounts with bcrypt-hashed passwords; the first account to register becomes admin
- Admin panel for users and requests
- Single Flask file, SQLite storage, no external database

## Quick start (Docker)

```sh
cp .env.example .env     # then set READARR_KEY and the other values
docker compose up -d --build
```

Open <http://localhost:8484> and register. The first user is the admin.

## Configuration

All settings are environment variables (see `.env.example`).

| Variable | Default | Purpose |
|---|---|---|
| `READARR_URL` | `http://readarr:8787` | Readarr base URL |
| `READARR_KEY` | *(empty)* | Readarr API key |
| `QUALITY_PROFILE_ID` | `1` | Readarr quality profile for new books |
| `METADATA_PROFILE_ID` | `1` | Readarr metadata profile for new books |
| `ROOT_FOLDER` | `/data/Books` | Readarr root folder |
| `DATA_DIR` | `/data` | Where the SQLite DB and session key are stored |
| `FLARESOLVERR_URL` | `http://flaresolverr:8191` | FlareSolverr, used to fetch Goodreads pages |

## Run without Docker

```sh
pip install -r requirements.txt
DATA_DIR=./data READARR_KEY=... python app.py
```

## Security notes

- The app listens on `0.0.0.0:8484` over plain HTTP. Put it behind a reverse proxy with TLS if you expose it.
- `DATA_DIR` holds the user database and the session secret (`.secret`). Keep it private and out of git.
- Registration is open. After creating your admin account, restrict access at the proxy if you don't want strangers signing up.

## License

MIT. See [LICENSE](LICENSE).
