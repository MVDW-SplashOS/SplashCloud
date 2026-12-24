# SplashCloud

The server of SplashOS, one program in one container:

- **the Store for the website**: the catalogue, pictures, reviews and permissions of the apps, in a form a browser can use (`/store/…`);
- **accounts** (`/api/v1/…`): a SplashOS account, with what its devices share. The pages and the syncing are `splash-account` in [SplashKit](https://github.com/MVDW-SplashOS/SplashKit).

SplashOS works without any of this. The Store app does not use it.

## Running

```sh
cp .env.example .env     # where it listens, and whether anybody can make an account
docker compose up -d --build
curl http://127.0.0.1:5814/health
```

It listens on this computer only: put a proxy with HTTPS in front of it. The first start fetches the catalogue, which takes a minute; until then `/store/index.xml` answers 503.

Everything is in the volume `data`: `accounts.db`, a copy of it for each of the last days in `backup/`, the files of accounts in `files/`, and the catalogue, which can always be fetched again. Copy `backup/` and `files/` to another computer.

Without Docker: `cargo run`, with `DATA`, `HOST`, `PORT` and `SIGN_UP` in the environment. `CATALOG=/var/lib/flatpak/appstream/splashos/x86_64/active` uses the catalogue of the computer. `cargo test` tries the accounts.

## What the server knows

An account is an email address and a password, or later a passkey. The password never leaves the device:

1. The device makes a master key of it: Argon2id, with 64 MiB, 3 passes and the hash of `splashos-account:` and the email address as salt.
2. Two keys follow from that with HKDF. One proves to the server who somebody is, and the server keeps only a hash of it. The other never leaves the device.
3. The account has a random key of its own, which the server keeps in two locked forms: one opens with the second key, one with the recovery code.
4. Everything the devices share (linked accounts, settings, the list of apps, "install this there") is an *item*, locked with the key of the account. Its real name is inside as well. Pictures are *files*, locked the same way: at most 8 MB each and 500 MB for an account. A device can wait for the next change (`/items?since=…&wait=25`), so an app that is sent from a phone arrives in seconds.

So the server sees the email address, the names of the devices, when they were there, and how many items and files of what size there are. It cannot read an item or make one. Whoever loses the password and the recovery code and every signed-in device loses the items; nobody can bring them back.

Sessions are random tokens, kept as a hash, and go in the `Authorization` header and never in a cookie. Ten wrong passwords for one address in a quarter of an hour are the most it takes.

The Store part keeps no record of who asks for what, and only passes on pictures that are in the catalogue. For reviews it asks ODRS, without saying for whom.

## License

GPL 3, see `LICENSE`.
