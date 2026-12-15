# servicemap

Identify services behind open ports with light protocol probes.

## Features

- speaks HTTP/SSH/FTP/SMTP/MySQL/Redis/MongoDB to confirm the service + version
- flags exposed no-auth Redis/MongoDB instances
- standard library only

## Usage

```
    python servicemap.py 192.0.2.10
    python servicemap.py host -p 22:ssh,6379:redis,27017:mongodb
    python servicemap.py host -j
```

Run `python servicemap.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [xdavidhu/portSpider](https://github.com/xdavidhu/portSpider) by David Schutz,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
