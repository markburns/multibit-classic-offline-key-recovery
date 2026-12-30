# Vendored files

These two files are the [asciinema-player](https://github.com/asciinema/asciinema-player)
web player, vendored so the demo recordings on the docs site play without
loading anything from a third-party CDN. They are release v3.19.0 (the
bundle exposes the `AsciinemaPlayer` global used in `../index.html`). The
recordings are asciicast v3, which the player reads from v3.10 on.

Recorded so anyone can check the copy here matches a clean download (SHA-256):

```
808731d0463da04f6426972a5f929f1030988e0a003444a83741d64a17a7f128  asciinema-player.min.js
356c78feca80075c9f976a9cc078acd0b9ed02b4dba97718cc97d435f5d906e0  asciinema-player.css
```

The player runs only on the GitHub Pages docs site, to play the `*.cast`
recordings. It is never loaded, imported, or executed by the recovery tool
itself, which is pure standard-library Python with no web component.

If you update it, replace both files from an official asciinema-player release
and update the hashes above. Bump the `?v=` on both URLs in `../index.html` to
the new release too: the file names don't change, so without it a browser keeps
running its cached copy of the old player.
