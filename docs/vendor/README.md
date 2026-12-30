# Vendored files

These two files are the [asciinema-player](https://github.com/asciinema/asciinema-player)
web player, vendored so the demo recordings on the docs site play without
loading anything from a third-party CDN. They are the player's v3 line (the
bundle exposes the `AsciinemaPlayer` global used in `../index.html`).

Recorded so anyone can check the copy here matches a clean download (SHA-256):

```
b2954ab7899782e1c1359236e2039a2230b9e9fcfb70abc63ae0637186d5c1e5  asciinema-player.min.js
4f1e20ee2fc8d116c9e78ef0e9afc3c05767e73ee207ec0214563ba6d75206aa  asciinema-player.css
```

The player runs only on the GitHub Pages docs site, to play the `*.cast`
recordings. It is never loaded, imported, or executed by the recovery tool
itself, which is pure standard-library Python with no web component.

If you update it, replace both files from an official asciinema-player release
and update the hashes above.
