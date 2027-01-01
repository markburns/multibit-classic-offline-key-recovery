# Non-Latin and accented passwords

Part of the [MultiBit `.key` password recovery](../README.md) docs.

If your password had Japanese, Arabic, Cyrillic, Greek, emoji, or even an
accented Latin letter like `é` or `ñ`, a normal search can miss it even when you
remember the password exactly. MultiBit Classic had a bug here, and this tool has
a pass that works around it.

Accented letters also turn up in a password nobody meant to put them in. On a
computer set to US International, or to another country's keyboard, the keys
you pressed can type them: see
[A password typed on another keyboard layout](keyboard-layouts.md).

## The bug

MultiBit passed your typed password to Spongy Castle's `PKCS5PasswordToBytes`,
which converts each character to a single byte with a plain Java `(byte)` cast:
it keeps the low byte and throws away the high byte. Pascal Bergeron documented
this in detail at
[pascal-bergeron.com](https://pascal-bergeron.com/en/posts/multibit-corrupt-password/).

So a character like `é` (U+00E9) was stored as the one byte `E9`, and the euro
sign `€` (U+20AC) was stored as `AC`. A cracker that feeds the normal UTF-8 form
of your password (`é` is `C3 A9`, `€` is `E2 82 AC`) hashes different bytes than
your wallet did, and never matches, even with the right password.

## What the tool does

Answer **yes** to the question at the start ("Did your password have any
non-Latin or accented characters?") and, when the quick batches miss, it runs a
MultiBit non-Latin pass. You can also run it any time from the home screen
(option 6).

It takes the parts you remember, re-encodes them the same mangled way MultiBit
did (keeping the low byte of each character), and tests those exact bytes with
hashcat. It tries the parts on their own, then with up to four trailing digits (a
year or PIN), then with one or two symbols.

Every other batch treats your own text the same way. A chunk with accented
or non-Latin characters, and exact text you type into a shape, reach hashcat as
the bytes MultiBit stored, whether the chunk stands alone, beside a word from
the list, or around one. A batch logged before the tool did this searched the
typed text, so it runs again.

A password found this way is shown as the bytes MultiBit stored, with each
byte that is not plain text written as `\\xNN` (`caf\\xe9` for "café"). Those
bytes are what open the wallet, so that is the line to write on paper, and any
keyboard can type it back. Under it the tool shows text that MultiBit would
store as the same bytes, with your chunk put back where it fits. That text may
not be what you first typed, because different characters can be stored as the
same byte.

Two things are still tested as the bytes in the file: the words of a password
list such as `rockyou.txt`, and anything you run by hand with the scripts from
"write hashcat scripts". If a word you need has such characters, give it as a
chunk.

If it finds the password, it shows it to you the way you'd recognise it, and
handles the mangling for you when you reveal the private key and sweep. The
reveal uses the stripped bytes automatically on every system, Windows included.
A clean Linux or Tails machine is still the safer place for that step.

## What it needs from you

The tool can only re-encode text you can give it, so this pass needs you to type
or paste the non-Latin part you remember. If you don't remember any of it, there
is nothing to mangle and test.
