# A password typed on another keyboard layout

Part of the [MultiBit `.key` password recovery](../README.md) docs.

A computer turns key presses into characters by its keyboard setting. What is
printed on the keys plays no part. If the computer was set to one layout while
you pressed the keys of another, MultiBit stored different characters from the
ones you remember, and a search for the password as you remember it misses.

The tool has a pass for this. It takes the chunks you remember, works out which
keys type them on one keyboard, and tries what the same keys type on another.

## When it happens

- A laptop or a keyboard bought in another country.
- A fresh install, a second user account or a remote desktop that was still on
  US English when you set the password.
- A second language you switch to with a shortcut, left switched on.
- A Mac keyboard on a PC, or a PC then and a Mac now. The UK layouts of the two
  have `"` and `@` in each other's places.
- US International, the usual setting in the Netherlands and Brazil. On it the
  keys `'` `"` `` ` `` `~` `^` type nothing until the next key, then put an
  accent on it.

## What it does to a password

| The keys you pressed type this | On a keyboard for | The computer was set to | It received    |
|--------------------------------|-------------------|-------------------------|----------------|
| `crazy`                        | US English        | German                  | `crayz`        |
| `Zebra2013!`                   | German            | US English              | `Yebra2013!`   |
| `p@ss`                         | US English        | UK English              | `p"ss`         |
| `me@home`                      | UK English (Mac)  | UK English              | `me"home`      |
| `qwerty2013`                   | US English        | French                  | `azertyéà&"`   |
| `password`                     | US English        | Russian                 | `зфыыцщкв`     |
| `пароль`                       | Russian           | US English              | `gfhjkm`       |
| `caf'e`                        | US English        | US International        | `café`         |
| `m"unchen`                     | US English        | US International        | `münchen`      |

The French row shows why a year on the end needs care: the French number row
types `&é"'(-è_çà` until Shift is held.

Many of these land outside plain ASCII, where MultiBit's
[non-Latin bug](non-latin-passwords.md) applies as well: it stored one byte for
each character. The pass gives hashcat those bytes.

## What the tool asks

At the start it asks whether the computer could have been set to another
keyboard. A yes, or a "not sure", brings three more questions.

1. Which system MultiBit ran on: Windows, Mac, Linux or not sure. This limits
   which layouts the computer could have been set to, and settles what a dead
   key does before a letter it cannot accent.
2. Which countries or languages the keyboards could have been from, as many
   as apply: the keyboard you set the password on, the one you have typed it
   on since, and what either computer was set up for. The screen lists 24
   common places to pick by number or name. Any other country, language or
   layout name works too, from the 663 layouts the tool knows: `japan`,
   `polish qwertz`, `turkish f`, `bepo`. The start of a name is enough
   (`icel`), and a misspelt one is answered with the names near it. A name
   that fits several layouts lists them to choose from. Enter on its own
   takes the 32 commonest layouts, each against every other.
3. Which of the pairs it proposes to leave out, if any.

Before the second question the tool offers a place to start, where it has one:

- The layouts this computer is set to. It reads them from the system's own
  settings: `~/Library/Preferences/com.apple.HIToolbox.plist` on a Mac,
  `/etc/default/keyboard` on Linux, and the `Keyboard Layout\Preload` registry
  key on Windows. It starts no program for this and writes nothing.
- The layouts with a key of their own for accented or non-Latin letters in
  your chunks. `größe` points at German and `señor` at Spanish. A letter that
  more than four layouts have a key for, such as `é`, points nowhere.

Take the offer, add to it, or turn it down and name the layouts yourself. The
wallet may have been made on another computer, so the offer is a guess.

From the Netherlands on Windows it proposes:

```
   1  US International and US English
        the keys for café type caf'e
   2  US International and Dutch
        the keys for Qwerty2@ type Qwerty2"
   3  US English and Dutch
        the keys for Qwerty2@ type Qwerty2"
```

Each pair is tried both ways round: the keys of the first with the computer set
to the second, and the keys of the second with the computer set to the first.

Only the layouts you name are paired. The Netherlands brings US English
because Dutch computers are set to it or to US International far more often
than to the Dutch layout, and Russia, Ukraine, Greece and Israel bring it
because it is the Latin layout installed beside theirs. Anywhere else, name it
yourself if the computer could have been left on it: a new install, a second
account and a remote desktop often are. One layout alone makes no mix-up, so
the tool asks for a second.

## What the pass tries

It runs after the first batches when you picked keyboards at the start, and any
time from the home screen (choice 7). For every form of your chunks, in the
capitals and with the endings the other batches use, it tries:

- the chunk as each mix-up types it
- that, then up to four keys of the number row
- that, then one or two symbol keys
- two chunks together
- a chunk and one of the 10,000 common words, in either order, both retyped

The number row and the symbol keys are tried as what those keys type under the
mix-ups you picked, along with the digits and symbols themselves.

If none of that matches it offers to try the keyboards you picked against
each of the 663 layouts, both ways round. Picking three layouts makes about
3,900 mix-ups, so the cost grows with how many you pick, and the size of the
catalogue adds little. With that many mix-ups the common words are left out,
because retyping each of them for every mix-up would make millions of lines
before hashcat started, and the number-row batch tries three keys or fewer
where four would pass a trillion guesses.

## When it finds the password

The password screen shows the bytes that open the wallet, which is the line to
write down. Under it the tool says which keyboard the keys were pressed for,
which layout the computer was set to, and what those keys type on your keyboard,
so you can see that the password you remembered was the right one.

## What it leaves out

- It retypes your chunks and the common words. A part of the password you have
  not given as a chunk stays as it is, and the long password list is not
  retyped. Give the parts you remember as chunks.
- The search on its own (choice 1) does not use the retyped chunks.
- Caps Lock, and input methods for Chinese, Japanese and Korean.
- The extra key of the Brazilian ABNT2 keyboard, which carries `/` and `?`.
- On the 32 common layouts a character typed with AltGr, or Option on a Mac,
  is followed only where it is printed on the key. Where the tool has no Mac
  layout for a language it
  uses the PC one on a Mac too. The letters and the Shift level match, and the
  Option level may not.

Reading the layouts from the registry is run by the tests on GitHub's Windows
machines, which are set to one layout, and on no other Windows machine. The
Linux file is the Debian and Ubuntu one; a desktop that keeps its layouts
elsewhere gives no offer. Where the settings cannot be read the question is
asked without one.

What a dead key does before a letter it cannot accent is written from how
Windows, macOS and Linux are documented to behave, and has not been checked on
a running copy of each. Answering "not sure" to the system question tries every
reading.

## The layouts

There are 663. Thirty-two are the common layout of a country or language and
were checked by hand:

US English, US International, UK English, UK English (Mac), German, German
(Mac), Swiss German, Swiss French, Swiss German (Mac), French (AZERTY), French
(Mac), Belgian (AZERTY), Dutch, Spanish, Spanish (Latin America), Italian,
Italian (older Mac, QZERTY), Portuguese, Brazilian (ABNT2), Swedish and
Finnish, Norwegian, Danish, Czech (QWERTZ), Hungarian, Turkish (Q), Canadian
French, Russian, Ukrainian, Greek, Hebrew, Dvorak and Colemak.

The other 631 are the rest of
[xkeyboard-config](https://gitlab.freedesktop.org/xkeyboard-config/xkeyboard-config)
2.46, the layout data Linux uses: every layout and variant it lists, from
Japanese, Polish, Arabic and Thai to BÉPO, Neo and Workman. They are in
[`keyboard_layouts_more.py`](../keyboard_layouts_more.py), which is generated
and holds data only. xkeyboard-config is the work of its authors, under
[these terms](xkeyboard-config-COPYING.txt).

## How far to trust the tables

The plain and Shift levels of the 32 were read from xkeyboard-config and each
table was compared with it key by key. Three keys follow Windows where the two
differ, and [`keyboard_layouts.py`](../keyboard_layouts.py) says which. Their
AltGr level is written by hand from the Windows and Mac layouts.

The 631 are xkeyboard-config's tables as they stand, at all three levels, and
nobody has compared them with Windows or macOS one by one. Where Windows gives
a layout of the same name different keys, the tool follows Linux. A keyboard
with more than the usual 48 character keys loses the extra ones, such as the
yen and `ro` keys of a Japanese keyboard.

[`test_keyboard_layouts.py`](../test_keyboard_layouts.py) and
[`test_keyboard_layouts_more.py`](../test_keyboard_layouts_more.py) hold the
facts the tables are tested against, each one checkable against a picture of
the keyboard.
