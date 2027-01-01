# MultiBit `.key` password recovery

A step-by-step helper for recovering the password to **your own** MultiBit
Classic bitcoin wallet. You run one command, it asks you a few questions, and it
does the rest with the free tool [hashcat](https://hashcat.net/hashcat/).

It runs offline, shows you every command before it runs, and never sends your
wallet, key, or password anywhere.

**On this machine** - crack the password, reveal the key and sign the sweep, all offline:

![A full run on one machine: reading the .key file, trying batches of guesses,
finding the password, then revealing the key and walking through the sweep.](docs/demo.gif)

**On a clean Tails machine** - crack here, carry the password on paper, reveal the key offline on Tails:

![A run that stops once the password is found, shows it to write down, and hands
off to a clean Tails machine for the reveal.](docs/tails-demo.gif)

**When the quick shapes miss** - the fast guesses don't land it, so the tool lays out the longer-shot attacks with time estimates; pick one and leave it running:

![A run where the common shapes don't find the password, so the tool lists the
parked longer-shot attacks with rough time estimates to choose from.](docs/unattended.gif)

Only ever do this for a wallet **you own**. Keep your computer offline and work
on a **copy** of your `.key` file. If you want to know why it is safe to run
before you start, read [How to trust this](docs/trust.md).

## Nobody needs your files to help you

People who lost a wallet are a target. Someone who offers to run the recovery
for you, or to "check" a file, is trying to take the coins.

- Never send anyone your `.key` file, your password, or anything from the
  tool's working folder `tmp/`. That includes `hash.txt`: with it, whoever
  guesses the password also gets most of your first private key.
- Never attach those to an issue here, or paste them into a chat, a forum or an
  AI assistant. A question about the tool needs only what the screen said, with
  any chunk of your password taken out.
- This tool is published at one address:
  <https://github.com/markburns/multibit-classic-offline-key-recovery>.
  A copy from a search result, an advert, a message or another account is not
  this tool, however alike it looks. The author will never contact you first.
- Once the coins have moved, do not put the old key into a site or app that
  offers to claim fork coins for you.

## What you need

1. A Mac, Linux, or Windows computer.
2. Your MultiBit Classic `.key` file. It's inside your backup at
   `…-data/key-backup/yourwallet-*.key`. Make a copy to work on.
3. About 20 minutes, maybe more depending on how much of your password you
   remember. Any parts you can recall, even a little, help a lot.

## Quick start

You need two free tools: hashcat (does the cracking) and Python 3 (runs this
helper). Install hashcat first; the launcher in step 3 sorts out Python.

**1. Install hashcat**, version 8 or later:

| System  | How                                                                                         |
|---------|---------------------------------------------------------------------------------------------|
| Mac     | `brew install hashcat` (first get [Homebrew](https://brew.sh))                              |
| Linux   | download the hashcat binaries from [hashcat.net](https://hashcat.net/hashcat/), unpack them |
| Windows | download the hashcat binaries from [hashcat.net](https://hashcat.net/hashcat/), unpack them |

The download is one `.7z` file that holds hashcat for Linux and for Windows.
[7-Zip](https://www.7-zip.org/) unpacks it on Windows. On Linux:

```
sudo apt install 7zip          # for the 7z command, if you don't have it
sha256sum hashcat-8.1.0.7z     # check it before you unpack it, see below
7z x hashcat-8.1.0.7z
```

hashcat runs with your user's access, so check the download before unpacking
it. For `hashcat-8.1.0.7z` the SHA-256 is

```
876b8f03c980580a5293334476ddf9ebf5781c4f730c87373c1b4d44eeea97a0
```

which is the file whose PGP signature verified against hashcat's signing key on
2026-12-31. On Windows, `certutil -hashfile hashcat-8.1.0.7z SHA256` prints the
same value. For any other version, or to avoid relying on this page, download
the `.asc` file beside the release and run
`gpg --verify hashcat-X.Y.Z.7z.asc hashcat-X.Y.Z.7z`.

hashcat runs from that folder, with nothing more to install. The helper asks
where hashcat is each time it starts and finds none, and you give it the
unpacked folder. On Linux, a link saves you typing that:

```
sudo ln -s "$PWD/hashcat-8.1.0/hashcat.bin" /usr/local/bin/hashcat
```

On Linux hashcat also needs a driver it can compute on. hashcat.net lists what
each kind of graphics card needs, on the page you download from. With none of
those, hashcat runs on the processor through PoCL:
`sudo apt install pocl-opencl-icd ocl-icd-libopencl1`. That is far slower than
a graphics card, and it works.

The helper runs no hashcat older than version 8, and stops with the steps
above if it finds one. What `apt install hashcat` gives you is older (6.2.6 on
Ubuntu 24.04, 7.1.2 on Ubuntu 26.04), so remove that package if you have it, or
the helper finds it first. Version 8 fixed security bugs in how hashcat reads
its files, and it is the first that can safely carry on a batch you stopped.
[More on why, and how to check the download](docs/trust.md#hashcat-is-the-part-you-have-to-check-yourself).

**2. Download this folder** from the releases page,
<https://github.com/markburns/multibit-classic-offline-key-recovery/releases>:
under the newest release, "Source code (zip)", then unzip. Type or check that
address yourself. No other site or account publishes this tool.

A release is a fixed copy, where the green "Code" button gives whatever was
last changed. For release `v1.0.0` the zip's SHA-256 is

```
5cb9132f79e1e6e4806eeff348b50b15254d61fb5fe807253e9e2a4dad1c64ab
```

(`shasum -a 256` on a Mac, `sha256sum` on Linux, `certutil -hashfile … SHA256`
on Windows). [What that check does and does not show](docs/trust.md#get-it-from-the-one-place-it-is-published).

**3. Run the helper:**

| System      | How to start it                                    |
|-------------|----------------------------------------------------|
| Mac / Linux | open Terminal in this folder, then run `sh run.sh` |
| Windows     | double-click `run.bat`                             |

The launcher finds Python 3 for you. If Python isn't installed yet, it prints the
one command to get it; install it, then start the launcher again. (Prefer to do
it by hand? `python3 -E -s -S recover.py` is what the launcher runs, from this
folder: the helper stops if it is started from any other. The three flags start
Python without any package you have installed, so nothing else loads alongside
the helper.)

That's it. The first time, it sets up once: reads your `.key`, gets the word
list, asks for the bits you remember, then tries the cheap common shapes. After
that, every run picks up from a [home screen](docs/everyday-use.md) that continues
from where you left off; just start the launcher again any time.

## Documentation

The guide is split so you only read the part you need:

| Doc                                                                    | What's in it                                                                                                 |
|------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| [How it works, in plain words](docs/how-it-works.md)                   | the four steps, how it builds its guesses, and a full example run                                            |
| [Running on an offline computer](docs/offline.md)                      | the air-gapped setup, and signing a sweep without putting the machine online                                 |
| [Finding the password on a separate machine](docs/separate-machine.md) | let a faster or spare machine do the grinding while your `.key` stays put                                    |
| [If it finds your password](docs/moving-your-coins.md)                 | the sweep, step by step, and how to set the fee on an old wallet                                             |
| [The home screen and the files it makes](docs/everyday-use.md)         | what every run lands on once you're set up, and what it writes to disk                                       |
| [Non-Latin and accented passwords](docs/non-latin-passwords.md)        | the MultiBit bug that mangles Japanese, Cyrillic, accents, and the pass that works around it                 |
| [A password typed on another keyboard](docs/keyboard-layouts.md)       | what a computer set to another country's keyboard layout stored, and the pass that retypes your chunks       |
| [Choosing a wordlist](docs/wordlists.md)                               | when rockyou isn't enough, and which lists to try next                                                       |
| [Running hashcat by hand](docs/hashcat-by-hand.md)                     | drive hashcat yourself, with the attack modes and mask tokens explained                                      |
| [How to trust this](docs/trust.md)                                     | the safety claims, the few functions to read, verifying the download, and the tests                          |
| [Security audit](docs/security-audit.md)                               | a source-level review: findings, what's already hardened, the threat model, and how to re-verify it yourself |
| [How it compares to btcrecover](docs/vs-btcrecover.md)                 | why a dedicated hashcat run is far faster for this one wallet format                                         |

## Credits

- [hashcat](https://hashcat.net/hashcat/) does the actual cracking (mode 22500,
  "MultiBit Classic .key (MD5)").
- [SecLists](https://github.com/danielmiessler/SecLists) hosts the `rockyou` list.

## License

[PolyForm Noncommercial License 1.0.0](LICENSE).

In plain words: use it, change it, and share it freely for any **non-commercial**
purpose, such as recovering your own wallet, learning from it, or improving it. It
is deliberately **not** licensed for commercial use. This is a free tool for
people getting their own coins back, not a base for someone to build a paid
product or service on. If you want to use it commercially, that isn't granted
here.

It is provided **as is**, with no warranty and no liability, as far as the law
allows (see the "No Liability" section of the license). Recover a wallet **you
own**.
