# The home screen and the files it makes

Part of the [MultiBit `.key` password recovery](../README.md) docs.

## The home screen

Once a wallet is set up, every run lands here. It continues from whatever's on
disk, nothing re-asked, and leads with the search:

```
  Where to from here?
  wallet loaded  ·  3 chunks  ·  word list ready  ·  2.1 billion guesses tried

   1  search on its own   recommended - point it at the hash and walk away
   2  build an attempt myself
   3  edit my setup (chunks, word list, wallet)
   4  what I've tried, or start over
   5  write hashcat scripts to run myself (advanced)
   6  try the MultiBit non-Latin password fix   (Japanese, Cyrillic, accents, ...)
   7  try keyboard layout mix-ups   (the computer set to another country's keyboard)
   0  quit

  number, or Enter to search:
```

- **Search on its own** (press Enter) works outward from the shapes near your
  chunks, cheapest first, and keeps going until it finds the password, you stop
  it, or everything left would take too long. It starts with a chunk alone, a
  chunk and up to four digits, and a chunk and one or two symbols. Those are
  what the first batches try, so where they have already run it skips them.
  Walk away and leave it. Stop with Ctrl-C; next time it carries on from where
  it stopped ([stopping and carrying on](#stopping-and-carrying-on)).
- **Build an attempt** walks you through a password part by part, any length. For
  each part you pick what KIND it is: one of your chunks, a word from the list, a
  common word, some digits or symbols, letters, *anything*, or exact text you
  type. It builds and runs *exactly* that, sized in plain English first. No
  pattern is baked in; you compose whatever shape you suspect. (A chunk followed
  by a few unknown characters? That's a chunk, then "anything" with a length.)

  hashcat takes at most 31 characters around one word from a list. A shape
  that puts more around the word, such as a long chunk on each side of it, is
  searched without those combinations. The tool says how many it leaves out
  before it runs, sizes the shape without them, and keeps the figure beside
  the result in `runlog.txt`. The search on its own counts its shapes the same
  way.
- **Edit my setup** is where you add or remove chunks (type a new one to add it,
  or its number with a minus like `-2`), re-point the word list or the wallet, or
  see the common endings measured from *your* word list.
- It **skips anything you've already run**, so the running total only climbs and
  you never repeat work. **What I've tried** lists your runs, and lets you *start
  over* (clear the history) when you want a clean slate.

Choices 6 and 7 are for a password you remember correctly that the wallet
stored as something else: [accented and non-Latin characters](non-latin-passwords.md),
which MultiBit stored wrongly, and a computer
[set to another keyboard layout](keyboard-layouts.md) than the keys you pressed.

Other things that help, any time:

- Add more fragments (**edit my setup → chunks**). More things you actually
  remember moves the needle further than any wordlist.
- Open `frags.txt` in a text editor and add exact spellings you recall.
- Try other password lists: see [Choosing a wordlist](wordlists.md).
- For full control, run any hashcat attack while still keeping the log:
  `sh run.sh --run -- <args>`, explained in
  [Running hashcat by hand](hashcat-by-hand.md).

## Stopping and carrying on

Every batch that finishes is recorded in `runlog.txt`, and the search on its own
never runs it again. The one batch that was running when you stopped carries on
from where it stopped.

hashcat 8 added `--restore-position`, which takes the position from its restore
file, changes into the folder that file was written in, and runs the command
the tool gives it. From that folder hashcat would read the wallet's hash and
the lists, so the tool hands it a restore file only when the file names the
folder the tool is in. A batch therefore resumes only in the folder it was
stopped in, and starts over, with a line saying so, if the folder has been
moved or copied.

Older versions can resume only with `--restore`, which runs whatever command
line the restore file holds. A file in the working folder would then choose
hashcat's options, including the ones that write a found password to disk, and
hashcat itself later fixed that as a security bug (CVE-2026-68766). The tool
never passes `--restore`. That is one of the reasons it runs
[no hashcat older than 8](trust.md#hashcat-is-the-part-you-have-to-check-yourself).

Run one copy of the tool in a working folder at a time. Two copies write the
same run log, so a result can land under the wrong batch, and they share the
restore files. Where hashcat's own files are kept in the working folder, each
start of the tool also empties them, under a hashcat the other copy is running.

## The files it makes

Everything stays in a `tmp/` folder inside the directory you run it from (or in
RAM, if you choose that when it asks; see below):

| File                                                  | What it is                                                                                           |
|-------------------------------------------------------|------------------------------------------------------------------------------------------------------|
| `hash.txt`                                            | the one-line target pulled from your `.key`; with the password it gives away most of your first key  |
| `frags.txt`                                           | the fragment variations it built from what you typed                                                 |
| `frags-bases.txt`                                     | the chunks you typed, exactly as entered                                                             |
| `frags-endings.json`                                  | the endings you chose or it suggested                                                                |
| `frags-multibit.txt`                                  | your chunks re-encoded for the non-Latin pass (raw bytes)                                            |
| `frags-stored.txt` / `shape-baked-stored.txt`         | a chunk list in the bytes MultiBit stored, made when a chunk has accented or non-Latin text          |
| `frags-layouts.txt` / `frags-layouts-typed.txt`       | your chunks as the keyboard mix-ups type them, in the bytes MultiBit stored and as text              |
| `words-layouts.txt`                                   | the common words as the keyboard mix-ups type them (raw bytes)                                       |
| `frags-prepend.rule` / `workshop.rule` / `shape.rule` | your chunks baked into hashcat rules                                                                 |
| `chunk-masks.hcmask`                                  | your chunks embedded in hashcat masks                                                                |
| `typed-mask.hcmask`                                   | exact text you typed into a shape, as a hashcat mask                                                 |
| `runlog.txt`                                          | a log of every batch run and its result (never the password)                                         |
| `hashcat-details.log`                                 | hashcat's full technical output (never the password)                                                 |
| `shape-baked.txt`                                     | a temporary word list, only when a shape has a word in the middle                                    |
| `rockyou.txt`                                         | the password list (if you downloaded it)                                                             |
| `recover-prefs.json`                                  | your preferences, and the path to your `.key` file                                                   |
| `.recover-runs/` · `.recover-delta`                   | resume points, so a stopped batch picks up where it left off                                         |
| `my-attacks.sh` / `my-attacks.bat`                    | editable example hashcat commands, written by the “write hashcat scripts” option                     |
| `hashcat-cache/` · `hashcat-profile/`                 | hashcat's own cache and session files, when it keeps them here (see [Wiping it all](#wiping-it-all)) |

The recovered password is **never** written to a file; it's shown on screen only.
These working files are listed in `.gitignore` so you never accidentally share
them. But the chunks you remember **are** stored in plaintext across several of
the files above (hashcat reads its word lists and rules as plain text, so they
have to be). Treat `tmp/` as sensitive, and wipe it when you're done.

## Wiping it all

The tool offers to wipe everything after a successful sweep, and you can trigger
it yourself from **what I've tried, or start over** (the `w` option). It
overwrites each working file with random bytes and deletes the `tmp/` folder.
The wipe only ever touches that working folder — never the directory you launched
from, your tool copy, or anything above it. The `--reveal` step writes nothing to
disk, so there it has nothing to wipe and doesn't ask.

A `.key` file inside `tmp/` gets a step of its own. It is the one thing in
there the tool did not make, and the tool cannot tell a copy from the only one
you have. The offer to wipe says a `.key` file is in the folder. Say yes to
the wipe and the tool names the file, says what deleting the only copy costs,
and asks whether to delete that too. Enter keeps it, whatever Enter did at the
question before: the working files go, and the `.key` file stays where it was,
in a `tmp/` that holds nothing else. It goes only when you type `y` there.
The step covers any file with `.key` in its name, and any file that starts the
way a MultiBit key export does under another name. Keeping your `.key` copy
outside `tmp/` avoids the question altogether.

Any other file in `tmp/` that the tool did not write gets the same treatment
in a second step: a `multibit.wallet`, a `wallet.dat`, an export with no
password saved as text, a word list you copied in. The tool knows its own
files by name, names the rest, and deletes them only when you type `y`.

A file can have a second name in another folder (a hard link). The two names
are one file, so overwriting it in `tmp/` would destroy it under the other name
as well. The wipe removes such a file from `tmp/`, leaves its contents alone,
and says how many files it treated that way. On a Windows disk opened from
Linux that can be every file Windows wrote: the usual Linux driver counts a
file's short DOS name as a second name. Those files are deleted and not
overwritten.

If something will not go, the wipe says how many things it left and where. A
file that another program has open on Windows is one case, and a folder the
tool is not allowed to read is another. Once nothing is using them, delete the
folder by hand.

hashcat keeps files of its own as well, and where it keeps them decides whether
the wipe reaches them.

**In the working folder**, they are wiped with it. hashcat can be told where
to keep its files, and the tool tells it in two cases: whenever the working
files are in memory (RAM mode), and on disk when you start it with
`--hashcat-files-here`:

```
sh run.sh --hashcat-files-here        # Mac / Linux
run.bat --hashcat-files-here          # Windows
```

A working folder started that way once goes on doing it, with or without the
flag. hashcat gets two folders there, `hashcat-cache/` and `hashcat-profile/`,
and the tool empties both every time it starts. hashcat loads the compiled
kernels it finds in its cache, so nothing that was in those folders before the
tool started is handed to it. The price is that hashcat compiles its kernels
again on every start. On an Apple-chip Mac that added about half a second to
the first batch of each kind. It has not been measured on other hardware. The
commands in `my-attacks.sh` name the two folders as well, so a run by hand
from that file keeps its files there too.

Turning this on does not reach back. What hashcat kept on runs made before
that stays in its own folders. The tool keeps a note of such runs in the
working folder, and says at each start and after a wipe that those files are
still there. The list further down says what they are and how to clear them.

One file still lands in hashcat's own cache folder: `module_options.so.cache`,
beside an empty `kernels` folder. The tool has to ask hashcat whether it takes
the two options, and hashcat writes that file while answering. It is a table
of the options hashcat's own modules take, the same whatever hashcat is run
on. It shows that hashcat was run on this computer and nothing about your
search.

**In hashcat's own folders**, which is what happens otherwise, neither the wipe
nor RAM mode reaches them. The tool says so after a wipe. Where those folders
are depends on where hashcat came from:

| hashcat from             | its cache                          | its session files                                                  |
|--------------------------|------------------------------------|--------------------------------------------------------------------|
| the hashcat.net download | `cache` in the folder you unpacked | the folder you unpacked, beside the program                        |
| Homebrew                 | `~/.cache/hashcat/cache`           | `$(brew --prefix)/Cellar/hashcat/<version>/share/hashcat/sessions` |
| a Linux package          | `~/.cache/hashcat/cache`           | `~/.local/share/hashcat/sessions`                                  |

The download's cache is what it left behind on Linux in this project's
automated tests, and Homebrew's row is from runs on a Mac. Where the download
keeps its session files, what it does on Windows, and the row for a Linux
package of hashcat 8 are read from hashcat's source and have not been seen.

hashcat keeps three things there that describe your search:

- **A cache entry for every word list it read**, one file per list in
  `feeds/wordlist` under its cache. It records the list's file name, its size
  and a hash of its contents, and not the words. `frags.txt` is one of those
  lists. A hashcat older than 8, which earlier versions of this tool would
  run, kept `hashcat.dictstat2` instead, in `~/.local/share/hashcat` or
  `~/.hashcat`, with each list's size and timestamps.
- **Session files.** This tool keeps its restore files in the working folder
  and switches hashcat's log off. Under Homebrew a current run leaves only a
  process-id file and an empty folder per batch, named after a fingerprint of
  the batch. The hashcat.net download left nothing once a batch had ended.
  Runs made with a version of this tool from before `--logfile-disable` was
  added, or by hand without it, left a `.log` per session that lists every
  mask tried (your chunks included) and the folder you ran from. A run by hand
  without `--restore-disable` also leaves `hashcat.restore`, which holds the
  whole command line.
- **The kernels it compiled**, in `kernels` under its cache. Their names carry
  the hash mode, 22500 for MultiBit Classic, and the kind of batch. They show
  that a MultiBit wallet was searched for on this machine, and nothing about
  the guesses.

To clear all three, delete the cache folder (hashcat rebuilds it on the next
run) and the session files.

One honest limit: on an SSD or a USB stick, overwriting in place is **not** a
guarantee the old bytes are gone, because the drive may have written them to a
spare block (wear-levelling). If you copied the folder onto a USB stick to run on
another machine, that stick holds your chunks too. For a real guarantee, work on
an amnesic Tails system (nothing is written to disk) or a full-disk-encrypted
machine. You can also wipe by hand:

```
rm -rf tmp            # Mac / Linux
rmdir /s /q tmp       # Windows
```

## Keeping the fragments in RAM only

On Linux or Tails, the tool asks at the start where to keep the working files:
on disk or in memory. In memory (`/dev/shm`) nothing is written to persistent
storage and everything clears on reboot, so the chunks you typed never touch the
disk. The trade-off is that a search can't span a reboot, which matters for a
hard password you want to grind at over days or weeks; on disk it stops and
resumes. It only asks on a fresh start, so resuming an existing search doesn't
prompt again. macOS and Windows have no standard RAM disk, so there it doesn't
ask and always uses the `tmp/` folder on disk.
