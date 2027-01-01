# On-screen message blocks

Each file here is a block of plain-English text the recovery helper prints to
the screen. They live outside the code so you can read exactly what the tool
will tell you without reading any Python. The files hold **no code and no
commands** - only words you see on screen.

`recover_ui.py` loads them by name with its `text()` helper, e.g.
`say(text("welcome"))`. Short prompts, the coloured safety warnings, and
anything with a value filled in at runtime stay in the code, where you can see
exactly what is shown and when.

| File | Where it's shown |
|---------------------|--------------------------------------------------------|
| `welcome.txt`       | the opening screen |
| `step1-key.txt`     | Step 1, before you point it at your `.key` file |
| `step2-rockyou.txt` | Step 2, explaining the rockyou wordlist |
| `step3-fragments.txt` | Step 3, asking for the bits of the password you recall |
| `step4-batches.txt` | Step 4, introducing the batches of guesses |
| `shape-intro.txt`   | the "describe the shape of your password" helper |
| `nonlatin.txt`      | the MultiBit non-Latin password fix, explaining the bug |
| `keyboard.txt`      | the keyboard pass, explaining what a layout mix-up does |
| `no-luck.txt`       | the end screen when nothing matched this round |
