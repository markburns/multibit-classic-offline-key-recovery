"""What the script waits to see and then types, for each demo.

A step names a piece of text the tool prints. When it is on screen the script
waits about as long as a person would take to read what is new, types the
reply, and presses Enter. demo/test_scenarios.py checks every piece of text
against what the tool can print, so a reworded prompt fails a fast test here
before it stalls a recording.
"""

SHOWN_ROWS = 30
SHOWN_IDLE_LIMIT = 1.5
SHOWN_SPEED = 1.3

CTRL_C = "\x03"


class Step:
    def __init__(self, expect, reply="", *, enter=True, hold=None, timeout=180):
        self.expect = expect
        self.reply = reply
        self.enter = enter
        self.hold = hold
        self.timeout = timeout


def key(expect, keys, **options):
    """Press keys with no Enter after them, as Ctrl-C is pressed."""
    return Step(expect, keys, enter=False, **options)


def watch(expect, seconds=0, **options):
    """Wait for something to come up and look at it for a while, typing nothing."""
    return Step(expect, enter=False, hold=seconds, **options)


class Scenario:
    def __init__(self, cast, about, size, font_size, password, steps):
        self.cast = cast
        self.about = about
        self.size = size
        self.font_size = font_size
        self.password = password
        self.steps = steps


WALLET = "demo-wallet.key"

# A remembered "hunter" with one digit after it is what the first batch tries,
# so the search is over in seconds.
IN_THE_LIST = "hunter2"
IN_NO_LIST = "Zq7#vK2m!pX9wL4s"


def from_the_start(*remembered):
    """Every screen from the first to the question of where the key is revealed."""
    return [
        Step("Noted which hashcat this is? Press Enter."),
        Step("Is the original .key safe somewhere else?", "y"),
        Step("Any such characters (or not sure)?"),
        Step("Could that have happened (or not sure)?"),
        Step("Ready to start?"),
        Step("Path to your .key file:", WALLET),
        Step("Press Enter for the next step."),
        Step("Press Enter for the next step, or 'b' to go back:"),
        *[Step("(or Enter to finish):", chunk) for chunk in remembered],
        Step("(or Enter to finish):"),
        Step("(comma separated, or Enter to keep just those):"),
    ]


def batches(count):
    return [Step("Run it?") for _ in range(count)]


def saying_nobody_is_watching():
    """The tool notices asciinema and asks before it shows a secret, then asks
    what it asks everyone."""
    return [Step(question, "y") for question in (
        "Show it in the recording anyway?",
        "Camera and phones away from the screen?",
        "Screen-share, calls, and recording all off?",
        "TV and second-display mirroring off?",
        "Clipboard history and sync off",
        "No background screen capture (Windows Recall) or terminal logging?",
        "Alone, with no one able to read over your shoulder?",
    )]


def typed_back_from_paper(password):
    """The tool hides what is typed here, so none of it shows in a recording."""
    return Step("The password from your paper:", password)


def signing_offline(password):
    return [
        Step("At the box that takes the keys? Press Enter."),
        Step("Wallet made? Press Enter."),
        Step("Copied something else? Press Enter."),
        Step("Key in the wallet? Press Enter to wipe it off this screen."),
        typed_back_from_paper(password),
        Step("Address written down? Press Enter."),
        Step("Does it show your balance? Press Enter."),
        Step("Unsigned transaction saved to the stick? Press Enter."),
        Step("Transaction open on this machine? Press Enter."),
        Step("Destination matches your address, character for character?", "y"),
        Step("It pays that one address and no other?", "y"),
        Step("Amount plus fee comes to the whole balance you wrote down?", "y"),
        Step("Fee read on this machine, and it looks right?", "y"),
        Step("Signed and saved? Press Enter."),
        Step("Broadcast it now. Sent? Press Enter."),
        Step("Showing up? Press Enter."),
        Step("There yet? Press Enter."),
        Step("Wallet deleted? Press Enter."),
    ]


ON_THIS_MACHINE = Scenario(
    cast="demo.cast",
    about="find the password, reveal the key and sign the sweep on one machine",
    size=(80, SHOWN_ROWS), font_size=15, password=IN_THE_LIST,
    steps=[
        *from_the_start("hunter"),
        Step("1 (here) or 2 (clean machine)?", "1"),
        Step("Offline? Press Enter."),
        *batches(1),
        *saying_nobody_is_watching(),
        *signing_offline(IN_THE_LIST),
        Step("Wipe the working files now?"),
    ])

ON_A_CLEAN_MACHINE = Scenario(
    cast="tails-demo.cast",
    about="find the password here, then carry it on paper to a clean machine",
    size=(80, SHOWN_ROWS), font_size=15, password=IN_THE_LIST,
    steps=[
        *from_the_start("hunter"),
        Step("1 (here) or 2 (clean machine)?", "2"),
        Step("Ready to start the search? Press Enter."),
        *batches(1),
        *saying_nobody_is_watching(),
        Step("Press Enter to clear the screen."),
        typed_back_from_paper(IN_THE_LIST),
        Step("Wipe the working files now?"),
    ])

# The search starts from six shapes, cheapest first. Three are the quick chunk
# shapes the first batches searched, which it skips, and two more take seconds.
# The sixth takes minutes, so it is paused a few seconds in. By then one
# long-shot is parked, which the pause screen offers; it is started, watched
# for a few seconds and stopped.
THE_SEARCH_ON_ITS_OWN = Scenario(
    cast="unattended.cast",
    about="the quick batches miss, so the search carries on by itself",
    size=(132, SHOWN_ROWS), font_size=16, password=IN_NO_LIST,
    steps=[
        *from_the_start("abc", "123"),
        Step("1 (here) or 2 (clean machine)?", "1"),
        Step("Offline? Press Enter."),
        *batches(8),
        Step("Press Enter for the home screen, where you can keep searching."),
        Step("number, or Enter to search:"),
        *[watch("Ctrl-C to pause.") for _shape_that_takes_seconds in range(5)],
        key("Ctrl-C to pause.", CTRL_C, hold=12),
        Step("stop and go back to the menu", "1"),
        key("Ctrl-C to pause.", CTRL_C, hold=9),
        Step("stop and go back to the menu", "q"),
        Step("number, or Enter to search:", "0"),
        Step("Wipe the working files now?", "n"),
    ])

ALL = {
    "first-run": ON_THIS_MACHINE,
    "tails": ON_A_CLEAN_MACHINE,
    "unattended": THE_SEARCH_ON_ITS_OWN,
}
