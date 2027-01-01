"""Keyboard layouts, and what a mix-up between two of them types.

A password is a run of key presses. If the computer was set to one layout
while the person pressed the keys of another, the characters it received are
not the ones they remember, and the password they are sure of never matches.
retype() answers the one question that matters here: the keys that type this
text on layout A, pressed while the computer is set to layout B, type what?

Each layout is the 48 character keys of a PC keyboard, row by row, at three
levels: plain, with Shift, and with AltGr (Option on a Mac). The plain and
Shift levels were read from xkeyboard-config 2.46, the layout data Linux
uses, and agree with the Windows layouts of the same names. The third level
is written by hand from the Windows and Mac layouts and holds the characters
printed on the keys, since xkeyboard-config adds many there that Windows
does not have. Three keys follow Windows where the two differ: the extra
key beside the left Shift on the US, Russian and Ukrainian layouts, and the
Ukrainian backslash key. A layout here is the common one of its name.

LAYOUTS is those, checked by hand. EVERY_LAYOUT adds the rest of
xkeyboard-config from keyboard_layouts_more.py, all three levels as Linux
has them: the rarer variants, and the countries and languages LAYOUTS leaves
out.

A dead key is a key that types nothing until the next key is pressed, then
types the two as one accented letter. It is written here as the combining
mark it adds. What a dead key does before a letter it cannot accent differs
between Windows, macOS and Linux, so retype() takes the system and, when
that is not known, gives every reading.

This module holds tables and pure functions. It reads no file and starts
nothing."""

import difflib
import unicodedata

import keyboard_layouts_more

KEY_COUNT = 48
NO_CHARACTER = "\0"
MOST_READINGS = 24
SYSTEMS = ("windows", "mac", "linux")

PC, MAC, ANY = "pc", "mac", "any"

GRAVE, ACUTE, CIRCUMFLEX, TILDE = "\u0300", "\u0301", "\u0302", "\u0303"
DIAERESIS, RING, CARON, CEDILLA = "\u0308", "\u030a", "\u030c", "\u0327"
MACRON, BREVE, DOT_ABOVE, DOUBLE_ACUTE, OGONEK = "\u0304", "\u0306", "\u0307", "\u030b", "\u0328"

_MARK_ALONE = {GRAVE: "`", ACUTE: "\u00b4", CIRCUMFLEX: "^", TILDE: "~",
               DIAERESIS: "\u00a8", RING: "\u00b0", CARON: "\u02c7", CEDILLA: "\u00b8",
               MACRON: "\u00af", BREVE: "\u02d8", DOT_ABOVE: "\u02d9",
               DOUBLE_ACUTE: "\u02dd", OGONEK: "\u02db"}

_SPACE_BAR = KEY_COUNT
_PLAIN, _SHIFT, _THIRD = 0, 1, 2


def is_dead(character):
    return character in _MARK_ALONE


def _layout(name, family, plain, shift, third=None, marks=None, pairs=None, wide=False):
    """One layout. `third` maps a key, named by its plain character, to what
    it types with AltGr or Option. `marks` is what a dead key types alone
    where that is not the usual character. `pairs` are the letters a dead key
    makes on Windows and macOS that the accent alone does not explain. `wide`
    is set where Windows makes accented letters outside Western European."""
    plain, shift = "".join(plain), "".join(shift)
    level_three = [NO_CHARACTER] * KEY_COUNT
    for key, character in (third or {}).items():
        level_three[plain.index(key)] = character
    return {"name": name, "family": family,
            "levels": (plain, shift, "".join(level_three)),
            "marks": {**_MARK_ALONE, **(marks or {})},
            "pairs": pairs or {}, "wide": wide}


_NORDIC_THIRD = {"2": "@", "3": "\u00a3", "4": "$", "7": "{", "8": "[", "9": "]", "0": "}",
                 DIAERESIS: "~", "e": "\u20ac"}

LAYOUTS = {
    "us": _layout(
        "US English", ANY,
        plain=("`1234567890-=", "qwertyuiop[]", "asdfghjkl;'\\", "\\zxcvbnm,./"),
        shift=("~!@#$%^&*()_+", "QWERTYUIOP{}", "ASDFGHJKL:\"|", "|ZXCVBNM<>?")),
    "us-intl": _layout(
        "US International", ANY,
        plain=(GRAVE + "1234567890-=", "qwertyuiop[]", "asdfghjkl;" + ACUTE + "\\",
               "\\zxcvbnm,./"),
        shift=(TILDE + "!@#$%" + CIRCUMFLEX + "&*()_+", "QWERTYUIOP{}",
               "ASDFGHJKL:" + DIAERESIS + "|", "|ZXCVBNM<>?"),
        third={"1": "\u00a1", "2": "\u00b2", "3": "\u00b3", "4": "\u00a4", "5": "\u20ac",
               "6": "\u00bc", "7": "\u00bd", "8": "\u00be", "9": "\u2018", "0": "\u2019",
               "-": "\u00a5", "=": "\u00d7", "q": "\u00e4", "w": "\u00e5", "e": "\u00e9",
               "r": "\u00ae", "t": "\u00fe", "y": "\u00fc", "u": "\u00fa", "i": "\u00ed",
               "o": "\u00f3", "p": "\u00f6", "[": "\u00ab", "]": "\u00bb", "a": "\u00e1",
               "s": "\u00df", "d": "\u00f0", "l": "\u00f8", ";": "\u00b6", "\\": "\u00ac",
               "z": "\u00e6", "c": "\u00a9", "n": "\u00f1", "m": "\u00b5", ",": "\u00e7",
               "/": "\u00bf"},
        marks={ACUTE: "'", DIAERESIS: '"'},
        pairs={(ACUTE, "c"): "\u00e7", (ACUTE, "C"): "\u00c7"}),
    "gb": _layout(
        "UK English", PC,
        plain=("`1234567890-=", "qwertyuiop[]", "asdfghjkl;'#", "\\zxcvbnm,./"),
        shift=("\u00ac!\"\u00a3$%^&*()_+", "QWERTYUIOP{}", "ASDFGHJKL:@~", "|ZXCVBNM<>?"),
        third={"4": "\u20ac"}),
    "gb-mac": _layout(
        "UK English (Mac)", MAC,
        plain=("\u00a71234567890-=", "qwertyuiop[]", "asdfghjkl;'\\", "`zxcvbnm,./"),
        shift=("\u00b1!@\u00a3$%^&*()_+", "QWERTYUIOP{}", "ASDFGHJKL:\"|", "~ZXCVBNM<>?"),
        third={"2": "\u20ac", "3": "#"}),
    "de": _layout(
        "German", PC,
        plain=(CIRCUMFLEX + "1234567890\u00df" + ACUTE, "qwertzuiop\u00fc+",
               "asdfghjkl\u00f6\u00e4#", "<yxcvbnm,.-"),
        shift=("\u00b0!\"\u00a7$%&/()=?" + GRAVE, "QWERTZUIOP\u00dc*",
               "ASDFGHJKL\u00d6\u00c4'", ">YXCVBNM;:_"),
        third={"2": "\u00b2", "3": "\u00b3", "7": "{", "8": "[", "9": "]", "0": "}",
               "\u00df": "\\", "q": "@", "e": "\u20ac", "+": "~", "<": "|", "m": "\u00b5"}),
    "de-mac": _layout(
        "German (Mac)", MAC,
        plain=(CIRCUMFLEX + "1234567890\u00df" + ACUTE, "qwertzuiop\u00fc+",
               "asdfghjkl\u00f6\u00e4#", "<yxcvbnm,.-"),
        shift=("\u00b0!\"\u00a7$%&/()=?" + GRAVE, "QWERTZUIOP\u00dc*",
               "ASDFGHJKL\u00d6\u00c4'", ">YXCVBNM;:_"),
        third={"l": "@", "e": "\u20ac", "5": "[", "6": "]", "7": "|", "8": "{", "9": "}",
               "n": "~"}),
    "ch-de": _layout(
        "Swiss German", PC,
        plain=("\u00a71234567890'" + CIRCUMFLEX, "qwertzuiop\u00fc" + DIAERESIS,
               "asdfghjkl\u00f6\u00e4$", "<yxcvbnm,.-"),
        shift=("\u00b0+\"*\u00e7%&/()=?" + GRAVE, "QWERTZUIOP\u00e8!",
               "ASDFGHJKL\u00e9\u00e0\u00a3", ">YXCVBNM;:_"),
        third={"2": "@", "3": "#", "7": "|", "\u00fc": "[", DIAERESIS: "]", "\u00e4": "{",
               "$": "}", "<": "\\", "e": "\u20ac"}),
    "ch-fr": _layout(
        "Swiss French", PC,
        plain=("\u00a71234567890'" + CIRCUMFLEX, "qwertzuiop\u00e8" + DIAERESIS,
               "asdfghjkl\u00e9\u00e0$", "<yxcvbnm,.-"),
        shift=("\u00b0+\"*\u00e7%&/()=?" + GRAVE, "QWERTZUIOP\u00fc!",
               "ASDFGHJKL\u00f6\u00e4\u00a3", ">YXCVBNM;:_"),
        third={"2": "@", "3": "#", "7": "|", "\u00e8": "[", DIAERESIS: "]", "\u00e0": "{",
               "$": "}", "<": "\\", "e": "\u20ac"}),
    "ch-mac": _layout(
        "Swiss German (Mac)", MAC,
        plain=("\u00a71234567890'" + CIRCUMFLEX, "qwertzuiop\u00fc" + DIAERESIS,
               "asdfghjkl\u00f6\u00e4$", "<yxcvbnm,.-"),
        shift=("\u00b0+\"*\u00e7%&/()=?" + GRAVE, "QWERTZUIOP\u00e8!",
               "ASDFGHJKL\u00e9\u00e0\u00a3", ">YXCVBNM;:_"),
        third={"g": "@", "3": "#", "5": "[", "6": "]", "7": "|", "8": "{", "9": "}",
               "n": "~", "e": "\u20ac"}),
    "fr": _layout(
        "French (AZERTY)", PC,
        plain=("\u00b2&\u00e9\"'(-\u00e8_\u00e7\u00e0)=", "azertyuiop" + CIRCUMFLEX + "$",
               "qsdfghjklm\u00f9*", "<wxcvbn,;:!"),
        shift=("~1234567890\u00b0+", "AZERTYUIOP" + DIAERESIS + "\u00a3",
               "QSDFGHJKLM%\u00b5", ">WXCVBN?./\u00a7"),
        third={"\u00e9": "~", "\"": "#", "'": "{", "(": "[", "-": "|", "\u00e8": "`",
               "_": "\\", "\u00e7": "^", "\u00e0": "@", ")": "]", "=": "}", "e": "\u20ac"}),
    "fr-mac": _layout(
        "French (Mac)", MAC,
        plain=("@&\u00e9\"'(\u00a7\u00e8!\u00e7\u00e0)-", "azertyuiop" + CIRCUMFLEX + "$",
               "qsdfghjklm\u00f9" + GRAVE, "<wxcvbn,;:="),
        shift=("#1234567890\u00b0_", "AZERTYUIOP" + DIAERESIS + "*",
               "QSDFGHJKLM%\u00a3", ">WXCVBN?./+"),
        third={"(": "{", ")": "}", "$": "\u20ac", "n": "~"}),
    "be": _layout(
        "Belgian (AZERTY)", PC,
        plain=("\u00b2&\u00e9\"'(\u00a7\u00e8!\u00e7\u00e0)-", "azertyuiop" + CIRCUMFLEX + "$",
               "qsdfghjklm\u00f9\u00b5", "<wxcvbn,;:="),
        shift=("\u00b31234567890\u00b0_", "AZERTYUIOP" + DIAERESIS + "*",
               "QSDFGHJKLM%\u00a3", ">WXCVBN?./+"),
        third={"&": "|", "\u00e9": "@", "\"": "#", "\u00a7": "^", "\u00e7": "{",
               "\u00e0": "}", CIRCUMFLEX: "[", "$": "]", "\u00b5": "`", "<": "\\", "=": "~",
               "e": "\u20ac"}),
    "nl": _layout(
        "Dutch", PC,
        plain=("@1234567890/\u00b0", "qwertyuiop" + DIAERESIS + "*",
               "asdfghjkl+" + ACUTE + "<", "]zxcvbnm,.-"),
        shift=("\u00a7!\"#$%&_()'?" + TILDE, "QWERTYUIOP" + CIRCUMFLEX + "|",
               "ASDFGHJKL\u00b1" + GRAVE + ">", "[ZXCVBNM;:="),
        third={"7": "\u00a3", "8": "{", "9": "}", "/": "\\", "e": "\u20ac"}),
    "es": _layout(
        "Spanish", PC,
        plain=("\u00ba1234567890'\u00a1", "qwertyuiop" + GRAVE + "+",
               "asdfghjkl\u00f1" + ACUTE + "\u00e7", "<zxcvbnm,.-"),
        shift=("\u00aa!\"\u00b7$%&/()=?\u00bf", "QWERTYUIOP" + CIRCUMFLEX + "*",
               "ASDFGHJKL\u00d1" + DIAERESIS + "\u00c7", ">ZXCVBNM;:_"),
        third={"\u00ba": "\\", "1": "|", "2": "@", "3": "#", "4": "~", "e": "\u20ac",
               GRAVE: "[", "+": "]", ACUTE: "{", "\u00e7": "}"}),
    "latam": _layout(
        "Spanish (Latin America)", PC,
        plain=("|1234567890'\u00bf", "qwertyuiop" + ACUTE + "+", "asdfghjkl\u00f1{}",
               "<zxcvbnm,.-"),
        shift=("\u00b0!\"#$%&/()=?\u00a1", "QWERTYUIOP" + DIAERESIS + "*",
               "ASDFGHJKL\u00d1[]", ">ZXCVBNM;:_"),
        third={"q": "@", "'": "\\", "+": "~", "{": "^", "}": "`"}),
    "it": _layout(
        "Italian", ANY,
        plain=("\\1234567890'\u00ec", "qwertyuiop\u00e8+", "asdfghjkl\u00f2\u00e0\u00f9",
               "<zxcvbnm,.-"),
        shift=("|!\"\u00a3$%&/()=?^", "QWERTYUIOP\u00e9*", "ASDFGHJKL\u00e7\u00b0\u00a7",
               ">ZXCVBNM;:_"),
        third={"\u00f2": "@", "\u00e0": "#", "\u00e8": "[", "+": "]", "e": "\u20ac"}),
    "it-mac": _layout(
        "Italian (older Mac, QZERTY)", MAC,
        plain=("@&\"'(\u00e7\u00e8)\u00a3\u00e0\u00e9-=", "qzertyuiop\u00ec$",
               "asdfghjklm\u00f9\u00a7", "<wxcvbn,;:\u00f2"),
        shift=("#1234567890_+", "QZERTYUIOP^*", "ASDFGHJKLM%\u00b0", ">WXCVBN?./!")),
    "pt": _layout(
        "Portuguese", PC,
        plain=("\\1234567890'\u00ab", "qwertyuiop+" + ACUTE, "asdfghjkl\u00e7\u00ba" + TILDE,
               "<zxcvbnm,.-"),
        shift=("|!\"#$%&/()=?\u00bb", "QWERTYUIOP*" + GRAVE,
               "ASDFGHJKL\u00c7\u00aa" + CIRCUMFLEX, ">ZXCVBNM;:_"),
        third={"2": "@", "3": "\u00a3", "7": "{", "8": "[", "9": "]", "0": "}",
               "e": "\u20ac"}),
    "br": _layout(
        "Brazilian (ABNT2)", PC,
        plain=("'1234567890-=", "qwertyuiop" + ACUTE + "[", "asdfghjkl\u00e7" + TILDE + "]",
               "\\zxcvbnm,.;"),
        shift=("\"!@#$%" + DIAERESIS + "&*()_+", "QWERTYUIOP" + GRAVE + "{",
               "ASDFGHJKL\u00c7" + CIRCUMFLEX + "}", "|ZXCVBNM<>:"),
        third={"q": "/", "w": "?"}),
    "se": _layout(
        "Swedish, Finnish", PC,
        plain=("\u00a71234567890+" + ACUTE, "qwertyuiop\u00e5" + DIAERESIS,
               "asdfghjkl\u00f6\u00e4'", "<zxcvbnm,.-"),
        shift=("\u00bd!\"#\u00a4%&/()=?" + GRAVE, "QWERTYUIOP\u00c5" + CIRCUMFLEX,
               "ASDFGHJKL\u00d6\u00c4*", ">ZXCVBNM;:_"),
        third={**_NORDIC_THIRD, "+": "\\", "<": "|"}),
    "no": _layout(
        "Norwegian", PC,
        plain=("|1234567890+\\", "qwertyuiop\u00e5" + DIAERESIS, "asdfghjkl\u00f8\u00e6'",
               "<zxcvbnm,.-"),
        shift=("\u00a7!\"#\u00a4%&/()=?" + GRAVE, "QWERTYUIOP\u00c5" + CIRCUMFLEX,
               "ASDFGHJKL\u00d8\u00c6*", ">ZXCVBNM;:_"),
        third=_NORDIC_THIRD),
    "dk": _layout(
        "Danish", PC,
        plain=("\u00bd1234567890+" + ACUTE, "qwertyuiop\u00e5" + DIAERESIS,
               "asdfghjkl\u00e6\u00f8'", "<zxcvbnm,.-"),
        shift=("\u00a7!\"#\u00a4%&/()=?" + GRAVE, "QWERTYUIOP\u00c5" + CIRCUMFLEX,
               "ASDFGHJKL\u00c6\u00d8*", ">ZXCVBNM;:_"),
        third={**_NORDIC_THIRD, ACUTE: "|", "<": "\\"}),
    "cz": _layout(
        "Czech (QWERTZ)", PC,
        plain=(";+\u011b\u0161\u010d\u0159\u017e\u00fd\u00e1\u00ed\u00e9=" + ACUTE,
               "qwertzuiop\u00fa)", "asdfghjkl\u016f\u00a7" + DIAERESIS, "\\yxcvbnm,.-"),
        shift=(RING + "1234567890%" + CARON, "QWERTZUIOP/(", "ASDFGHJKL\"!'",
               "|YXCVBNM?:_"),
        third={"q": "\\", "w": "|", "e": "\u20ac", "f": "[", "g": "]", "v": "@", "b": "{",
               "n": "}", "x": "#", "c": "&", ",": "<", ".": ">", "-": "*", "\u016f": "$"},
        wide=True),
    "hu": _layout(
        "Hungarian", PC,
        plain=("0123456789\u00f6\u00fc\u00f3", "qwertzuiop\u0151\u00fa",
               "asdfghjkl\u00e9\u00e1\u0171", "\u00edyxcvbnm,.-"),
        shift=("\u00a7'\"+!%/=()\u00d6\u00dc\u00d3", "QWERTZUIOP\u0150\u00da",
               "ASDFGHJKL\u00c9\u00c1\u0170", "\u00cdYXCVBNM?:_"),
        third={"1": "~", "3": "^", "7": "`", "q": "\\", "w": "|", "u": "\u20ac", "f": "[",
               "g": "]", "\u00e9": "$", "\u00ed": "<", "y": ">", "x": "#", "c": "&",
               "v": "@", "b": "{", "n": "}", ",": ";", "-": "*"},
        wide=True),
    "tr": _layout(
        "Turkish (Q)", PC,
        plain=("\"1234567890*-", "qwertyu\u0131op\u011f\u00fc", "asdfghjkl\u015fi,",
               "<zxcvbnm\u00f6\u00e7."),
        shift=("\u00e9!'^+%&/()=?_", "QWERTYUIOP\u011e\u00dc", "ASDFGHJKL\u015e\u0130;",
               ">ZXCVBNM\u00d6\u00c7:"),
        third={"\"": "<", "1": ">", "2": "\u00a3", "3": "#", "4": "$", "7": "{", "8": "[",
               "9": "]", "0": "}", "*": "\\", "-": "|", "q": "@", "e": "\u20ac",
               "\u00fc": "~", ",": "`", "<": "|"},
        wide=True),
    "ca": _layout(
        "Canadian French", PC,
        plain=("#1234567890-=", "qwertyuiop" + CIRCUMFLEX + CEDILLA,
               "asdfghjkl;" + GRAVE + "<", "\u00abzxcvbnm,.\u00e9"),
        shift=("|!\"/$%?&*()_+", "QWERTYUIOP" + CIRCUMFLEX + DIAERESIS,
               "ASDFGHJKL:" + GRAVE + ">", "\u00bbZXCVBNM'.\u00c9"),
        third={"#": "\\", "2": "@", "3": "\u00a3", CIRCUMFLEX: "[", CEDILLA: "]", ";": "~",
               GRAVE: "{", "<": "}"}),
    "ru": _layout(
        "Russian", PC,
        plain=("\u04511234567890-=", "\u0439\u0446\u0443\u043a\u0435\u043d\u0433\u0448\u0449\u0437\u0445\u044a",
               "\u0444\u044b\u0432\u0430\u043f\u0440\u043e\u043b\u0434\u0436\u044d\\",
               "\\\u044f\u0447\u0441\u043c\u0438\u0442\u044c\u0431\u044e."),
        shift=("\u0401!\"\u2116;%:?*()_+", "\u0419\u0426\u0423\u041a\u0415\u041d\u0413\u0428\u0429\u0417\u0425\u042a",
               "\u0424\u042b\u0412\u0410\u041f\u0420\u041e\u041b\u0414\u0416\u042d/",
               "/\u042f\u0427\u0421\u041c\u0418\u0422\u042c\u0411\u042e,"),
        wide=True),
    "ua": _layout(
        "Ukrainian", PC,
        plain=("'1234567890-=", "\u0439\u0446\u0443\u043a\u0435\u043d\u0433\u0448\u0449\u0437\u0445\u0457",
               "\u0444\u0456\u0432\u0430\u043f\u0440\u043e\u043b\u0434\u0436\u0454\\",
               "\\\u044f\u0447\u0441\u043c\u0438\u0442\u044c\u0431\u044e."),
        shift=("\u02bc!\"\u2116;%:?*()_+", "\u0419\u0426\u0423\u041a\u0415\u041d\u0413\u0428\u0429\u0417\u0425\u0407",
               "\u0424\u0406\u0412\u0410\u041f\u0420\u041e\u041b\u0414\u0416\u0404/",
               "/\u042f\u0427\u0421\u041c\u0418\u0422\u042c\u0411\u042e,"),
        third={"\u0433": "\u0491"},
        wide=True),
    "gr": _layout(
        "Greek", PC,
        plain=("`1234567890-=", ";\u03c2\u03b5\u03c1\u03c4\u03c5\u03b8\u03b9\u03bf\u03c0[]",
               "\u03b1\u03c3\u03b4\u03c6\u03b3\u03b7\u03be\u03ba\u03bb" + ACUTE + "'\\",
               "\u00ab\u03b6\u03c7\u03c8\u03c9\u03b2\u03bd\u03bc,./"),
        shift=("~!@#$%^&*()_+", ":\u03a3\u0395\u03a1\u03a4\u03a5\u0398\u0399\u039f\u03a0{}",
               "\u0391\u03a3\u0394\u03a6\u0393\u0397\u039e\u039a\u039b" + DIAERESIS + "\"|",
               "\u00bb\u0396\u03a7\u03a8\u03a9\u0392\u039d\u039c<>?"),
        third={"\u03b5": "\u20ac"},
        marks={ACUTE: "\u0384"},
        wide=True),
    "il": _layout(
        "Hebrew", PC,
        plain=(";1234567890-=", "/'\u05e7\u05e8\u05d0\u05d8\u05d5\u05df\u05dd\u05e4][",
               "\u05e9\u05d3\u05d2\u05db\u05e2\u05d9\u05d7\u05dc\u05da\u05e3,\\",
               NO_CHARACTER + "\u05d6\u05e1\u05d1\u05d4\u05e0\u05de\u05e6\u05ea\u05e5."),
        shift=("~!@#$%^&*)(_+", "QWERTYUIOP}{", "ASDFGHJKL:\"|",
               NO_CHARACTER + "ZXCVBNM><?"),
        wide=True),
    "dvorak": _layout(
        "Dvorak", ANY,
        plain=("`1234567890[]", "',.pyfgcrl/=", "aoeuidhtns-\\", "\\;qjkxbmwvz"),
        shift=("~!@#$%^&*(){}", "\"<>PYFGCRL?+", "AOEUIDHTNS_|", "|:QJKXBMWVZ")),
    "colemak": _layout(
        "Colemak", ANY,
        plain=("`1234567890-=", "qwfpgjluy;[]", "arstdhneio'\\", "\\zxcvbkm,./"),
        shift=("~!@#$%^&*()_+", "QWFPGJLUY:{}", "ARSTDHNEIO\"|", "|ZXCVBKM<>?")),
}

# The characters a layout really does have on two keys. On a US keyboard the
# extra key beside the left Shift of an ISO board repeats the backslash key.
TYPED_BY_TWO_KEYS = {
    "us": ["\\", "|"], "us-intl": ["\\", "|"], "dvorak": ["\\", "|"],
    "colemak": ["\\", "|"], "ca": ["."], "ru": ["/", "\\"], "ua": ["/", "\\"],
    "gr": ["\u03a3"],
}

_MAC_TWIN = {"gb": "gb-mac", "de": "de-mac", "ch-de": "ch-mac", "fr": "fr-mac"}

# The places with a script of their own bring US English too: it is the Latin
# layout Windows and macOS install beside the Russian, Ukrainian, Greek and
# Hebrew ones, and the two are switched between with a shortcut.
PLACES = [
    {"name": "United States", "layouts": ("us", "us-intl"),
     "also": ("us", "usa", "america", "american", "english", "qwerty")},
    {"name": "United Kingdom, Ireland", "layouts": ("gb", "gb-mac"),
     "also": ("uk", "gb", "britain", "british", "england", "scotland", "wales",
              "united kingdom", "ireland", "irish")},
    {"name": "Netherlands", "layouts": ("us-intl", "us", "nl"),
     "also": ("nl", "dutch", "holland", "nederland", "nederlands")},
    {"name": "Belgium", "layouts": ("be", "us-intl", "fr"),
     "also": ("be", "belgian", "belgie", "belgique", "flemish", "vlaams", "dutch", "azerty")},
    {"name": "Germany, Austria", "layouts": ("de", "de-mac"),
     "also": ("de", "germany", "german", "deutsch", "deutschland", "austria", "austrian",
              "qwertz")},
    {"name": "Switzerland", "layouts": ("ch-de", "ch-fr", "ch-mac", "de", "fr"),
     "also": ("ch", "swiss", "schweiz", "suisse", "svizzera")},
    {"name": "France", "layouts": ("fr", "fr-mac"),
     "also": ("fr", "french", "francais", "fran\u00e7ais", "azerty")},
    {"name": "Spain", "layouts": ("es",),
     "also": ("es", "spanish", "espa\u00f1a", "espana", "espa\u00f1ol", "espanol")},
    {"name": "Latin America", "layouts": ("latam", "es", "us-intl"),
     "also": ("latam", "latin america", "mexico", "argentina", "chile", "colombia", "peru",
              "latinoamerica")},
    {"name": "Italy", "layouts": ("it", "it-mac"),
     "also": ("it", "italian", "italia", "italiano")},
    {"name": "Portugal", "layouts": ("pt",),
     "also": ("pt", "portuguese", "portugu\u00eas", "portugues")},
    {"name": "Brazil", "layouts": ("br", "us-intl"),
     "also": ("br", "brazilian", "brasil", "abnt", "abnt2")},
    {"name": "Sweden, Finland", "layouts": ("se",),
     "also": ("se", "fi", "sweden", "swedish", "finland", "finnish", "sverige", "suomi")},
    {"name": "Norway", "layouts": ("no",),
     "also": ("no", "norwegian", "norge", "norsk")},
    {"name": "Denmark", "layouts": ("dk",),
     "also": ("dk", "danish", "danmark", "dansk")},
    {"name": "Czech Republic", "layouts": ("cz",),
     "also": ("cz", "czech", "czechia", "czech republic", "cesko")},
    {"name": "Hungary", "layouts": ("hu",),
     "also": ("hu", "hungarian", "magyar")},
    {"name": "Turkey", "layouts": ("tr",),
     "also": ("tr", "turkish", "t\u00fcrkiye", "turkiye")},
    {"name": "Canada", "layouts": ("us", "ca", "us-intl"),
     "also": ("ca", "canadian", "quebec", "qu\u00e9bec")},
    {"name": "Russia", "layouts": ("ru", "us"),
     "also": ("ru", "russian", "cyrillic")},
    {"name": "Ukraine", "layouts": ("ua", "ru", "us"),
     "also": ("ua", "ukrainian")},
    {"name": "Greece", "layouts": ("gr", "us"),
     "also": ("gr", "greek", "hellas", "ellada")},
    {"name": "Israel", "layouts": ("il", "us"),
     "also": ("il", "hebrew", "ivrit")},
    {"name": "Dvorak or Colemak", "layouts": ("dvorak", "colemak"),
     "also": ("dvorak", "colemak")},
]


def _from_the_catalogue(name, plain, shift, third):
    return {"name": name, "family": ANY, "levels": (plain, shift, third),
            "marks": _MARK_ALONE, "pairs": {}, "wide": True}


EVERY_LAYOUT = {**LAYOUTS, **{ident: _from_the_catalogue(*table)
                              for ident, table in keyboard_layouts_more.TABLES.items()}}


def is_layout(ident):
    return isinstance(ident, str) and ident in EVERY_LAYOUT


def layout_count():
    return len(EVERY_LAYOUT)


def layout_name(ident):
    return EVERY_LAYOUT[ident]["name"]


def runs_on(ident, system):
    """Whether a computer running this system could have been set to this
    layout. A PC layout stands in on a Mac where this file has no Mac layout
    of its own for that language: the letters and the Shift level are the
    same on both, and only the Option level differs."""
    family = EVERY_LAYOUT[ident]["family"]
    if system is None or family == ANY:
        return True
    if system == "mac":
        return family == MAC or ident not in _MAC_TWIN
    return family != MAC


def _one_system_types(layout, mark, character, system):
    special = layout["pairs"].get((mark, character))
    if special and system != "linux":
        return [special]
    made = unicodedata.normalize("NFC", character + mark)
    if len(made) == 1 and (ord(made) <= 0xFF or layout["wide"] or system != "windows"):
        return [made]
    if system == "linux":
        return [character, ""]
    return [layout["marks"][mark] + character]


def _after_a_dead_key(layout, mark, character, system):
    """What a dead key and the key after it type together, as each system
    that may have been running reads the pair."""
    if character == " ":
        return [layout["marks"][mark]]
    typed = []
    for one in ([system] if system else SYSTEMS):
        typed += [text for text in _one_system_types(layout, mark, character, one)
                  if text not in typed]
    return typed


_WAYS = {}


def _ways_to_type(ident):
    """character -> each run of key presses that types it on this layout. A
    character with a key of its own at the plain or Shift level has that one
    way. Any other has every way there is: AltGr and a key, or a dead key and
    a letter."""
    if ident in _WAYS:
        return _WAYS[ident]
    layout = EVERY_LAYOUT[ident]
    plain, shift, third = layout["levels"]
    own_key, dead_keys = {}, {}
    for level, keys in ((_PLAIN, plain), (_SHIFT, shift)):
        for at, character in enumerate(keys):
            if character == NO_CHARACTER:
                continue
            (dead_keys if is_dead(character) else own_key).setdefault(character, (level, at))
    other = {}
    for at, character in enumerate(third):
        if character != NO_CHARACTER and not is_dead(character):
            other.setdefault(character, []).append(((_THIRD, at),))
    for mark, dead in dead_keys.items():
        for letter, press in own_key.items():
            for made in _after_a_dead_key(layout, mark, letter, None):
                if len(made) == 1 and made != letter:
                    other.setdefault(made, []).append((dead, press))
        other.setdefault(layout["marks"][mark], []).append((dead,))
    ways = {character: tuple(runs) for character, runs in other.items()}
    ways.update({character: ((press,),) for character, press in own_key.items()})
    ways[" "] = (((_PLAIN, _SPACE_BAR),),)
    _WAYS[ident] = ways
    return ways


def _typed_by(presses, ident, system):
    """Every text these key presses may type with the computer set to this
    layout, or nothing when one of them types no character there."""
    layout = EVERY_LAYOUT[ident]
    marks = layout["marks"]
    readings = {("", "")}
    for level, at in presses:
        character = " " if at == _SPACE_BAR else layout["levels"][level][at]
        if character == NO_CHARACTER:
            return set()
        after = set()
        for typed, waiting in readings:
            if not is_dead(character):
                endings = (_after_a_dead_key(layout, waiting, character, system)
                           if waiting else [character])
                after.update((typed + ending, "") for ending in endings)
            elif not waiting:
                after.add((typed, character))
            elif waiting == character:
                after.update({(typed + marks[waiting] * 2, ""), (typed + marks[waiting], "")})
            else:
                after.add((typed + marks[waiting], character))
        readings = set(sorted(after)[:MOST_READINGS])
    texts = set()
    for typed, waiting in readings:
        texts.add(typed)
        if waiting:
            texts.add(typed + marks[waiting])
    return texts


_ONE_KEY_EACH = {}


def _one_key_each(pressed_as, set_to):
    """The characters one key press types on both layouts with no dead key in
    it, as a table for str.translate. Most text is made of nothing else, and
    a list of a million words is retyped in a few seconds this way."""
    pair = (pressed_as, set_to)
    if pair not in _ONE_KEY_EACH:
        levels = EVERY_LAYOUT[set_to]["levels"]
        table = {}
        for character, runs in _ways_to_type(pressed_as).items():
            if len(runs) == 1 and len(runs[0]) == 1:
                level, at = runs[0][0]
                typed = " " if at == _SPACE_BAR else levels[level][at]
                if typed != NO_CHARACTER and not is_dead(typed):
                    table[ord(character)] = typed
        _ONE_KEY_EACH[pair] = (table, frozenset(map(chr, table)))
    return _ONE_KEY_EACH[pair]


def retype(text, pressed_as, set_to, system=None):
    """The texts a computer set to `set_to` receives when someone presses the
    keys that type `text` on `pressed_as`. Sorted, and empty when `text`
    cannot be typed on `pressed_as` or a key it needs types nothing on
    `set_to`. More than one only where a dead key is involved and the system
    (one of SYSTEMS) is not known, or a character can be typed two ways."""
    table, covered = _one_key_each(pressed_as, set_to)
    if covered.issuperset(text):
        return [text.translate(table)]
    ways = _ways_to_type(pressed_as)
    runs = [()]
    for character in text:
        if character not in ways:
            return []
        runs = [run + way for run in runs for way in ways[character]][:MOST_READINGS]
    readings = set()
    for run in runs:
        readings |= _typed_by(run, set_to, system)
    return sorted(readings)[:MOST_READINGS]


def pressed_for(text, mixup, system=None):
    """The texts whose keys this mix-up turns into `text`."""
    pressed_as, set_to = mixup
    return [meant for meant in retype(text, set_to, pressed_as, system)
            if text in retype(meant, pressed_as, set_to, system)]


def mixups(layouts, system=None):
    """Each (keys pressed as, computer set to) pair among these layouts, the
    second always a layout the system has."""
    layouts = list(dict.fromkeys(layouts))
    return [(pressed_as, set_to) for pressed_as in layouts for set_to in layouts
            if pressed_as != set_to and runs_on(set_to, system)]


def every_mixup(system=None):
    return mixups(LAYOUTS, system)


def against_every(layouts, system=None):
    """Each of these layouts mixed up with every layout there is, both ways
    round, the computer always set to a layout the system has."""
    found = {}
    for one in layouts:
        for other in EVERY_LAYOUT:
            for mixup in ((one, other), (other, one)):
                if one != other and runs_on(mixup[1], system):
                    found[mixup] = None
    return list(found)


def pairs(layouts, system=None):
    """Each two of these layouts, once, that the system could have mixed up
    one way round or the other."""
    layouts = list(dict.fromkeys(layouts))
    return [(one, other) for at, one in enumerate(layouts) for other in layouts[at + 1:]
            if runs_on(one, system) or runs_on(other, system)]


def retyped(texts, pairs, system=None):
    """new text -> (the text it came from, the mix-up that typed it), for each
    text a mix-up changes. Where two mix-ups type the same new text the
    first is the one kept."""
    found = {}
    for pair in pairs:
        for text in texts:
            for new in retype(text, pair[0], pair[1], system):
                if new and new != text and new not in found:
                    found[new] = (text, pair)
    return found


def keys_retyped(characters, pairs, system=None):
    """The characters these keys type under the mix-ups, left out where a key
    types what it always did. A dead key counts as the mark it types alone."""
    typed = set()
    for pair in pairs:
        for character in characters:
            typed.update(new for new in retype(character, pair[0], pair[1], system)
                         if len(new) == 1 and new != character)
    return sorted(typed)


# Qwerty2@ on a US keyboard, then caf'e and "e, which a dead key changes, then
# the keys that differ between two layouts with the same letters.
_EXAMPLE_KEYS = (
    ((_SHIFT, 13), (_PLAIN, 14), (_PLAIN, 15), (_PLAIN, 16), (_PLAIN, 17), (_PLAIN, 18),
     (_PLAIN, 2), (_SHIFT, 2)),
    ((_PLAIN, 40), (_PLAIN, 25), (_PLAIN, 28), (_PLAIN, 35), (_PLAIN, 15)),
    ((_SHIFT, 35), (_PLAIN, 15)),
    ((_PLAIN, 6), (_PLAIN, 8), (_PLAIN, 12), (_PLAIN, 36)),
    ((_PLAIN, 0), (_SHIFT, 0), (_PLAIN, 37), (_SHIFT, 37)),
    ((_THIRD, 7), (_THIRD, 8)),
)


def example_of(mixup, system=None):
    """(what the person meant, what the computer received) for a few keys
    this mix-up changes, or None where none of the sample keys differ: two
    layouts that part only in which keys type something with AltGr."""
    pressed_as, set_to = mixup
    for presses in _EXAMPLE_KEYS:
        meant = sorted(_typed_by(presses, pressed_as, system), key=len)
        received = sorted(_typed_by(presses, set_to, system), key=len)
        if meant and received and meant[-1] != received[-1]:
            return meant[-1], received[-1]
    return None


def places_named(answer):
    """(places, what named none): the places an answer picks, by number in
    PLACES counted from 1, by country, by language or by the name of a
    layout. Commas separate; a part that names nothing whole is read word by
    word."""
    picked, unknown = [], []
    for part in answer.replace(";", ",").split(","):
        part = " ".join(part.split()).lower()
        if not part:
            continue
        for word in ([part] if _places_called(part) else part.split()):
            places = _places_called(word)
            picked += [place for place in places if place not in picked]
            if not places:
                unknown.append(word)
    return picked, unknown


def _places_called(word):
    if word.isascii() and word.isdigit():
        return [PLACES[int(word) - 1]] if 1 <= int(word) <= len(PLACES) else []
    return [place for place in PLACES
            if word in place["also"] or word in place["name"].lower().split(", ")]


def _plain_words(text):
    letters = "".join(character for character in unicodedata.normalize("NFD", text.lower())
                      if not unicodedata.combining(character))
    return tuple("".join(c if c.isalnum() else " " for c in letters).split())


_NAMES = []


def _every_name():
    """(name, layout, the words of the name, each country it belongs to):
    the layouts written by hand first, then the usual layout of each country
    or language, then the variants."""
    if not _NAMES:
        by_hand = [(layout["name"], ident, "") for ident, layout in LAYOUTS.items()]
        listed = sorted(keyboard_layouts_more.NAMES,
                        key=lambda entry: (entry[1] not in LAYOUTS, ":" in entry[1]))
        _NAMES.extend((name, ident, frozenset(_plain_words(name)),
                       {_plain_words(country) for country in countries.split(",")})
                      for name, ident, countries in by_hand + listed)
    return _NAMES


# A y or an n meant for another question names a layout too: "Latvian
# (Dvorak, with Y)". Nothing this short is looked for.
SHORTEST_NAME = 3


def _whole_words(asked, in_name, countries):
    return asked in countries or in_name.issuperset(asked)


def _starts_of_words(asked, in_name, countries):
    start = " ".join(asked)
    return (any(" ".join(country).startswith(start) for country in countries)
            or all(any(word.startswith(part) for word in in_name) for part in asked))


def layouts_called(words):
    """(name, layout) for each layout these words name: a country, or words
    that are all in the layout's name. Where no whole word fits, the start of
    one will do. Each layout once, under the first name that fits."""
    asked = _plain_words(words)
    for fits in (_whole_words, _starts_of_words) if len("".join(asked)) >= SHORTEST_NAME else ():
        found = {}
        for name, ident, in_name, countries in _every_name():
            if fits(asked, in_name, countries):
                found.setdefault(ident, name)
        if found:
            return [(name, ident) for ident, name in found.items()]
    return []


def names_like(word):
    """The countries, languages and layout words nearest a word that names
    none, for asking whether one of them was meant."""
    known = {}
    for place in PLACES:
        for name in place["also"] + tuple(place["name"].lower().split(", ")):
            known[name] = None
    for _, _, in_name, countries in _every_name():
        for name in [" ".join(country) for country in countries] + sorted(in_name):
            if len(name) > 3:
                known[name] = None
    return difflib.get_close_matches(" ".join(_plain_words(word)), list(known), n=3, cutoff=0.75)


# More keyboards than this with a key for the same letters say nothing about
# which one was used: most of Europe has a key for an e with an acute accent.
MOST_LAYOUTS_GUESSED = 4


def _with_keys_for(letters, layouts):
    """The layouts among these with a key of their own for the most of these
    letters, and for one at least."""
    count = {ident: sum(letter in level for letter in letters
                        for level in EVERY_LAYOUT[ident]["levels"][:2])
             for ident in layouts}
    most = max(count.values(), default=0)
    return [ident for ident in layouts if most and count[ident] == most]


def layouts_typing(texts):
    """The layouts these texts point at: the ones with a key of their own for
    letters that plain English has none for. The common layouts first, and
    the usual layout of each other country where none of those has the
    letters. None where too many fit to tell them apart."""
    letters = {character for text in texts for character in text
               if not character.isascii() and character.isalpha()}
    rest = [ident for ident in keyboard_layouts_more.TABLES if ":" not in ident]
    for layouts in (list(LAYOUTS), rest) if letters else ():
        found = _with_keys_for(letters, layouts)
        if found:
            return found if len(found) <= MOST_LAYOUTS_GUESSED else []
    return []


_MAC_NAMES = {
    "us": "us", "abc": "us", "usextended": "us", "abcextended": "us", "australian": "us",
    "canadian": "us", "usinternationalpc": "us-intl", "british": "gb-mac", "irish": "gb-mac",
    "britishpc": "gb", "german": "de-mac", "austrian": "de-mac", "swissgerman": "ch-mac",
    "swissfrench": "ch-fr", "french": "fr-mac", "frenchnumerical": "fr-mac", "frenchpc": "fr",
    "belgian": "be", "dutch": "nl", "spanish": "es", "spanishiso": "es",
    "latinamerican": "latam", "italian": "it", "italianpro": "it", "italiantypewriter": "it-mac",
    "portuguese": "pt", "brazilian": "br", "brazilianabnt2": "br", "brazilianpro": "br",
    "swedish": "se", "swedishpro": "se", "finnish": "se", "norwegian": "no", "danish": "dk",
    "czech": "cz", "hungarian": "hu", "turkishqwertypc": "tr", "turkishqwerty": "tr",
    "canadiancsa": "ca", "canadianfrenchcsa": "ca", "russian": "ru", "russianpc": "ru",
    "russianwin": "ru", "ukrainian": "ua", "ukrainianpc": "ua", "greek": "gr", "hebrew": "il",
    "hebrewpc": "il", "dvorak": "dvorak", "colemak": "colemak"}

# Windows calls a layout by a number: the low half is the language and the
# high half tells apart the layouts of one language.
_WINDOWS_IDS = {
    "00000409": "us", "00020409": "us-intl", "00010409": "dvorak", "00000809": "gb",
    "00001809": "gb", "00000c09": "us", "00001009": "us", "00000407": "de", "00000c07": "de",
    "00000807": "ch-de", "0000100c": "ch-fr", "0000040c": "fr", "0000080c": "be",
    "00000813": "be", "00000413": "nl", "0000040a": "es", "0000080a": "latam", "00000410": "it",
    "00000816": "pt", "00000416": "br", "00010416": "br", "0000041d": "se", "0000040b": "se",
    "00000414": "no", "00000406": "dk", "00000405": "cz", "0000040e": "hu", "0000041f": "tr",
    "00000c0c": "ca", "00011009": "ca", "00000419": "ru", "00000422": "ua", "00020422": "ua",
    "00000408": "gr", "0000040d": "il", "00000415": "pl", "00010415": "pl:qwertz",
    "00000411": "jp", "0000041b": "sk", "00000418": "ro", "0000041a": "hr", "00000424": "si",
    "0000040f": "is", "00000425": "ee", "00000426": "lv", "00000427": "lt", "00000402": "bg",
    "0000081a": "ba", "00000c1a": "rs", "00000423": "by", "0000041e": "th",
    "00000401": "ara", "0001041f": "tr:f"}

_XKB_NAMES = {("us", "intl"): "us-intl", ("us", "dvorak"): "dvorak", ("us", "colemak"): "colemak",
              ("ch", ""): "ch-de", ("ch", "fr"): "ch-fr"}


def _known(idents):
    return list(dict.fromkeys(ident for ident in idents if is_layout(ident)))


def layouts_for_mac_names(names):
    """The layouts macOS calls by these names. A name off the table is looked
    up as the name of a layout, then as its first word alone."""
    found = []
    for name in names:
        words = _plain_words(name) if isinstance(name, str) else ()
        listed = _MAC_NAMES.get("".join(words))
        for asked in () if listed or not words else (" ".join(words), words[0]):
            listed = listed or next((ident for _, ident in layouts_called(asked)
                                     if _whole_words(_plain_words(asked),
                                                     frozenset(_plain_words(layout_name(ident))),
                                                     ())), None)
        found.append(listed)
    return _known(found)


def layouts_for_windows_ids(ids):
    return _known(_WINDOWS_IDS.get(ident.lower()) for ident in ids if isinstance(ident, str))


def layouts_for_xkb(layouts, variants):
    """The layouts Linux names by a list of layouts and a list of their
    variants, each with commas between. A variant this file does not have
    under its own name falls back to the layout."""
    names = [name.strip() for name in layouts.split(",")]
    kinds = [kind.strip() for kind in variants.split(",")] + [""] * len(names)
    found = []
    for name, kind in zip(names, kinds):
        wanted = _XKB_NAMES.get((name, kind), f"{name}:{kind}" if kind else name)
        found.append(wanted if is_layout(wanted) else _XKB_NAMES.get((name, ""), name))
    return _known(found)


def layouts_of(places):
    layouts = [ident for place in places for ident in place["layouts"]]
    return list(dict.fromkeys(layouts))
