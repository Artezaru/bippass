# bippass - Local python password manager with Qt-GUI based on Artezaru/pyaescbc.
# Copyright (C) 2026 Artezaru, artezaru.github@proton.me
# 
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
# 
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
# 
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
Help texts of the shell commands (see :mod:`bippass.cli.shell`).

Every command is described once, in :data:`COMMANDS`: its usage line,
a one-line summary, each of its arguments, and optional notes. Both the
``help`` overview (:func:`print_overview`: usage and summary only) and
``help <command>`` (:func:`print_details`: everything) are rendered
from it, so they can never disagree.

Usage lines follow the usual conventions: ``<arg>`` is required,
``[arg]`` is optional, ``a | b`` is a choice, ``...`` repeats.
"""

from __future__ import annotations

from dataclasses import dataclass

from .clipboard import CLEAR_AFTER_S
from .console import Output


@dataclass(frozen=True)
class CommandHelp:
    """
    Help of one shell command.

    Attributes
    ----------
    group : str
        Topic the command is listed under in the overview.

    usage : str
        Usage line, e.g. ``"load <path | number>"``.

    summary : str
        One-line description.

    args : tuple of (str, str)
        Every argument or option: its name as written in :attr:`usage`,
        and what it means.

    notes : str
        Further explanation, only shown by ``help <command>``.
    """

    group: str
    usage: str
    summary: str
    args: tuple[tuple[str, str], ...] = ()
    notes: str = ""


#: Help of every command, in overview order.
COMMANDS: dict[str, CommandHelp] = {
    # ---------------- Profiles
    "profiles": CommandHelp(
        "Profiles", "profiles",
        "List the profiles found in the default profile directory.",
        notes='Their numbers can be given to "load".',
    ),
    "create": CommandHelp(
        "Profiles", "create [path] [--discard]",
        "Create a new profile, saved at once, and open it.",
        args=(
            ("path", "file to create (default: a new file in the profile folder, listed by \"profiles\")"),
            ("--discard", "lose the unsaved changes of the profile currently loaded"),
        ),
        notes="Asks the username (optional), the label shown without password (default: the\n"
              "username), then the primary password (opens the profile) and the secondary\n"
              "password (protects the secrets), each typed twice without echo.",
    ),
    "load": CommandHelp(
        "Profiles", "load [-i | -n | -p] <number | label | path> [--discard]",
        "Read a profile, without unlocking it.",
        args=(
            ("-i", 'also --index: the profile with this number, as listed by "profiles"'),
            ("-n", 'also --name: the profile with this label, as listed by "profiles"'),
            ("-p", "also --path: this profile file (~ is expanded, spaces need no quotes)"),
            ("--discard", "lose the unsaved changes of the profile currently loaded"),
        ),
        notes="Without option: the number (-i) if there is a profile with it, otherwise the\n"
              "file (-p); never a label (use -n). Closes the profile currently loaded, if any.\n"
              "Examples: load 2\n"
              "          load -n Alice\n"
              "          load -p ~/backup/alice.bippass",
    ),
    # ---------------- In a profile
    "unlock": CommandHelp(
        "In a profile", "unlock",
        "Unlock the profile with the primary password.",
        notes="Vaults, items and clear fields become readable; secrets stay encrypted.\n"
              "The password is typed without echo, never given as an argument.",
    ),
    "decrypt": CommandHelp(
        "In a profile", "decrypt",
        "Get the data key with the secondary password, to show secrets on demand.",
        notes="Decrypts no secret by itself: each one is decrypted when asked for\n"
              '("reveal", "totp"), then erased. The password is typed without echo.',
    ),
    "encrypt": CommandHelp(
        "In a profile", "encrypt",
        "Forget the data key: secrets can no longer be shown, until \"decrypt\".",
        notes="Counterpart of \"decrypt\". Vaults, items and clear fields stay readable.\n"
              "Nothing needs re-encrypting: secrets are never kept in clear. The screen and its\n"
              "scrollback are cleared, so that revealed secrets cannot be scrolled back to.",
    ),
    "info": CommandHelp(
        "In a profile", "info",
        "Show the loaded profile: file, label, state, metadata and preferences.",
    ),
    "save": CommandHelp(
        "In a profile", "save [path]",
        "Save the profile (requires \"unlock\").",
        args=(
            ("path", "destination file (default: the file it was loaded from)"),
        ),
    ),
    "lock": CommandHelp(
        "In a profile", "lock",
        "Save the profile, close it, and clear the screen.",
        notes="Both keys are erased from memory. Unsaved changes are saved first, to the file\n"
              "the profile was loaded from; if that fails, the profile stays open. The screen\n"
              "and its scrollback are cleared. Use \"load\" to open a profile again.\n"
              "The same happens on its own after the auto-lock delay of the profile (see\n"
              "\"info\") without any command typed.",
    ),
    "close": CommandHelp(
        "In a profile", "close [--discard]",
        "Close the profile: both keys are erased from memory.",
        args=(
            ("--discard", "close even if there are unsaved changes (they are lost)"),
        ),
    ),
    "passwd": CommandHelp(
        "In a profile", "passwd <primary | secondary>",
        "Change the primary or the secondary password, then save at once.",
        args=(
            ("primary", "the password that opens the profile"),
            ("secondary", "the password that protects the secrets"),
        ),
        notes="Asks the current password, then the new one twice. Changing the secondary\n"
              "password needs the secrets: if they are encrypted, the current secondary\n"
              "password decrypts them first.",
    ),
    "export": CommandHelp(
        "In a profile", "export <path> [--force]",
        "Export items to a new, standalone file, with its own two passwords.",
        args=(
            ("path", "file to create"),
            ("--force", "replace the file if it exists"),
        ),
        notes="Exports where you are: the current item, every item of the current vault, or\n"
              'every item of the profile at the root. Needs "decrypt". The two passwords of\n'
              'the new file are asked twice; "import" reads it back.',
    ),
    "import": CommandHelp(
        "In a profile", "import <path>",
        "Import every item of a file made by \"export\".",
        args=(
            ("path", "file to import"),
        ),
        notes="In a vault, items go into it; at the root, into a new vault \"imported items\".\n"
              'Asks the two passwords of the file. Needs "decrypt"; then "save" to keep them.',
    ),
    # ---------------- Navigation
    "ls": CommandHelp(
        "Navigation", "ls",
        "List what is here: same as \"vaults\" at the root, \"items\" in a vault, \"show\" in an item.",
    ),
    "cd": CommandHelp(
        "Navigation", "cd [-i | -p | -n | -u] <numbers | path | name | uuid>",
        "Move to a vault or an item, by number, path, name or UUID.",
        args=(
            ("-i", "also --index: numbers, as listed by \"ls\": cd -i 2, cd -i 2/5, cd -i ../3"),
            ("-p", "also --path: names: cd -p Perso, cd -p Perso/GitHub, cd -p ../Pro"),
            ("-n", "also --name: one name, taken as typed, / included: cd -n a/b enters \"a/b\""),
            ("-u", "also --uuid: a vault or item anywhere, by its UUID (8 first characters or more)"),
        ),
        notes="Without option: by numbers (-i), then by names (-p) if not found; a path is read\n"
              "entirely one way or the other (cd 1/Perso never means vault #1, then Perso).\n"
              "Use -n for a name holding / or made of digits.\n"
              "Paths (-i, -p) start from where you are, or from the root if they start with /;\n"
              '"." stays, ".." goes up ("cd .." goes back, "cd /" to the root).\n'
              "Names ignore case and accents (cd securite finds Sécurité); no quotes needed.\n"
              "Tab completes paths (default and -p) and names (-n).",
    ),
    "home": CommandHelp(
        "Navigation", "home",
        "Go back to the root of the profile, wherever you are.",
        notes='Same as "cd /": from an item, like "cd .." twice; from a vault, like "cd ..".',
    ),
    "pwd": CommandHelp(
        "Navigation", "pwd",
        "Show the current location: /, /<vault> or /<vault>/<item>.",
    ),
    "vaults": CommandHelp(
        "Navigation", "vaults",
        "At the root, list the vaults, sorted by name.",
        notes="Vaults and items are always listed by name (\"item2\" before \"item10\"); their\n"
              'numbers, given to "cd", follow that order.',
    ),
    "items": CommandHelp(
        "Navigation", "items",
        "In a vault, list its items, sorted by name.",
        notes="Vaults and items are always listed by name (\"item2\" before \"item10\"); their\n"
              'numbers, given to "cd", follow that order.',
    ),
    "show": CommandHelp(
        "Navigation", "show",
        "In an item, show every field, secrets masked.",
        notes="A field with several values numbers them: give that number to \"reveal\",\n"
              '"copy", "web", "email", "edit" or "removefrom". Custom fields are listed with\n'
              "a reference (c1, c2...), accepted by the same commands and by \"rename\" and\n"
              '"remove".',
    ),
    # ---------------- Editing
    "add": CommandHelp(
        "Editing", "add [-k <clear | secret>] <name> [-v <v1>; <v2>... | -c <n>] [-g [length]]",
        "Add a vault (at the root), an item (in a vault), or a custom field (in an item).",
        args=(
            ("name", "name of the new vault, item or field, as typed: \"add a/b\" adds \"a/b\""),
            ("-k", "also --kind, in an item: clear (values stored in clear) or secret (encrypted)"),
            ("-v", "also --values, clear fields only, last (takes the rest of the line): initial values, separated by ';' (write \\; for a ';')"),
            ("-c <n>", "also --count: how many values to ask (clear: with echo; secret: without)"),
            ("-g [length]", "also --generate, secret fields only: generate the values (default: 20 characters)"),
        ),
        notes="A vault name must be new; items and custom fields may share a name. You stay\n"
              "where you are. A clear field starts empty unless -v or -c is given; a secret\n"
              "field asks one value (without echo, twice) unless -c or -g is given.\n"
              'Changes are kept in memory until "save"; the prompt shows * meanwhile.\n'
              "Examples: add Perso\n"
              "          add GitHub\n"
              "          add -k clear Backup codes -v 1111; 2222; 3333\n"
              "          add -k clear Questions -c 2\n"
              "          add -k secret Recovery keys -c 3 -g 32",
    ),
    "rename": CommandHelp(
        "Editing", "rename <number> <new name>",
        "Rename a vault (at the root), an item (in a vault), or a custom field (in an item).",
        args=(
            ("number", 'number listed by "ls"; in an item, the reference of a custom field (c1, c2...)'),
            ("new name", "the new name, as typed (spaces allowed, no quotes needed)"),
        ),
        notes="Examples: rename 3 Personal\n"
              "          rename c1 Recovery codes",
    ),
    "move": CommandHelp(
        "Editing", "move [-p] <item> <vault>",
        "Move an item to another vault.",
        args=(
            ("item", "in a vault: the item; at the root: <vault>/<item>"),
            ("vault", "destination vault"),
            ("-p", "also --path: names instead of numbers (quote names with spaces)"),
        ),
        notes="Numbers by default, names with -p, never a mix. You stay where you are.\n"
              "Examples: move 3 2              (in a vault: item #3 to vault #2)\n"
              "          move 1/3 2            (at the root)\n"
              "          move -p GitHub Pro\n"
              '          move -p "My vault/GitHub" Pro',
    ),
    "remove": CommandHelp(
        "Editing", "remove <number> [-f]",
        "Remove a vault (at the root), an item (in a vault), or a custom field (in an item).",
        args=(
            ("number", 'number listed by "ls"; in an item, the reference of a custom field (c1, c2...)'),
            ("-f", "also --force: do not ask for confirmation"),
        ),
        notes="Asks for confirmation, showing the name. A vault is removed with its items.\n"
              'To remove one value of a field, use "removefrom".',
    ),
    "addto": CommandHelp(
        "Editing", "addto <field> [-v <v1>; <v2>... | -c <n>] [-g [length]]",
        "Add values to an existing field of the current item.",
        args=(
            ("field", "login, website, email, phone, password, totp, or a custom field (c1, c2... or name)"),
            ("-v", "also --values, clear fields only, last (takes the rest of the line): values to add, separated by ';' (write \\; for a ';')"),
            ("-c <n>", "also --count: how many values to ask (default: 1)"),
            ("-g [length]", "also --generate, password and secret custom fields only: generate the values"),
        ),
        notes="Without -v nor -g, values are asked one by one (as with -c 1): clear values with\n"
              "echo, so that you see what you type; secret values (password, totp, secret custom\n"
              "fields) without echo, twice (once for totp), never typed on the command line.\n"
              "A totp secret is the Base32 text given by the website (e.g. JBSWY3DPEHPK3PXP): it\n"
              "is checked, and cannot be generated.\n"
              "Examples: addto login\n"
              "          addto website -v https://a.example.com; https://b.example.com\n"
              "          addto email -c 2\n"
              "          addto password -g\n"
              "          addto totp",
    ),
    "edit": CommandHelp(
        "Editing", "edit <field> [number] [-v <new value> | -g [length]]",
        "Replace one value of a field of the current item.",
        args=(
            ("field", "login, website, email, phone, password, totp, or a custom field (c1, c2... or name)"),
            ("number", 'which value, as numbered by "show" (needed if the field has several)'),
            ("-v", "also --value, clear fields only: the new value, everything up to the end of the line"),
            ("-g [length]", "also --generate, password and secret custom fields only: generate it"),
        ),
        notes="Without -v nor -g, the new value is asked: with echo for a clear field (the\n"
              "current value is shown), without echo for a secret one. A totp secret cannot be\n"
              "generated: it is given by the website, and checked.\n"
              "Examples: edit login\n"
              "          edit website 2 -v https://new.example.com\n"
              "          edit password\n"
              "          edit c3 2 -g 32",
    ),
    "removefrom": CommandHelp(
        "Editing", "removefrom <field> [number]",
        "Remove one value of a field of the current item.",
        args=(
            ("field", "login, website, email, phone, password, totp, or a custom field (c1, c2... or name)"),
            ("number", 'which value, as numbered by "show" (needed if the field has several)'),
        ),
        notes='To remove a whole custom field, use "remove c1" (its reference).',
    ),
    # ---------------- Item values
    "reveal": CommandHelp(
        "Item values", "reveal <field> [number]",
        "Print secrets of the current item in clear (requires \"decrypt\").",
        args=(
            ("field", "password, totp, or an encrypted custom field: its reference (c1, c2...) or its name, as shown by \"show\""),
            ("number", 'which value, as numbered by "show" (default: all of them)'),
        ),
        notes="password and totp always mean the predefined fields: use the reference of a\n"
              "custom field with the same name. A reference also picks one of several custom\n"
              "fields sharing a name.\n"
              "Names with spaces may be typed as is (reveal Card PIN) or quoted. A trailing\n"
              "number is read as the value number: quote the name if it ends with one\n"
              '(reveal "Code 2").\n'
              "Mind who can see your screen: the value stays in the terminal scrollback.",
    ),
    "copy": CommandHelp(
        "Item values", "copy <field> [number]",
        f"Copy one value of the current item to the clipboard, cleared after {CLEAR_AFTER_S:g} s.",
        args=(
            ("field", "login, website, email, phone, password, totp, or a custom field (c1, c2... or name)"),
            ("number", 'which value, as numbered by "show" (needed if the field has several)'),
        ),
        notes="For totp, the current code is copied, not the secret. Secrets require \"decrypt\".\n"
              f"The clipboard is cleared after {CLEAR_AFTER_S:g} seconds if it still holds the value, and right\n"
              'away on "encrypt", "lock", "close" and "quit". Uses pyperclip if installed,\n'
              "otherwise the system tool (clip, pbcopy, wl-copy, xclip or xsel).",
    ),
    "totp": CommandHelp(
        "Item values", "totp [number]",
        "Print the current TOTP codes of the current item (requires \"decrypt\").",
        args=(
            ("number", 'which TOTP secret, as numbered by "show" (default: all of them)'),
        ),
        notes="Also prints the seconds left before each code changes.",
    ),
    "web": CommandHelp(
        "Item values", "web [number]",
        "Open a website of the current item in the web browser.",
        args=(
            ("number", 'which website, as numbered by "show" (needed if there are several)'),
        ),
        notes="https:// is added if the website has no scheme.",
    ),
    "email": CommandHelp(
        "Item values", "email [number]",
        "Write to an email address of the current item, with the mail client.",
        args=(
            ("number", 'which address, as numbered by "show" (needed if there are several)'),
        ),
    ),
    # ---------------- General
    "generate": CommandHelp(
        "General", "generate [length] [--no-special] [--show]",
        "Generate a random password, copied to the clipboard.",
        args=(
            ("length", "number of characters (default: 20)"),
            ("--no-special", "letters and digits only"),
            ("--show", "print it instead of copying it"),
        ),
        notes=f"The clipboard is cleared after {CLEAR_AFTER_S:g} seconds if it still holds it. No profile is needed.",
    ),
    "help": CommandHelp(
        "General", "help [command]",
        "List the commands, or describe one.",
        args=(
            ("command", "command to describe in detail"),
        ),
    ),
    "clear": CommandHelp(
        "General", "clear",
        "Clear the terminal, scrollback included.",
        notes='Also: "cls". Revealed secrets can then no longer be scrolled back to.\n'
              'Does nothing when the output is not a terminal (redirected to a file).',
    ),
    "quit": CommandHelp(
        "General", "quit [--discard]",
        "Close the profile (erasing its keys) and leave.",
        args=(
            ("--discard", "leave even if there are unsaved changes (they are lost)"),
        ),
        notes='Also: "exit", or Ctrl-D (twice in a row if there are unsaved changes).\n'
              "Ctrl-C never leaves: it cancels the line being typed, or the current input.",
    ),
}

#: Aliases: command name -> documented command.
ALIASES: dict[str, str] = {"exit": "quit", "cls": "clear"}

def _arg_display(name: str) -> str:
    """Show an argument as ``<name>``, options and literals (``..``, ``/``) as is."""
    if name.startswith("-") or not name[0].isalpha():
        return name
    return f"<{name.replace(' ', '-')}>"


def _usage(out: Output, usage: str) -> str:
    """Style a usage line: the command name, then its arguments."""
    name, _, args = usage.partition(" ")
    return out.style(name, "command") + (out.style(" " + args, "arg") if args else "")


def print_overview(out: Output) -> None:
    """
    Write the list of every command: usage line and one-line summary.

    Parameters
    ----------
    out : Output
        Where to write.
    """
    bullet = "\u2022" if out.rich else "*"
    group = None
    for help_ in COMMANDS.values():
        if help_.group != group:
            if group is not None:
                out.line()
            group = help_.group
            out.text(f"{group}:", "title")
        out.line(out.style(f"  {bullet} ") + _usage(out, help_.usage))
        out.line(out.style(f"      {help_.summary}"))
    out.line()
    out.text('Type "help <command>" for details.', "muted")


def print_details(out: Output, name: str) -> bool:
    """
    Write the full help of one command.

    Parameters
    ----------
    out : Output
        Where to write.

    name : str
        Command name (or alias).

    Returns
    -------
    bool
        ``False`` (and nothing written) if the command is unknown.

    Notes
    -----
    Usage line, summary and notes, then every argument with its
    description.
    """
    help_ = COMMANDS.get(ALIASES.get(name, name))
    if help_ is None:
        return False
    bullet = "\u2022" if out.rich else "*"
    out.line(_usage(out, help_.usage))
    out.line()
    out.text(help_.summary)
    for note in help_.notes.splitlines():
        out.text(note)
    if help_.args:
        out.line()
        out.text("Arguments:", "title")
        shown = [_arg_display(arg) for arg, _ in help_.args]
        width = max(len(arg) for arg in shown)
        for arg, (_, text) in zip(shown, help_.args):
            out.line(out.style(f"  {bullet} ") + out.style(f"{arg:<{width}}", "arg")
                     + out.style(f" : {text}"))
    return True