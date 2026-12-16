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
Tab completion of the shell (see :mod:`bippass.cli.shell`).

Completion follows the mode of each command:

- ``cd`` and ``cd -p``: paths of names, segment by segment
  (``cd Pe<Tab>`` -> ``cd Perso/``, then the items of ``Perso``);
- ``cd -n``: the names of what is listed here, ``/`` included;
- ``cd -i`` and ``cd -u``: nothing (numbers and UUIDs are typed);
- ``load`` and ``load -p``: files; ``load -n``: profile labels;
- ``move -p``: an item path, then a vault name;
- field commands (``reveal``, ``copy``, ``addto``...): field names and
  custom references;
- ``help``: command names.

Completion needs the ``readline`` module: built in on Linux and macOS,
``pyreadline3`` on Windows. Without it, everything works, just without
Tab. Nothing is ever completed from secret values.
"""

from __future__ import annotations

import glob
import os
import re

from ..core.profiles import list_existing_profiles
from . import formatting as fmt
from . import help_texts
from . import navigation as nav
from .common import ShellContract
from .references import PREDEFINED


def _typed(line: str, endidx: int) -> tuple[str | None, str]:
    """
    Split what is typed after the command into a leading option and the value.

    Returns
    -------
    tuple of (str or None, str)
        The option (``-p``, ``--name``...) if one is followed by a
        space, and the value typed so far (up to the cursor).
    """
    rest = line[:endidx].partition(" ")[2].lstrip()
    match = re.match(r"(-{1,2}[a-z]+)\s+(.*)$", rest, re.S)
    if match:
        return match.group(1), match.group(2)
    return None, rest


def _suffixes(text: str, typed: str, candidates: list[str]) -> list[str]:
    """
    Turn whole-value candidates into what readline expects: replacements
    of ``text``, the word under the cursor (the end of ``typed``).
    """
    start = len(typed) - len(text)
    return sorted({c[start:] for c in candidates if len(c) >= start})


class CompletionCommands(ShellContract):
    """
    Mixin adding Tab completion to :class:`BippassShell`.

    Every ``complete_<command>`` method is called by :class:`cmd.Cmd`
    with the word under the cursor (``text``) and the whole line; it
    works on the whole value typed after the command, so that names
    with spaces complete too.
    """

    def _setup_completion(self) -> None:
        """
        Make ``/`` a word separator for readline (paths complete segment
        by segment), and nothing else but whitespace (``-`` and ``.``
        stay inside names).
        """
        if not getattr(self, "use_rawinput", False):
            return
        try:
            import readline
        except ImportError:  # no completion available
            return
        readline.set_completer_delims(" \t\n/")

    def _manager_or_none(self):
        """The manager, if a profile is unlocked (else nothing to complete)."""
        manager = self.manager
        return manager if manager is not None and manager.is_unlocked else None

    # ----------------
    # Navigation
    # ----------------

    def complete_cd(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        """``cd``: paths of names by default and with ``-p``, names with ``-n``."""
        manager = self._manager_or_none()
        if manager is None:
            return []
        option, typed = _typed(line, endidx)
        mode = {"-p": "p", "--path": "p", "-n": "n", "--name": "n"}.get(option or "", None)
        if option is not None and mode is None:
            return []            # -i, -u: numbers and UUIDs are typed
        if mode == "n":
            found = nav.complete_names(manager, self.location, typed)
        else:
            found = nav.complete_path(manager, self.location, typed)
        return _suffixes(text, typed, found)

    def complete_move(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        """``move -p``: an item path, then a vault name (names with spaces need quotes)."""
        manager = self._manager_or_none()
        option, typed = _typed(line, endidx)
        if manager is None or option not in ("-p", "--path"):
            return []
        first, space, second = typed.rpartition(" ")
        if not space:
            found = [p for p in nav.complete_path(manager, self.location, typed)
                     if not p.endswith("/") or self.vault_uuid is None]
        else:
            found = [f"{first} {n}" for n in nav.complete_names(manager, nav.ROOT, second)]
        return _suffixes(text, typed, found)

    # ----------------
    # Profiles
    # ----------------

    def complete_load(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        """``load``, ``load -p``: files; ``load -n``: profile labels."""
        option, typed = _typed(line, endidx)
        if option in ("-i", "--index"):
            return []
        if option in ("-n", "--name"):
            labels = [e.label for e in list_existing_profiles() if e.label]
            return _suffixes(text, typed, [l for l in labels if l.casefold().startswith(typed.casefold())])
        found = []
        for path in glob.glob(glob.escape(os.path.expanduser(typed)) + "*"):
            shown = typed + path[len(os.path.expanduser(typed)):]
            found.append(shown + "/" if os.path.isdir(path) else shown)
        return _suffixes(text, typed, found)

    # ----------------
    # Fields of the current item
    # ----------------

    def _complete_field(self, text: str, line: str, endidx: int) -> list[str]:
        """Field names (predefined and custom) and custom references of the current item."""
        manager = self._manager_or_none()
        if manager is None or self.item_uuid is None:
            return []
        _, typed = _typed(line, endidx)
        item = manager.get_item(self.item_uuid)
        names = list(PREDEFINED)
        for index, custom_id in enumerate(item.custom_ids()):
            names += [fmt.custom_ref(index), item.custom_name(custom_id)]
        return _suffixes(text, typed, [n for n in names if n.casefold().startswith(typed.casefold())])

    def complete_reveal(self, text, line, begidx, endidx):
        return self._complete_field(text, line, endidx)

    def complete_copy(self, text, line, begidx, endidx):
        return self._complete_field(text, line, endidx)

    def complete_addto(self, text, line, begidx, endidx):
        return self._complete_field(text, line, endidx)

    def complete_edit(self, text, line, begidx, endidx):
        return self._complete_field(text, line, endidx)

    def complete_removefrom(self, text, line, begidx, endidx):
        return self._complete_field(text, line, endidx)

    def complete_add(self, text, line, begidx, endidx):
        """``add`` in an item: the kinds after ``-k``."""
        option, typed = _typed(line, endidx)
        if self.item_uuid is None or option not in ("-k", "--kind") or " " in typed:
            return []
        return _suffixes(text, typed, [k for k in ("clear", "secret") if k.startswith(typed)])

    # ----------------
    # Help
    # ----------------

    def complete_help(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        """Command names."""
        names = [*help_texts.COMMANDS, *help_texts.ALIASES]
        return sorted(n for n in names if n.startswith(text))
