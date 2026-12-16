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
Locations of the shell, and how ``cd`` (and ``move``) find them.

A location is a ``(vault_uuid, item_uuid)`` pair: ``(None, None)`` is
the root of the profile, ``(vault, None)`` a vault, ``(vault, item)``
an item. Vaults and items are numbered from 1, in listing order (by
name, see :meth:`PasswordManager.get_vaults` and
:meth:`Vault.sorted_items`).

``cd`` has four modes, one function each, never mixed:

- :func:`cd_mode_i` (``-i``, ``--index``): numbers, e.g. ``2/5``;
- :func:`cd_mode_p` (``-p``, ``--path``): names, e.g. ``Perso/GitHub``;
- :func:`cd_mode_n` (``-n``, ``--name``): one name, taken literally,
  ``/`` included (``a/b`` is the vault or item named ``"a/b"``);
- :func:`cd_mode_u` (``-u``, ``--uuid``): the UUID of a vault or item.

Paths (``-i`` and ``-p``) are relative to the current location, or
absolute if they start with ``/``; ``.`` and ``..`` are accepted.
Without option, :func:`cd_default` tries ``-i``, then ``-p``: a path is
read entirely in one mode (``1/Perso`` is never "vault #1, then the
item named Perso").

Names are compared case- and accent-insensitively, as in the GUI.
"""

from __future__ import annotations

from typing import Callable

from ..core.common import _normalize
from ..core.item import Item
from ..core.manager import PasswordManager
from ..core.vault import Vault
from . import formatting as fmt
from .common import CommandError


#: ``(vault_uuid, item_uuid)``: see the module docstring.
Location = tuple[str | None, str | None]

#: The root of the profile.
ROOT: Location = (None, None)

#: A step of a path: from a location and one segment, the next location.
Step = Callable[[PasswordManager, Location, str], Location]


# ----------------
# Children of a location
# ----------------

def children(manager: PasswordManager, location: Location) -> list[Vault] | list[Item]:
    """
    Return what is listed at a location, in listing order.

    Returns
    -------
    list
        The vaults at the root, the items of a vault.

    Raises
    ------
    CommandError
        In an item, which has no children.
    """
    vault_uuid, item_uuid = location
    if item_uuid is not None:
        raise CommandError('An item contains no vault nor item: use ".." to go up.')
    if vault_uuid is None:
        return manager.get_vaults()
    return manager.get_vault(vault_uuid).sorted_items()


def _kind(location: Location) -> str:
    """Name of what the children of a location are: ``"vault"`` or ``"item"``."""
    return "vault" if location[0] is None else "item"


def _enter(location: Location, uuid: str) -> Location:
    """Location of the child ``uuid`` of ``location``."""
    return (uuid, None) if location[0] is None else (location[0], uuid)


def up(location: Location) -> Location:
    """Location of the parent (the root stays the root, like ``cd ..`` in a shell)."""
    vault_uuid, item_uuid = location
    return (vault_uuid, None) if item_uuid is not None else ROOT


def child_by_index(manager: PasswordManager, location: Location, token: str) -> Vault | Item:
    """
    Return the child numbered ``token`` (1-based) of a location.

    Raises
    ------
    CommandError
        If ``token`` is not a number, or no child has that number.
    """
    kind = _kind(location)
    candidates = children(manager, location)
    if not token.isdigit():
        raise CommandError(f"{token!r} is not a number: give the number of {'a' if kind == 'vault' else 'an'} {kind} (see \"ls\").")
    index = int(token) - 1
    if not 0 <= index < len(candidates):
        raise CommandError(f'No {kind} #{token} here (see "ls").')
    return candidates[index]


def child_by_name(manager: PasswordManager, location: Location, name: str) -> Vault | Item:
    """
    Return the only child of a location named ``name`` (case- and
    accent-insensitive).

    Raises
    ------
    CommandError
        If no child, or several, have that name (the error then gives
        their numbers).
    """
    kind = _kind(location)
    candidates = children(manager, location)
    wanted = _normalize(name)
    matches = [(i, c) for i, c in enumerate(candidates, 1)
               if _normalize(c.get_name() or "") == wanted]
    if len(matches) == 1:
        return matches[0][1]
    if not matches:
        raise CommandError(f"No {kind} named {name!r} here.")
    numbers = ", ".join(f"#{i}" for i, _ in matches)
    raise CommandError(f"{len(matches)} {kind}s are named {name!r} ({numbers}): use their number.")


# ----------------
# Paths
# ----------------

def walk(manager: PasswordManager, location: Location, path: str, step: Step) -> Location:
    """
    Follow a ``/``-separated path from a location, one ``step`` per segment.

    Parameters
    ----------
    path : str
        Relative path, or absolute if it starts with ``/``. ``.`` (and
        empty segments) stay in place, ``..`` goes up.

    step : callable
        Finds the next location from a segment (see :data:`Step`).
    """
    if path.startswith("/"):
        location = ROOT
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            location = up(location)
        else:
            location = step(manager, location, segment)
    return location


def _step_index(manager: PasswordManager, location: Location, segment: str) -> Location:
    """Path step of :func:`cd_mode_i`: a number."""
    return _enter(location, child_by_index(manager, location, segment).uuid)


def _step_name(manager: PasswordManager, location: Location, segment: str) -> Location:
    """Path step of :func:`cd_mode_p`: a name."""
    return _enter(location, child_by_name(manager, location, segment).uuid)


def is_index_path(path: str) -> bool:
    """Whether a path only holds numbers, ``.``, ``..`` and ``/``."""
    return all(s.isdigit() or s in ("", ".", "..") for s in path.split("/"))


def cd_mode_i(manager: PasswordManager, location: Location, path: str) -> Location:
    """
    ``cd -i``: follow a path of numbers (``2``, ``2/5``, ``../3``, ``/1/4``).

    Raises
    ------
    CommandError
        If a segment is not a number, ``.`` or ``..``, or no child has
        that number.
    """
    return walk(manager, location, path, _step_index)


def cd_mode_p(manager: PasswordManager, location: Location, path: str) -> Location:
    """
    ``cd -p``: follow a path of names (``Perso``, ``Perso/GitHub``, ``../Pro``).

    Raises
    ------
    CommandError
        If no child, or several, have the name of a segment.
    """
    return walk(manager, location, path, _step_name)


def cd_mode_n(manager: PasswordManager, location: Location, name: str) -> Location:
    """
    ``cd -n``: enter the child named exactly ``name``, ``/``, ``.`` and
    ``..`` included (``a/b`` is the vault or item named ``"a/b"``).
    """
    return _enter(location, child_by_name(manager, location, name).uuid)


def cd_mode_u(manager: PasswordManager, uuid: str) -> Location:
    """
    ``cd -u``: go to the vault or item with this UUID, wherever it is.

    Parameters
    ----------
    uuid : str
        The full UUID, or its first 8 characters or more (as shown in
        the listings), if only one vault or item starts with them.
    """
    wanted = uuid.strip().casefold()
    if len(wanted) < 8:
        raise CommandError("Give at least the first 8 characters of the UUID (as listed).")
    vaults = [(v.uuid, None) for v in manager.get_vaults() if v.uuid.startswith(wanted)]
    items = [(manager.vault_of(u).uuid, u) for u in manager.item_uuids() if u.startswith(wanted)]
    matches: list[Location] = [*vaults, *items]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise CommandError(f"No vault nor item with UUID {uuid!r}.")
    raise CommandError(f"Several vaults or items start with {uuid!r}: give more characters.")


def cd_default(manager: PasswordManager, location: Location, path: str) -> Location:
    """
    ``cd`` without option: :func:`cd_mode_i`, then :func:`cd_mode_p` if
    the path is not found by numbers. Never ``-n`` nor ``-u``, never a
    mix of numbers and names within one path.

    Raises
    ------
    CommandError
        The error of ``-i`` for a path of numbers (``cd 9``: "No vault
        #9"), otherwise the error of ``-p``.
    """
    try:
        return cd_mode_i(manager, location, path)
    except CommandError as by_index:
        try:
            return cd_mode_p(manager, location, path)
        except CommandError as by_name:
            raise (by_index if is_index_path(path) else by_name) from None


# ----------------
# Display and completion
# ----------------

def describe(manager: PasswordManager, location: Location) -> str:
    """Return a location as a path of names, e.g. ``/Perso/GitHub``."""
    vault_uuid, item_uuid = location
    parts = []
    if vault_uuid is not None:
        vault = manager.get_vault(vault_uuid)
        parts.append(vault.get_name() or fmt.short_uuid(vault.uuid))
    if item_uuid is not None:
        item = manager.get_item(item_uuid)
        parts.append(item.get_name() or fmt.short_uuid(item.uuid))
    return "/" + "/".join(parts)


def _starts(name: str, partial: str) -> bool:
    """Whether ``name`` starts with ``partial``, case- and accent-insensitively."""
    return _normalize(name).startswith(_normalize(partial))


def complete_names(manager: PasswordManager, location: Location, partial: str) -> list[str]:
    """
    Names of the children of a location starting with ``partial``
    (completion of ``cd -n``).
    """
    try:
        found = children(manager, location)
    except CommandError:
        return []
    return [n for n in (c.get_name() for c in found) if n and _starts(n, partial)]


def complete_path(manager: PasswordManager, location: Location, typed: str) -> list[str]:
    """
    Completions of a path of names (``cd``, ``cd -p``, ``move -p``).

    Parameters
    ----------
    typed : str
        The path typed so far: its complete segments are followed with
        :func:`cd_mode_p`, its last one is completed.

    Returns
    -------
    list of str
        Whole paths (``typed`` completed). When a single vault matches,
        its items are given instead, so that completion goes on into
        the vault without a space being inserted after it.
    """
    head, slash, partial = typed.rpartition("/")
    prefix = head + slash
    try:
        base = cd_mode_p(manager, location, head) if slash else location
    except CommandError:
        return []
    # A name holding "/" cannot be part of a path: "cd -n" reaches it.
    names = [n for n in complete_names(manager, base, partial) if "/" not in n]
    if base[1] is not None:
        return []
    if base[0] is not None:          # items: nothing below them
        return [prefix + n for n in names]
    if len(names) == 1:              # a single vault: go on into it
        vault = child_by_name(manager, base, names[0])
        items = [i.get_name() for i in vault.sorted_items() if i.get_name()]
        if items:
            return [f"{prefix}{names[0]}/{i}" for i in items]
    return [f"{prefix}{n}/" for n in names]
