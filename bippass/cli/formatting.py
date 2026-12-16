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
Rendering of profiles, vaults and items for the command line.

Every ``print_*`` function writes to an :class:`Output` (see
:mod:`bippass.cli.console`), styled with rich when available. Nothing
here ever decrypts a value: encrypted fields are only shown as a count
of masked values.
"""

from __future__ import annotations

from typing import Sequence, cast

from ..core.item import Item, FieldKind, _FIELDS
from ..core.types import ClearField
from ..core.vault import Vault
from ..core.manager import PasswordManager
from ..core.profiles import ProfileEntry
from .console import Output


#: Placeholder shown instead of an encrypted value.
MASK = "********"

#: Text shown instead of a missing name or label.
UNNAMED = "(unnamed)"

#: Width of the label column of :func:`print_item` and :func:`print_info`.
_LABEL_WIDTH = 10


def short_uuid(uuid: str) -> str:
    """
    Return the first 8 characters of a UUID, enough to type it back.

    Parameters
    ----------
    uuid : str
        UUID in canonical form.

    Returns
    -------
    str
        The first group of the UUID (e.g. ``"6f1c2e4a"``).
    """
    return uuid[:8]


def short_date(date: str) -> str:
    """
    Return an ISO 8601 date without seconds nor timezone, for display.

    Parameters
    ----------
    date : str
        ISO 8601 date and time.

    Returns
    -------
    str
        ``"YYYY-MM-DD HH:MM"``.
    """
    return date[:16].replace("T", " ")


def custom_ref(index: int) -> str:
    """
    Return the command-line reference of a custom field.

    Parameters
    ----------
    index : int
        0-based position of the field in :meth:`Item.custom_ids`.

    Returns
    -------
    str
        ``"c1"`` for the first custom field, ``"c2"`` for the second,
        and so on. Unlike names, references are unique within an item
        and can never collide with a predefined field.
    """
    return f"c{index + 1}"


#: Description of each state of a manager, as shown by :func:`print_info`.
_STATES: dict[str, str] = {
    "decrypted": "decrypted (unlocked, data key available)",
    "unlocked": "unlocked (data key not available)",
    "locked": "locked",
}


def state_of(manager: PasswordManager) -> str:
    """
    Return the state of a manager, as shown by the prompt.

    Returns
    -------
    str
        ``"decrypted"``, ``"unlocked"`` or ``"locked"`` (also a style
        role of :data:`bippass.cli.console.STYLES`).
    """
    if manager.is_decrypted:
        return "decrypted"
    return "unlocked" if manager.is_unlocked else "locked"


def _field(out: Output, label: str, value: str, role: str | None = None, number: int | None = None) -> None:
    """Write one ``label : value`` line, labels aligned, optionally followed by ``[number]``."""
    out.line(out.style(f"{label:<{_LABEL_WIDTH}}: ", "label") + out.style(value, role)
             + (out.style(f"  [{number}]", "muted") if number is not None else ""))


def print_profiles(out: Output, entries: Sequence[ProfileEntry]) -> None:
    """
    Write the profiles found on disk, numbered from 1.

    Parameters
    ----------
    out : Output
        Where to write.

    entries : Sequence of ProfileEntry
        Profiles, as returned by :func:`list_existing_profiles`.
    """
    rows = [
        [
            str(i),
            entry.label or UNNAMED,
            entry.modified.strftime("%Y-%m-%d %H:%M"),
            "" if entry.supported else "newer version",
            entry.path.name,
        ]
        for i, entry in enumerate(entries, start=1)
    ]
    out.table(["#", "label", "modified", "status", "file"], rows,
              ["muted", "title", "muted", "warn", "muted"])


def print_vaults(out: Output, vaults: Sequence[Vault]) -> None:
    """
    Write vaults, numbered from 1.

    Parameters
    ----------
    out : Output
        Where to write.

    vaults : Sequence of Vault
        Vaults to list: name, short UUID, item count, last activity.
    """
    rows = [
        [
            str(i),
            vault.get_name() or UNNAMED,
            short_uuid(vault.uuid),
            str(len(vault)),
            short_date(vault.last_activity_date),
        ]
        for i, vault in enumerate(vaults, start=1)
    ]
    out.table(["#", "name", "uuid", "items", "last activity"], rows,
              ["muted", "title", "muted", None, "muted"])


def print_items(out: Output, items: Sequence[Item]) -> None:
    """
    Write items, numbered from 1.

    Parameters
    ----------
    out : Output
        Where to write.

    items : Sequence of Item
        Items to list: name, short UUID, first login, first website,
        number of passwords and TOTP secrets, last modification.
    """
    headers = ["#", "name", "uuid", "login", "website", "pw", "totp", "modified"]
    roles: list[str | None] = ["muted", "title", "muted", None, None, None, None, "muted"]
    rows = []
    for i, item in enumerate(items, start=1):
        logins, websites = item.get("logins"), item.get("websites")
        row = [
            str(i),
            item.get_name() or UNNAMED,
            short_uuid(item.uuid),
            logins[0] if logins else "",
            websites[0] if websites else "",
            str(item.count("passwords")),
            str(item.count("totps")),
            short_date(item.modification_date),
        ]
        rows.append(row)
    out.table(headers, rows, roles)


def print_item(out: Output, item: Item) -> None:
    """
    Write every field of an item, encrypted values masked.

    Parameters
    ----------
    out : Output
        Where to write.

    item : Item
        Item to show.

    Notes
    -----
    The name, then one aligned grid: field label, value number, value.
    A field with a single value shows it without number; a field with
    several values numbers them (``1``, ``2``...), the numbers given to
    ``reveal``, ``copy``, ``edit``... Empty predefined fields are not
    shown; custom fields always are, with their reference (``c1``,
    ``c2``...), and ``(no value)`` when empty. Long values wrap within
    their column. Encrypted values are replaced by :data:`MASK`:
    nothing is decrypted. Dates and the short UUID come last.
    """
    out.text(item.get_name() or UNNAMED, "title")
    rows: list[list[str]] = []

    def add(label: str, values: list[str], role: str | None, ref: str | None = None) -> None:
        head = out.style(label, "label") + (out.style(f" {ref}", "ref") if ref else "")
        if not values:
            rows.append([head, "", out.style("(no value)", "muted")])
        elif len(values) == 1:
            rows.append([head, "", out.style(values[0], role)])
        else:
            for i, value in enumerate(values, 1):
                rows.append([head if i == 1 else "", out.style(str(i), "muted"), out.style(value, role)])

    for field, kind in _FIELDS.items():
        if kind is FieldKind.CLEAR:
            values = list(item.get(cast(ClearField, field)))
            role = None
        else:
            values, role = [MASK] * item.count(field), "muted"
        if values:
            add(field[:-1], values, role)
    for index, custom_id in enumerate(item.custom_ids()):
        if item.custom_kind(custom_id) is FieldKind.CLEAR:
            values, role = [str(v) for v in item.get_custom(custom_id)], None
        else:
            values, role = [MASK] * item.custom_count(custom_id), "muted"
        add(item.custom_name(custom_id), values, role, custom_ref(index))

    out.grid(rows, wrap=[False, False, True])
    out.text(f"created {short_date(item.creation_date)} \u00b7 modified "
             f"{short_date(item.modification_date)} \u00b7 uuid {short_uuid(item.uuid)}", "muted")


def print_info(out: Output, manager: PasswordManager, path: str | None) -> None:
    """
    Write the state and metadata of a manager.

    Parameters
    ----------
    out : Output
        Where to write.

    manager : PasswordManager
        Loaded manager.

    path : str or None
        File the manager was loaded from, if any.

    Notes
    -----
    File, label and lock state; plus username, UUID, dates, vault and
    item counts and preferences once the primary layer is unlocked.
    """
    state = state_of(manager)
    _field(out, "file", path or "(not saved yet)")
    _field(out, "label", manager.label or UNNAMED, "title")
    _field(out, "state", _STATES[state], state)
    if not manager.is_unlocked:
        return
    _field(out, "username", manager.get_username() or "(none)")
    _field(out, "uuid", manager.uuid, "muted")
    _field(out, "created", short_date(manager.creation_date), "muted")
    _field(out, "modified", short_date(manager.modification_date), "muted")
    _field(out, "vaults", str(len(manager.vault_uuids())))
    _field(out, "items", str(len(manager.item_uuids())))
    _field(out, "theme", str(manager.get_theme()))
    _field(out, "language", str(manager.get_language()))
    _field(out, "auto-lock", f"{manager.get_lock_timer_s()} s")
