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
Editing commands of the shell (see :mod:`bippass.cli.shell`).

Every command acts on the *children* of where you are, like ``ls``:

- at the root, ``add``/``rename``/``remove`` act on vaults;
- in a vault, they act on items (``move`` moves one to another vault);
- in an item, they act on its custom fields: ``add -k <clear | secret>``
  creates one, ``rename c1 <name>`` renames it, ``remove c1`` removes it.

Existing vaults, items and custom fields are always referred to by
their number (``rename 3 New name``, ``remove 2``, ``remove c1``), never
by name: a number is unique, a name may not be. Only ``move -p`` takes
names. ``remove`` asks for confirmation (``-f`` to skip it).

In an item, ``addto``, ``edit`` and ``removefrom`` change the values of
a field (predefined or custom): ``<field> [number]``, the field name
(spaces allowed, no quotes needed), then the value number shown by
``show``. Values are asked one by one (``-c <n>`` for several): clear
values with echo, secret values without. Clear values can also be
given on the command line, last, after ``-v`` (``addto``: several,
separated by ``;``; ``edit``: one, taken as typed).

Changes are only kept in memory until ``save``: the shell marks the
prompt with ``*`` and refuses to close or quit without ``--discard``
while changes are unsaved.

Secret values (passwords, TOTP secrets, encrypted custom fields) are
never typed on the command line: they are asked without echo, or, for
passwords and secret custom fields, generated with ``-g [length]``.
The help of every command is in :mod:`bippass.cli.help_texts`.
"""

from __future__ import annotations

import re

import pyaescbc

from ..core.common import _normalize
from ..core.item import FieldKind
from ..core.password_generator import generate_random_password
from ..core.totp import generate_totp_code
from . import formatting as fmt
from . import navigation as nav
from .common import CommandError, ShellContract, ask_secret, erase_on_error, split_mode, take_flag
from .references import PREDEFINED, resolve_custom_ref, resolve_field, split_number


#: Default length of a generated password (see ``-g``).
GENERATED_LENGTH = 20

_NO_SECRET_ON_COMMAND_LINE = (
    "Secret values are never typed on the command line: they are asked without "
    "echo (-c <n> for several), or generated with -g [length]."
)
_GENERATE_ONLY = "-g (generate) is for passwords and secret custom fields only."
_VALUES_OR_COUNT = "Give the values with -v, or ask them with -c, not both."

#: Spellings of the options: short ones are documented, long ones still work.
VALUES_OPTIONS = ("-v", "--values")
VALUE_OPTIONS = ("-v", "--value")
COUNT_OPTIONS = ("-c", "--count")
GENERATE_OPTIONS = ("-g", "--generate")

#: Options of "add" giving the kind of a new custom field.
KIND_OPTIONS = {"-k": "k", "--kind": "k"}
_NO_TOTP_ON_COMMAND_LINE = (
    "TOTP secrets are never typed on the command line: run the command without "
    "-v, and paste the secret when asked (without echo)."
)
_NO_TOTP_GENERATE = (
    "A TOTP secret cannot be generated: it is given by the website (often as a QR "
    "code, or a Base32 text like JBSWY3DPEHPK3PXP)."
)


def _check_totp_secret(secret: bytearray) -> None:
    """
    Fail if ``secret`` is not a valid TOTP secret (Base32).

    Raises
    ------
    CommandError
        If no code can be computed from it.

    Notes
    -----
    Checked when the secret is typed, rather than at the first "totp",
    so that an invalid secret is never stored.
    """
    try:
        generate_totp_code(secret)
    except ValueError:
        raise CommandError("Invalid TOTP secret (Base32 expected, e.g. "
                           "JBSWY3DPEHPK3PXP): nothing changed.") from None


def _split_option(arg: str, options: tuple[str, ...]) -> tuple[str, str | None]:
    """
    Split a command line at an option which takes the rest of the line.

    Parameters
    ----------
    arg : str
        Raw arguments of the command.

    options : tuple of str
        Spellings of the option (:data:`VALUES_OPTIONS`,
        :data:`VALUE_OPTIONS`); the first one found is used.

    Returns
    -------
    tuple of (str, str or None)
        What comes before the option (field name, number and other
        options), and everything after it, as typed (no shell-like
        parsing, so that any character can be stored). ``None`` if the
        option is absent.
    """
    spellings = "|".join(re.escape(o) for o in options)
    match = re.search(rf"(?:^|\s)(?:{spellings})(?:\s|$)", arg)
    if match is None:
        return arg, None
    return arg[:match.start()], arg[match.end():]


def _split_values(arg: str) -> tuple[str, list[str] | None]:
    r"""
    Split a command line at ``-v`` (or ``--values``), and its values on ``;``.

    Returns
    -------
    tuple of (str, list of str or None)
        What comes before ``-v``, and the values: stripped, empty ones
        dropped. ``None`` if there is no ``-v``.

    Raises
    ------
    CommandError
        If ``-v`` is followed by no value.

    Notes
    -----
    Write ``\;`` for a ``;`` inside a value.

    Examples
    --------
    >>> _split_values('Backup codes -v 1111; 2222 ; 3\\;3')
    ('Backup codes', ['1111', '2222', '3;3'])
    """
    head, tail = _split_option(arg, VALUES_OPTIONS)
    if tail is None:
        return head, None
    values = [v.replace("\\;", ";").strip() for v in re.split(r"(?<!\\);", tail)]
    values = [v for v in values if v]
    if not values:
        raise CommandError("-v needs at least one value (separate them with ';').")
    return head, values


def _secret_options(tokens: list[str]) -> tuple[list[str], int | None, int | None]:
    """
    Extract ``-c <n>`` (``--count``) and ``-g [length]`` (``--generate``) from tokens.

    Returns
    -------
    tuple of (list of str, int or None, int or None)
        The remaining tokens (field name and number), the count and the
        generated length; ``None`` for an option not given.

    Raises
    ------
    CommandError
        If an option value is not a positive integer.
    """
    rest: list[str] = []
    count = generate = None
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token in COUNT_OPTIONS:
            if i + 1 >= len(tokens) or not tokens[i + 1].isdigit() or int(tokens[i + 1]) < 1:
                raise CommandError("-c needs a positive number.")
            count, i = int(tokens[i + 1]), i + 2
        elif token in GENERATE_OPTIONS:
            # A number right after -g is its length, never a value number.
            if i + 1 < len(tokens) and tokens[i + 1].isdigit():
                if int(tokens[i + 1]) < 1:
                    raise CommandError("-g needs a positive length.")
                generate, i = int(tokens[i + 1]), i + 2
            else:
                generate, i = GENERATED_LENGTH, i + 1
        else:
            rest.append(token)
            i += 1
    return rest, count, generate


class EditingCommands(ShellContract):
    """
    Mixin adding the editing commands to :class:`BippassShell`.

    Relies on the shell's state helpers (``_require_unlocked``,
    ``_require_decrypted``, ``_vault``, ``_item``, ``_current_item``,
    ``location``, ``_confirm``, ``_args``, ``_print``) and
    calls ``_changed`` after every modification.
    """

    # ----------------
    # Vaults, items and custom fields
    # ----------------

    def do_add(self, arg: str) -> None:
        """``add``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        manager = self._require_unlocked()
        if self.item_uuid is not None:
            self._add_custom(arg)
            return
        kind, name = split_mode(arg, KIND_OPTIONS)
        if kind is not None:
            raise CommandError("-k/--kind only creates a custom field, in an item.")
        if not name:
            raise CommandError("Usage: add <name>")
        if self.vault_uuid is None:
            if any(_normalize(v.get_name() or "") == _normalize(name) for v in manager.get_vaults()):
                raise CommandError(f"A vault named {name!r} already exists.")
            vault = manager.add_empty_vault(name)
            self._changed()
            number = [v.uuid for v in manager.get_vaults()].index(vault.uuid) + 1
            self._print(f"Added vault {vault.get_name()!r} (#{number}).", "ok")
            return
        item = manager.add_empty_item(self.vault_uuid)
        item.set_name(name)
        self._changed()
        vault = manager.get_vault(self.vault_uuid)
        number = [i.uuid for i in vault.sorted_items()].index(item.uuid) + 1
        self._print(f'Added item {item.get_name()!r} (#{number}): "cd {number}" to fill it.', "ok")

    def do_rename(self, arg: str) -> None:
        """``rename``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        manager = self._require_unlocked()
        parts = arg.strip().split(None, 1)
        if len(parts) != 2:
            raise CommandError("Usage: rename <number> <new name>  (in an item: rename <c1 | c2...> <new name>)")
        token, (_, name) = parts[0], split_mode(parts[1], {})
        if self.item_uuid is not None:
            item = self._current_item()
            custom_id = resolve_custom_ref(item, token)
            old = item.custom_name(custom_id)
            item.rename_custom(custom_id, name)
            new = item.custom_name(custom_id)
        else:
            target = nav.child_by_index(manager, self.location, token)
            old = target.get_name() or fmt.UNNAMED
            target.set_name(name)
            new = target.get_name()
        self._changed()
        self._print(f"Renamed {old!r} to {new!r}.", "ok")

    def do_move(self, arg: str) -> None:
        """``move``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        manager = self._require_unlocked()
        usage = "Usage: move [-p] <item> <vault>  (at the root: move [-p] <vault>/<item> <vault>)"
        if self.item_uuid is not None:
            raise CommandError('"move" works from a vault or the root: use "cd .." first.')
        args = self._args(arg)
        by_path = bool(args) and args[0] in ("-p", "--path")
        if args and args[0] in ("-p", "--path", "-i", "--index"):
            args = args[1:]
        if len(args) != 2:
            raise CommandError(usage)
        step = nav.cd_mode_p if by_path else nav.cd_mode_i
        source = step(manager, self.location, args[0])
        if source[1] is None:
            raise CommandError(f"{args[0]!r} is not an item. {usage}")
        if "/" in args[1]:
            raise CommandError(f"The destination must be a vault of the root. {usage}")
        find = nav.child_by_name if by_path else nav.child_by_index
        target = find(manager, nav.ROOT, args[1])
        item = manager.get_item(source[1])
        if target.uuid == source[0]:
            raise CommandError("The item is already in this vault.")
        manager.move_item(item.uuid, target.uuid)
        self._changed()
        self._print(f"Moved {item.get_name() or fmt.UNNAMED!r} to vault "
                    f"{target.get_name() or fmt.UNNAMED!r}.", "ok")

    def do_remove(self, arg: str) -> None:
        """``remove``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        manager = self._require_unlocked()
        arg, force = take_flag(arg, "-f", "--force")
        if not arg or len(arg.split()) != 1:
            raise CommandError("Usage: remove <number> [-f]  (in an item: remove <c1 | c2...> [-f])")
        if self.item_uuid is not None:
            item = self._current_item()
            custom_id = resolve_custom_ref(item, arg)
            label = item.custom_name(custom_id)
            question = f"Remove the custom field {label!r} and its {item.custom_count(custom_id)} value(s)?"
            if not force and not self._confirm(question):
                self._print("Nothing removed.", "muted")
                return
            item.remove_custom(custom_id)
            self._changed()
            self._print(f"Removed custom field {label!r}.", "ok")
            return
        target = nav.child_by_index(manager, self.location, arg)
        name = target.get_name() or fmt.UNNAMED
        if self.vault_uuid is None:
            question = f"Remove the vault {name!r} and its {len(target)} item(s)?"
        else:
            question = f"Remove the item {name!r}?"
        if not force and not self._confirm(question):
            self._print("Nothing removed.", "muted")
            return
        if self.vault_uuid is None:
            manager.remove_vault(target.uuid, force=True)
            self._print(f"Removed vault {name!r}.", "ok")
        else:
            manager.remove_item(target.uuid)
            self._print(f"Removed item {name!r}.", "ok")
        self._changed()

    # ----------------
    # Fields
    # ----------------

    def _new_secrets(
        self, count: int | None, generate: int | None, what: str, *,
        confirm: bool = True, totp: bool = False,
    ) -> list[bytearray]:
        """
        Get ``count`` (default 1) new secret values: generated with
        ``generate`` characters, or asked without echo (twice if
        ``confirm``).

        Parameters
        ----------
        totp : bool, optional
            The values are TOTP secrets: they cannot be generated, are
            asked once (they are pasted, not invented), and must be
            valid Base32 (default: ``False``).

        Notes
        -----
        If an input fails (empty, the two inputs differ, or an invalid
        TOTP secret), the values already obtained are erased before the
        error propagates.
        """
        if totp:
            if generate is not None:
                raise CommandError(_NO_TOTP_GENERATE)
            confirm = False
        count = count or 1
        with erase_on_error([]) as values:
            for n in range(count):
                if generate is not None:
                    values.append(bytearray(generate_random_password(generate, use_special=True),
                                            "utf-8"))
                else:
                    label = what if count == 1 else f"{what} {n + 1}/{count}"
                    values.append(ask_secret(f"New {label}: ", confirm=confirm))
                    if totp:
                        _check_totp_secret(values[-1])
        if generate is not None:
            self._print(f"Generated {count} {what}(s) of {generate} characters.", "ok")
        return values

    def _new_clear_values(self, count: int | None, what: str) -> list[str]:
        """
        Ask ``count`` (default 1) new clear values, with echo: they are not
        secret, so what is typed stays visible.

        Raises
        ------
        CommandError
            If a value is empty (nothing is changed).
        """
        count = count or 1
        values = []
        for n in range(count):
            label = what if count == 1 else f"{what} {n + 1}/{count}"
            value = self._ask_line(f"New {label}: ").strip()
            if not value:
                raise CommandError("Empty value: nothing changed.")
            values.append(value)
        return values

    def _add_custom(self, arg: str) -> None:
        """``add -k <clear | secret> <name> ...`` in an item: create a custom field."""
        item = self._current_item()
        usage = "Usage: add -k <clear | secret> <name> [-v v1; v2... | -c <n>] [-g [length]]"
        head, values = _split_values(arg)
        tokens = self._args(head)
        if len(tokens) < 2 or tokens[0] not in KIND_OPTIONS or tokens[1] not in ("clear", "secret"):
            name = " ".join(t for t in tokens if t not in KIND_OPTIONS)
            if name.casefold() in (*PREDEFINED, *PREDEFINED.values()):
                raise CommandError(f'{name!r} is a predefined field: use '
                                   f'"addto {name}".')
            raise CommandError(usage)
        kind = tokens[1]
        tokens, count, generate = _secret_options(tokens[2:])
        name = " ".join(tokens)
        if not name:
            raise CommandError(f"Usage: add -k {kind} <name> ...")

        if kind == "clear":
            if generate is not None:
                raise CommandError(_GENERATE_ONLY)
            if values is not None and count is not None:
                raise CommandError(_VALUES_OR_COUNT)
            if count is not None:
                values = self._new_clear_values(count, name)
            custom_id = item.add_custom(name, FieldKind.CLEAR, values or [])
        else:
            if values is not None:
                raise CommandError(_NO_SECRET_ON_COMMAND_LINE)
            data_key = self._require_decrypted().data_key
            with erase_on_error(self._new_secrets(count, generate, "secret")) as secrets:
                custom_id = item.add_custom(name, FieldKind.ENCRYPTED, secrets, data_key=data_key)
        ref = fmt.custom_ref(item.custom_ids().index(custom_id))
        self._changed()
        self._print(f"Custom field {item.custom_name(custom_id)!r} added as {ref}, with "
                    f"{item.custom_count(custom_id)} value(s).", "ok")

    def do_addto(self, arg: str) -> None:
        """``addto``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        item = self._current_item()
        head, values = _split_values(arg)
        tokens, count, generate = _secret_options(self._args(head))
        if not tokens:
            raise CommandError("Usage: addto <field> [-v v1; v2... | -c <n>] [-g [length]]")
        field = resolve_field(item, " ".join(tokens))

        if not field.encrypted:
            if generate is not None:
                raise CommandError(_GENERATE_ONLY)
            if values is not None and count is not None:
                raise CommandError(_VALUES_OR_COUNT)
            if values is None:                  # same as -c 1
                values = self._new_clear_values(count, field.label)
            field.set(field.get() + values)
            added = len(values)
        else:
            if values is not None:
                raise CommandError(_NO_TOTP_ON_COMMAND_LINE if field.predefined == "totps"
                                   else _NO_SECRET_ON_COMMAND_LINE)
            data_key = self._require_decrypted().data_key
            with erase_on_error(self._new_secrets(count, generate, field.label,
                                                 totp=field.predefined == "totps")) as secrets:
                added = len(secrets)
                secrets[:0] = field.get(data_key)        # current values first
                field.set(secrets, data_key)
        self._changed()
        self._print(f"Added {added} value(s) to {field.label!r}.", "ok")

    def do_edit(self, arg: str) -> None:
        """``edit``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        item = self._current_item()
        head, value = _split_option(arg, VALUE_OPTIONS)
        tokens, count, generate = _secret_options(self._args(head))
        name, number = split_number(tokens)
        if not name or count is not None:
            raise CommandError("Usage: edit <field> [number] [-v <new value> | -g [length]]")
        field = resolve_field(item, name)
        index = field.index(number)

        if not field.encrypted:
            if generate is not None:
                raise CommandError(_GENERATE_ONLY)
            values = field.get()
            if value is None:                   # asked, with echo
                value = self._ask_line(f"New {field.label} [{index + 1}] "
                                       f"(now: {values[index]}): ")
            if not value.strip():
                raise CommandError("Empty value: nothing changed.")
            values[index] = value.strip()
            field.set(values)
        else:
            if value is not None:
                raise CommandError(_NO_TOTP_ON_COMMAND_LINE if field.predefined == "totps"
                                   else _NO_SECRET_ON_COMMAND_LINE)
            data_key = self._require_decrypted().data_key
            with erase_on_error(field.get(data_key)) as values:
                new = self._new_secrets(None, generate, field.label,
                                        totp=field.predefined == "totps")[0]
                pyaescbc.delete_bytearray(values[index])
                values[index] = new
                field.set(values, data_key)
        self._changed()
        self._print(f"{field.label} [{index + 1}] updated.", "ok")

    def do_removefrom(self, arg: str) -> None:
        """``removefrom``: see :data:`bippass.cli.help_texts.COMMANDS`."""
        item = self._current_item()
        name, number = split_number(self._args(arg))
        if not name:
            raise CommandError("Usage: removefrom <field> [number]")
        field = resolve_field(item, name)
        index = field.index(number)
        data_key = self._require_decrypted().data_key if field.encrypted else None
        with erase_on_error(field.get(data_key)) as values:
            removed = values.pop(index)
            if isinstance(removed, bytearray):
                pyaescbc.delete_bytearray(removed)
            field.set(values, data_key)
        self._changed()
        self._print(f"{field.label} [{index + 1}] removed.", "ok")