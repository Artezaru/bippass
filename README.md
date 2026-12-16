# bippass

bippass is a local, offline password manager, built on top of [Artezaru/pyaescbc](https://github.com/Artezaru/pyaescbc) (AES-CBC encryption with HMAC integrity checking).

Everything is stored in a single encrypted file per profile on your own machine: nothing is sent to a server, and no internet connection is required.

bippass comes with two interfaces, which open the same profiles:

- a **desktop interface (GUI)**, built with PyQt5: see [Desktop interface](#desktop-interface-gui);
- a **command-line interface (CLI)**, an interactive shell that only needs Python: see [Command line](#command-line-cli).

![bippass interface](https://raw.githubusercontent.com/Artezaru/bippass/master/bippass/resources/ui.png)

## Features

- **Profiles, vaults and items**: each profile is one encrypted file, organized into vaults (with their own icon and color, listed alphabetically) holding your items. Profiles can be renamed or deleted from the start screen.
- **Rich items**: logins, passwords, websites, email addresses, phone numbers, TOTP secrets and custom fields (clear or encrypted), each with as many values as you need.
- **Two layers of encryption**: the whole file is encrypted with a key unlocked by your primary password, and passwords, TOTP secrets and encrypted custom fields are encrypted again with a key unlocked by your secondary password.
- **Password generator**: random passwords (length and character classes of your choice) or memorable passphrases (words and digits) in English, French or Spanish.
- **TOTP codes**: live 6-digit codes with their countdown, computed locally.
- **Click to copy**: click any value to copy it (secrets are erased from the clipboard after 30 seconds); double-click a website, email address or phone number to open it in your browser, mail client or dialer.
- **Organize quickly**: search by name, sort by name (natural order: "item2" before "item10"), creation or modification date, duplicate, and drag & drop items between vaults.
- **Item icons**: pick a bundled logo from a searchable list, or use any image of your own, with an optional background color.
- **Safe editing**: every change made to an item is a draft until you save it; Cancel discards them all.
- **Export & import**: share a selection of items as a standalone encrypted file, protected by its own passwords.
- **Auto-lock**: after a configurable period of inactivity, bippass saves your changes, closes the profile, clearing its keys from memory, and returns to the start screen.
- **Command line**: the same profiles, browsed like a small file system (`cd`, `ls`, `show`, `reveal`, `copy`, `totp`...), with creation, editing, export, import and password generation.
- **Light/dark theme**, adjustable zoom and **3 languages** (English, French, Spanish), switchable on the fly.
- **Built-in help**: a complete guide to every button, menu and keyboard shortcut, in your language.

## How your data is protected

A profile is protected by two passwords:

- the **primary password** opens the profile file: vaults, items and their clear fields;
- the **secondary password** decrypts the secrets inside it (passwords, TOTP secrets, encrypted custom fields). It is only asked the first time a secret is needed, and secrets stay encrypted in memory until you display or copy them.

Only the label of a profile (the name shown in the list of profiles) can be read without a password; the username is encrypted.

Nothing is written to disk until you save (the Save button turns orange while there are unsaved changes), lock the profile, close the window, or the inactivity timer fires. Files are written atomically, so an interrupted save never damages a profile. When a profile is locked or bippass closes, its keys are cleared from memory.

> **There is no password recovery.** If you lose your primary or secondary password, the profile cannot be decrypted. Keep them safe, and back up your profile files regularly.

## Installing

### Prebuilt executables (recommended for the GUI)

Download the latest release for your platform from the [Releases page](https://github.com/Artezaru/bippass/releases):

- **Windows**: download and run `bippass-windows.exe` directly, no installation needed.
- **Linux (Debian/Ubuntu)**: download the `.deb` package and install it with:
  ```bash
  sudo dpkg -i bippass_*.deb
  ```
  bippass then appears in your applications menu, or can be launched from a terminal with `bippass`.

These executables contain the desktop interface.

### With pip

Requires Python 3.11 or later.

```bash
git clone https://github.com/Artezaru/bippass.git
cd bippass
pip install ".[all]"
```

Only [pyaescbc](https://github.com/Artezaru/pyaescbc) is required: the other dependencies are optional, and can be picked with these extras:

| Extra | Installs | Adds |
| --- | --- | --- |
| `gui` | PyQt5 | the desktop interface (`bippass-gui`) |
| `color` | [rich](https://github.com/Textualize/rich) | colors and tables in the command line |
| `clipboard` | [pyperclip](https://github.com/asweigart/pyperclip) | copying on every platform from the command line (otherwise `clip`, `pbcopy`, `wl-copy`, `xclip` or `xsel` is used) |
| `completion` | [pyreadline3](https://github.com/pyreadline3/pyreadline3), on Windows only | Tab completion in the command line on Windows (built in on Linux and macOS) |
| `all` | all of the above | everything |

For example, `pip install .` installs the command line alone, and `pip install ".[gui,color]"` adds the desktop interface and colors. Keep the quotes: some shells (zsh) interpret the brackets.

## Desktop interface (GUI)

Launch it from the applications menu (prebuilt executables), or with:

```bash
bippass-gui
```

Without PyQt5, `bippass-gui` explains how to install it (`pip install "bippass[gui]"`) instead of starting.

### Getting started

1. On first launch, choose **Create a new profile**. Fill in a username and a label (both optional), choose the primary password, click **Next**, then choose the secondary password. The profile is saved in `~/.bippass/profiles/` and opened.
2. Create a vault with **+ New vault**, then add items to it with **+ New item**.

Next time, pick your profile from the list (or browse for a profile file stored elsewhere) and enter the primary password: the secondary one is asked when a secret is needed.

The complete user guide is built in: open **⚙ Settings → Help** in the toolbar.

### Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+S` | Save |
| `Ctrl+K` | Save and exit |
| `Ctrl+L` | Lock the profile |
| `Ctrl+F` | Search the items of the vault |
| `Ctrl+N` | New item in the vault |
| `Ctrl+E` | Edit the open item |
| `Ctrl +` / `Ctrl =` | Zoom in |
| `Ctrl -` | Zoom out |
| `Ctrl 0` | Reset zoom |
| `Ctrl+A` | Select every item of the list (to drag them to another vault) |
| `Enter` / double-click | Open the selected item |

## Command line (CLI)

Start the shell with:

```bash
bippass                         # or: python -m bippass
bippass path/to/profile.bippass # loads this profile at start
```

The shell works like a small file system: the profile is the root, vaults are directories and items are entries. The prompt shows the profile, its state (`locked`, then `unlocked|encrypted`, then `unlocked|decrypted`) and where you are. Passwords are always asked without echo, never typed as command arguments.

A few examples:

```text
profiles                        # list your profiles
load 1                          # load profile #1 of the list (or: load -p <file>, load -n <label>)
unlock                          # ask the primary password
decrypt                         # ask the secondary password (to see secrets)

ls                              # list what is here (vaults, items, or the fields of an item)
cd 2                            # go into vault #2
cd Perso/GitHub                 # go into an item, by path (Tab completes it)
show                            # show the item, secrets masked
copy password                   # copy the password (cleared after 30 s)
totp                            # show the current TOTP code
web                             # open the website in the browser
cd ..                           # back to the vault

add Netflix                     # new item in the vault
cd Netflix
addto login --values alice@example.com
addto password --generate 24
add -k secret PIN               # new secret custom field
save                            # write the changes to the file
lock                            # save, close the profile and clear the screen
quit
```

Commands act on what is listed where you are: `add`, `rename` and `remove` act on vaults at the root, on items in a vault, and on custom fields in an item. Existing elements are given by number (`rename 3 Personal`, `remove 2`, `remove c1`), and `remove` asks for confirmation.

Type `help` for the list of commands, and `help <command>` for more details on one of them (for example `help cd`).

## Converting a version 2 profile

Profiles of the previous version (`*.encrypted`) are no longer listed: convert them first, with **⚙ Settings → Convert a version 2 profile…** on the start screen of the GUI, or with `python -m bippass.backward.v2_to_v3 <file.encrypted>`. The new profile keeps the same passwords, and the old file is left unchanged.

## Help

- **GUI**: **⚙ Settings → Help** details every button, menu and keyboard shortcut, in the language of the interface (English, French or Spanish), offline like the rest of the application.
- **CLI**: `help` lists every command, and `help <command>` details one of them.

## Where your files are

| Path | Content |
| --- | --- |
| `~/.bippass/profiles/<uuid>.bippass` | Your profiles: **back up this folder**. |
| `~/.bippass/settings.json` | The settings of this computer: the theme of the start screen and the last profile opened. |
| `~/.bippass/logs/bippass.log` | Unexpected errors (technical details only, never a password). |

Theme, language and auto-lock delay are otherwise stored inside each profile, encrypted with it.

## License

bippass is free software, licensed under the **GNU General Public License v3.0 or later**. See [LICENSE](LICENSE) for the full text.

## Contributing

Bug reports and pull requests are welcome. Please open an issue on the [tracker](https://github.com/Artezaru/bippass/issues) first to discuss any significant change.
