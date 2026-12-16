import io, re, pytest
from bippass.cli import shell as sh
from bippass.cli import common as cc
from bippass.core.manager import PasswordManager

def P(s): return bytearray(s, "utf-8")

@pytest.fixture
def profile(tmp_path):
    m = PasswordManager.create("alice", P("prim"), P("sec"), label="Alice")
    v = m.add_empty_vault("Perso"); it = m.add_empty_item(v.uuid); it.set_name("GitHub")
    it.set("logins", ["bob"]); it.set("passwords", [P("hunter2")], data_key=m.data_key)
    it.set("totps", [P("JBSWY3DPEHPK3PXP")], data_key=m.data_key)
    it.add_custom("Recovery", "encrypted", [P("r1"), P("r2")], data_key=m.data_key)
    m.add_empty_vault("Pro")
    f = tmp_path / "p.bippass"; m.save(f); m.close(); return f

def run(lines, monkeypatch, passwords=()):
    pw = iter(passwords); monkeypatch.setattr(cc.getpass, "getpass", lambda prompt: next(pw))
    out = io.StringIO(); s = sh.BippassShell(stdout=out)
    for line in lines: s.onecmd(line)
    return s, out.getvalue()

def test_session(profile, monkeypatch):
    s, out = run([f"load {profile}", "ls", "unlock", "ls", "cd Perso", "ls", "cd 1", "show",
                  "reveal password", "decrypt", "reveal password", "reveal Recovery 2", "totp",
                  "pwd", "cd ..", "cd /", "info", "close"],
                 monkeypatch, ["prim", "sec"])
    assert 'use "unlock" first' in out and "Perso" in out and "GitHub" in out
    assert "Recovery c1  1  ********" in out and 'use "decrypt" first' in out
    assert "password [1]: hunter2" in out and "Recovery [2]: r2" in out and "s left)" in out
    assert "/Perso/GitHub" in out and "decrypted" in out and "Closed." in out
    assert 'Type "unlock" to unlock the profile' in out and 'Type "profiles"' in out   # hints
    assert s.manager is None

def test_errors_no_traceback(profile, monkeypatch):
    s, out = run(["ls", "load /nope", f"load {profile}", "unlock", "unlock", "frobnicate", "cd 9", "help", "help cd"],
                 monkeypatch, ["wrong", "prim"])
    assert 'No profile loaded' in out and "error: Wrong primary password." in out
    assert "Unknown command 'frobnicate'" in out and "No vault #9 here" in out
    assert "Profiles:" in out and "In a profile:" in out and "Navigation:" in out
    assert "  * cd [-i | -p | -n | -u] <numbers | path | name | uuid>" in out
    assert "Arguments:" in out and "  * -i : also --index" in out
    assert "Traceback" not in out

def test_save_as(profile, monkeypatch, tmp_path):
    s, out = run([f"load {profile}", "unlock", f"save {tmp_path/'copy.bippass'}"], monkeypatch, ["prim"])
    assert "Saved to" in out and PasswordManager.read(tmp_path / "copy.bippass").label == "Alice"

def test_every_command_documented():
    from bippass.cli import help_texts
    commands = {n[3:] for n in dir(sh.BippassShell) if n.startswith("do_")} - {"EOF"}
    documented = set(help_texts.COMMANDS) | set(help_texts.ALIASES)
    assert commands == documented
    from bippass.cli.console import Output
    for name in commands:
        out = io.StringIO()
        assert help_texts.print_details(Output(out), name) and out.getvalue().split()[0] == help_texts.COMMANDS[help_texts.ALIASES.get(name, name)].usage.split()[0]

def test_names_with_spaces(tmp_path, monkeypatch):
    m = PasswordManager.create(None, P("p"), P("s"))
    v = m.add_empty_vault("My vault"); it = m.add_empty_item(v.uuid); it.set_name("Example Bank")
    it.add_custom("Card PIN", "encrypted", [P("0000"), P("1111")], data_key=m.data_key)
    it.add_custom("Code 2", "encrypted", [P("c2")], data_key=m.data_key)
    f = tmp_path / "s.bippass"; m.save(f); m.close()
    s, out = run([f"load {f}", "unlock", "decrypt", "cd my VAULT", "cd Example Bank", "show",
                  "reveal Card PIN", "reveal Card PIN 2", 'reveal "Code 2"'], monkeypatch, ["p", "s"])
    assert "error" not in out
    assert "Card PIN [1]: 0000" in out and "Card PIN [2]: 1111" in out and "Code 2 [1]: c2" in out

def test_reveal_singular_and_plural(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "cd GitHub",
                  "reveal password", "reveal passwords 1", "reveal totp"], monkeypatch, ["prim", "sec"])
    assert "error" not in out and out.count("password [1]: hunter2") == 2 and "totp [1]: JBSWY3DPEHPK3PXP" in out

def test_custom_references(tmp_path, monkeypatch):
    m = PasswordManager.create(None, P("p"), P("s"))
    v = m.add_empty_vault("V"); it = m.add_empty_item(v.uuid); it.set_name("I")
    it.add_custom("password", "encrypted", [P("custom-secret")], data_key=m.data_key)
    it.add_custom("PIN", "encrypted", [P("1")], data_key=m.data_key)
    it.add_custom("PIN", "encrypted", [P("2")], data_key=m.data_key)
    it.add_custom("Empty", "encrypted", [], data_key=m.data_key)
    it.add_custom("Note", "clear", ["hi"])
    f = tmp_path / "e.bippass"; m.save(f); m.close()
    s, out = run([f"load {f}", "unlock", "decrypt", "cd V", "cd I", "show",
                  "reveal c1", "reveal PIN", "reveal c3", "reveal Note"], monkeypatch, ["p", "s"])
    assert re.search(r"^Empty c4 +\(no value\)$", out, re.M) and re.search(r"^Note c5 +hi$", out, re.M)
    assert "icon" not in out
    assert "password [1]: custom-secret" in out and "PIN [1]: 2" in out
    assert "use c2 or c3" in out and "is not encrypted" in out

def test_blank_custom_names_refused():
    from bippass.core.item import Item
    from bippass.core.uuids import _generate_uuid
    it = Item(_generate_uuid([]))
    with pytest.raises(ValueError): it.add_custom("   ", "clear", [])
    cid = it.add_custom("  PIN ", "clear", []); assert it.custom_name(cid) == "PIN"

def test_encrypt(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "encrypt", "reveal password",
                  "cd GitHub", "decrypt", "reveal password",
                  "encrypt nope", "lock nope", "cd ..", "rename 1 Renamed", "lock", "ls",
                  f"load {profile}", "unlock", "cd Perso", "ls"],
                 monkeypatch, ["prim", "sec", "sec", "prim"])
    assert 'Encrypted: use "decrypt"' in out and 'use "decrypt" first' in out
    assert out.count("password [1]: hunter2") == 1
    assert "Usage: encrypt" in out and "Usage: lock" in out
    assert f"Locked: {profile} saved and closed." in out and 'use "load" first' in out
    assert out.count("Renamed") >= 2 and s.manager.is_unlocked      # saved before closing

def test_home(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "cd Perso", "cd GitHub", "home", "pwd",
                  "cd Perso", "home", "pwd", "home", "pwd"], monkeypatch, ["prim"])
    assert out.count("/\n") == 3 and s.vault_uuid is None and s.item_uuid is None

def test_editing_session(profile, monkeypatch, tmp_path):
    secrets = ["prim", "sec", "newpw", "newpw", "JBSWY3DPEHPK3PXP", "1234", "1234", "edited", "edited"]
    s, out = run([f"load {profile}", "unlock", "decrypt",
                  "add Banque", "cd Perso", "add New Site", "pwd", "cd New Site", "pwd",
                  "addto login -v bob", "addto website -v https://a.example.com",
                  "addto website -v https://b.example.com", "addto password",
                  "addto totp", "add -k secret Card PIN", "add -k clear Note -v hello world",
                  "addto password -g 12", "show",
                  "edit login -v bobby", "edit website 2 -v https://c.example.com",
                  "edit password 1", "removefrom website 1", "removefrom password 2",
                  "remove c2 -f", "cd ..", "rename 2 Renamed Site", "cd /",
                  'move -p "Perso/Renamed Site" Banque', "cd /Banque/Renamed Site", "pwd",
                  "quit", "close"],
                 monkeypatch, secrets)
    assert "error" not in out.replace("error: Unsaved", "UNSAVED"), out
    assert "/Perso\n" in out and "/Perso/New Site" in out and "/Banque/Renamed Site" in out
    assert "Generated 1 password(s) of 12 characters." in out and "error: Unsaved changes" in out
    assert s.manager is not None and s.dirty

    m = s.manager; item = m.get_item(s.item_uuid)
    assert item.get_name() == "Renamed Site" and item.get("logins") == ["bobby"]
    assert item.get("websites") == ["https://c.example.com"]
    assert item.get("passwords", data_key=m.data_key) == [b"edited"]
    assert item.get("totps", data_key=m.data_key) == [b"JBSWY3DPEHPK3PXP"]
    names = [item.custom_name(c) for c in item.custom_ids()]
    assert names == ["Card PIN"] and m.vault_of(item.uuid).get_name() == "Banque"

    f = tmp_path / "saved.bippass"; s.onecmd(f"save {f}"); assert not s.dirty

def test_remove_and_guards(profile, monkeypatch):
    import builtins
    answers = iter(["n", "y"])
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))
    s, out = run([f"load {profile}", "unlock", "remove Perso", "remove 1", "remove 1", "vaults",
                  "addto login -v x", "cd Pro", "addto password", "add X", "add X",
                  "removefrom login", "edit password", "remove 1 -f", "ls", "close --discard"],
                 monkeypatch, ["prim"])
    assert "'Perso' is not a number" in out and "Nothing removed." in out
    assert "Removed vault 'Perso'" in out and out.count("Removed item 'X'") == 1
    assert 'Go into an item first' in out and "Added item 'X' (#2)" in out and "Closed." in out
    assert s.manager is None

def test_secret_never_on_command_line(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "cd GitHub", "addto password -v hunter3",
                  "addto password"], monkeypatch, ["prim", "sec", "a", "b"])
    assert "never typed on the command line" in out and "The two values differ" in out

def test_clear(monkeypatch):
    class Tty(io.StringIO):
        def isatty(self): return True
    out = Tty(); s = sh.BippassShell(stdout=out, color=False)
    s.onecmd("clear"); s.onecmd("cls")
    assert out.getvalue() == "\033[3J\033[2J\033[H" * 2
    s2, text = run(["clear", "clear now"], monkeypatch)
    assert text == "error: Usage: clear\n"           # not a terminal: nothing written

def test_show_numbers_every_value(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "cd Perso", "cd GitHub", "addto login -v bob2",
                  "addto website -v https://a.example.com", "show"], monkeypatch, ["prim"])
    # Several values: numbered; a single one: no number.
    assert re.search(r"^login +1  bob$", out, re.M) and re.search(r"^ +2  bob2$", out, re.M)
    assert re.search(r"^website +https://a.example.com$", out, re.M) and "[1]" not in out

def test_add_custom_and_addto(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "cd GitHub",
                  "add -k clear Backup codes -v 1111; 2222 ; 3\\;3",
                  "add -k clear Backup codes",
                  "add -k secret Card PIN -c 2",
                  "addto c2 -v aaa; bbb", "addto Card PIN", "addto c1 -v x",
                  "addto login -v bob2; bob3", "add login", "add -k secret X -v no",
                  "add -k other Y", "show"], monkeypatch, ["prim", "sec", "11", "11", "22", "22", "33", "33"])
    m = s.manager; it = m.get_item(s.item_uuid); ids = it.custom_ids()
    names = [it.custom_name(c) for c in ids]
    assert names[-3:] == ["Backup codes", "Backup codes", "Card PIN"]
    assert it.get_custom(ids[-3]) == ["1111", "2222", "3;3", "aaa", "bbb"]   # c2: first "Backup codes"
    assert it.get_custom(ids[-2]) == []
    assert "Usage: addto" not in out and "never typed on the command line" in out
    assert it.get_custom(ids[-1], data_key=m.data_key) == [b"11", b"22", b"33"]
    assert it.get("logins") == ["bob", "bob2", "bob3"]
    assert 'is a predefined field: use "addto login' in out and "Usage: add -k <clear | secret>" in out

def test_copy(profile, monkeypatch):
    board = []
    monkeypatch.setattr(sh.clipboard, "copy", lambda text: board.append(text))
    monkeypatch.setattr(sh.clipboard, "paste", lambda: board[-1] if board else "")
    monkeypatch.setattr(sh.clipboard, "CLEAR_AFTER_S", 60.0)
    s, out = run([f"load {profile}", "unlock", "cd Perso", "cd GitHub", "copy login",
                  "copy password", "decrypt", "copy password", "copy totp", "copy Recovery",
                  "copy Recovery 2", "copy nope"], monkeypatch, ["prim", "sec"])
    assert board[:2] == ["bob", "hunter2"] and len(board[2]) == 6 and board[2].isdigit()
    assert board[3] == "r2"
    assert 'use "decrypt" first' in out and "'Recovery' has 2 values" in out and "No field 'nope'" in out
    assert "Copied password to the clipboard (cleared in 60 s)." in out
    s.onecmd("lock")                     # clears the clipboard right away
    assert board[-1] == "" and not s._clipboard.pending


def test_scoped_listings_and_accents(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "items", "show", "cd perso", "vaults", "items",
                  "cd github", "items", "show", "ls", "home", "vaults"], monkeypatch, ["prim"])
    assert out.count('"items" only works in a vault') == 2, out
    assert '"vaults" only works at the root' in out and "Go into an item first" in out
    assert len(re.findall(r"^login +bob$", out, re.M)) == 2 and "1  Perso" in out

def test_editfield_syntax(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "cd GitHub",
                  "addto login -v a; b", "edit login -v x",
                  "edit login 2 -v semi; colon", "edit login 2 -g",
                  "edit password -v no", "edit Recovery 2 -g 8",
                  "edit Recovery 2"],
                 monkeypatch, ["prim", "sec", "new", "new"])
    it = s.manager.get_item(s.item_uuid)
    assert "'login' has 3 values" in out and "-g (generate) is for passwords and secret custom fields only" in out
    assert it.get("logins") == ["bob", "semi; colon", "b"] and "never typed on the command line" in out
    rec = it.get_custom(it.custom_ids()[0], data_key=s.manager.data_key)
    assert rec[0] == b"r1" and rec[1] == b"new"


def test_lock_without_changes_and_ctrl_c(profile, monkeypatch):
    def interrupt(prompt): raise KeyboardInterrupt
    monkeypatch.setattr(cc.getpass, "getpass", interrupt)
    out = io.StringIO(); s = sh.BippassShell(stdout=out)
    s.onecmd(f"load {profile}"); s.onecmd("unlock")
    assert "Cancelled." in out.getvalue() and s.manager is not None and not s.manager.is_unlocked
    s.onecmd("lock")
    assert "Locked: closed (nothing to save)." in out.getvalue() and s.manager is None


def test_internal_errors_show_traceback(profile, monkeypatch):
    s, out = run([f"load {profile}"], monkeypatch)
    monkeypatch.setattr(sh.fmt, "print_info", lambda *a: 1 / 0)
    s.onecmd("info")
    assert "internal error" in s.stdout.getvalue() and "ZeroDivisionError" in s.stdout.getvalue()


def test_main_exit_status(tmp_path):
    assert sh.main([str(tmp_path / "missing.bippass")]) == 1


def test_create_passwd_and_autolock(tmp_path, monkeypatch):
    import builtins
    import bippass.cli.profile_commands as pc
    monkeypatch.setattr(pc, "profile_path", lambda uuid: tmp_path / f"{uuid}.bippass")
    monkeypatch.setattr(pc, "ensure_profiles_dir", lambda: tmp_path)
    answers = iter(["alice", ""])
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))
    s, out = run(["create", "add Perso", "save", "passwd primary", "passwd secondary"], monkeypatch,
                 ["p1", "p1", "s1", "s1", "p1", "p2", "p2", "s1", "s2", "s2"])
    assert "Created and saved to" in out and s.manager.label == "alice"
    assert "Primary password changed" in out and "Secondary password changed" in out
    path = s.path
    s.manager.get_vaults()[0].set_name("Renamed"); s._changed()
    s._auto_lock()
    assert s.manager is None and "Locked after inactivity" in s.stdout.getvalue()
    s2, out2 = run([f"load {path}", "unlock", "decrypt", "vaults"], monkeypatch, ["p2", "s2"])
    assert "Renamed" in out2


def test_export_import_generate(profile, tmp_path, monkeypatch):
    import bippass.cli.shell as shm
    copied = []
    monkeypatch.setattr(shm.clipboard, "copy", copied.append)
    exported = tmp_path / "out.bippass"
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", f"export {exported}",
                  f"export {exported}", "home", f"import {exported}", "vaults",
                  "generate 12 --no-special", "generate 8 --show"],
                 monkeypatch, ["prim", "sec", "e1", "e1", "e2", "e2", "e1", "e2"])
    assert exported.exists() and "already exists" in out
    assert "Imported" in out and "imported items" in out
    assert len(copied[0]) == 12 and copied[0].isalnum() and "Generated 12 characters" in out
    assert len(out.strip().splitlines()[-1]) == 8

def test_totp_secrets_checked_never_generated(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "cd GitHub",
                  "addto totp -v toto", "edit totp -v toto",
                  "addto totp -g", "edit totp -g",
                  "addto totp", "addto totp", "edit totp 1"],
                 monkeypatch, ["prim", "sec", "not base32 !", "kvaw 2zdp", "MZXW6YTB"])
    it = s.manager.get_item(s.item_uuid)
    assert out.count("TOTP secrets are never typed on the command line") == 2
    assert out.count("A TOTP secret cannot be generated") == 2
    assert "Invalid TOTP secret (Base32 expected" in out
    # Invalid input refused and nothing stored; valid ones asked once, no "Repeat:".
    assert it.get("totps", data_key=s.manager.data_key) == [b"MZXW6YTB", b"kvaw 2zdp"]


def test_clear_values_asked_with_echo(profile, monkeypatch):
    import builtins
    typed = iter(["bob2", "https://a.example.com", "https://b.example.com", "q1", "q2",
                  "bobby", "", "late"])
    prompts = []
    monkeypatch.setattr(builtins, "input", lambda prompt="": prompts.append(prompt) or next(typed))
    s, out = run([f"load {profile}", "unlock", "cd Perso", "cd GitHub",
                  "addto login", "addto website -c 2", "add -k clear Questions -c 2",
                  "edit login 2", "addto email", "addto login -c 2 -v x", "addto login -g",
                  "add -k clear Empty", "add -k secret S -v no"], monkeypatch, ["prim"])
    it = s.manager.get_item(s.item_uuid)
    assert it.get("logins") == ["bob", "bobby"]
    assert it.get("websites") == ["https://a.example.com", "https://b.example.com"]
    names = {it.custom_name(c): it.get_custom(c) for c in it.custom_ids() if it.custom_kind(c).value == "clear"}
    assert names == {"Questions": ["q1", "q2"], "Empty": []}
    assert prompts[:3] == ["New login: ", "New website 1/2: ", "New website 2/2: "]
    assert "New login [2] (now: bob2): " in prompts
    assert "Empty value: nothing changed." in out and it.get("emails") == []
    assert "Give the values with -v, or ask them with -c, not both." in out
    assert "-g (generate) is for passwords and secret custom fields only." in out
    assert "never typed on the command line" in out


def test_long_options_still_accepted(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "decrypt", "cd Perso", "cd GitHub",
                  "addto login --values a; b", "edit login 3 --value c", "addto password --count 1 --generate 9"],
                 monkeypatch, ["prim", "sec"])
    it = s.manager.get_item(s.item_uuid)
    assert it.get("logins") == ["bob", "a", "c"] and "error" not in out
    assert len(it.get("passwords", data_key=s.manager.data_key)[-1]) == 9