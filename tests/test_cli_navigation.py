import io, pytest
from bippass.cli import shell as sh
from bippass.cli import common as cc
from bippass.core.manager import PasswordManager

def P(s): return bytearray(s, "utf-8")

@pytest.fixture
def profile(tmp_path):
    m = PasswordManager.create("alice", P("prim"), P("sec"), label="Alice")
    perso = m.add_empty_vault("Perso"); m.add_empty_vault("Pro")
    m.add_empty_vault("a/b"); m.add_empty_vault("10")          # vaults: 10, a/b, Perso, Pro
    gh = m.add_empty_item(perso.uuid); gh.set_name("GitHub")
    gh.set("websites", ["github.com", "https://gist.github.com"]); gh.set("emails", ["alice@example.com"])
    gm = m.add_empty_item(perso.uuid); gm.set_name("My Gmail")
    f = tmp_path / "p.bippass"; m.save(f); m.close(); return f

def run(lines, monkeypatch, passwords=("prim",)):
    pw = iter(passwords); monkeypatch.setattr(cc.getpass, "getpass", lambda prompt: next(pw))
    out = io.StringIO(); s = sh.BippassShell(stdout=out)
    for line in lines: s.onecmd(line)
    return s, out.getvalue()

def where(s): return sh.nav.describe(s.manager, s.location)


@pytest.mark.parametrize("command, expected", [
    ("cd 3", "/Perso"), ("cd 3/1", "/Perso/GitHub"), ("cd -i 3/2", "/Perso/My Gmail"),
    ("cd Perso/GitHub", "/Perso/GitHub"), ("cd -p perso/my gmail", "/Perso/My Gmail"),
    ("cd -n a/b", "/a/b"), ("cd -n 10", "/10"), ("cd 10", "/10"),   # no vault #10: then by name
    ("cd 3/1/..", "/Perso"), ("cd ./3/./1", "/Perso/GitHub"), ("cd /", "/"),
])
def test_cd_modes(profile, monkeypatch, command, expected):
    s, out = run([f"load {profile}", "unlock", command], monkeypatch)
    assert "error" not in out, out
    assert where(s) == expected


def test_cd_never_mixes_and_relative_paths(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "cd 3/GitHub", "cd -i Perso", "cd -n ..", "cd a/b",
                  "cd -p Perso", "cd ../Pro", "pwd", "cd /Perso/1", "cd -u 1234"], monkeypatch)
    assert "No vault named '3' here" in out           # 3/GitHub: names only, after numbers failed
    assert "'Perso' is not a number" in out
    assert "No vault named '..' here" in out and "No vault named 'a' here" in out
    assert "/Pro\n" in out and "No item named '1' here" in out and "at least the first 8" in out


def test_cd_uuid(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "cd /Perso/GitHub"], monkeypatch)
    uuid = s.item_uuid
    s.onecmd("cd /"); s.onecmd(f"cd -u {uuid[:8]}")
    assert where(s) == "/Perso/GitHub"
    s.onecmd(f"cd --uuid {s.vault_uuid}"); assert where(s) == "/Perso"


def test_load_modes(profile, monkeypatch, tmp_path):
    monkeypatch.setattr(sh, "list_existing_profiles",
                        lambda: [type("E", (), {"path": profile, "label": "Alice"})()])
    s, out = run(["load 1", "close", "load -n alice", "close", f"load -p {profile}", "close",
                  f"load {profile}", "close", "load -n 1", "load 7", "load -i x", f"load {tmp_path}/none"],
                 monkeypatch)
    assert out.count("Loaded") == 4 and "No profile labelled '1'" in out
    assert "No profile #7" in out and "'x' is not a profile number" in out and "No profile file" in out


def test_move_by_numbers_or_names(profile, monkeypatch):
    s, out = run([f"load {profile}", "unlock", "move 3/1 4/1", "move 3/1 4", "cd Perso",
                  "move -p \"My Gmail\" Pro", "cd /Pro", "ls", "cd 1", "move 1 2"], monkeypatch)
    assert "Moved 'GitHub' to vault 'Pro'." in out and "Moved 'My Gmail' to vault 'Pro'." in out
    assert "must be a vault of the root" in out and "works from a vault or the root" in out


def test_web_and_email(profile, monkeypatch):
    opened = []
    monkeypatch.setattr(sh.webbrowser, "open", lambda url: opened.append(url) or True)
    s, out = run([f"load {profile}", "unlock", "cd /Perso/GitHub", "web", "web 1", "web 2", "email",
                  "web 3", "cd ../My Gmail", "email"], monkeypatch)
    assert opened == ["https://github.com", "https://gist.github.com", "mailto:alice@example.com"]
    assert "'website' has 2 values" in out and "No website #3" in out and "'email' has no value" in out


def test_prompt_states(profile, monkeypatch):
    s, out = run([f"load {profile}"], monkeypatch, ["prim", "sec"])
    assert s.prompt == "bippass[Alice|locked]> "
    s.onecmd("unlock"); assert s.prompt == "bippass[Alice|unlocked|encrypted]:/> "
    s.onecmd("decrypt"); s.onecmd("cd Perso")
    assert s.prompt == "bippass[Alice|unlocked|decrypted]:/Perso> "


def test_completion(profile, monkeypatch):
    s, _ = run([f"load {profile}", "unlock"], monkeypatch)
    def complete(line):
        text = line.split(" ")[-1].split("/")[-1]
        name = line.split(" ")[0]
        return getattr(s, f"complete_{name}")(text, line, len(line) - len(text), len(line))
    assert complete("cd P") == ["Perso/", "Pro/"]
    assert complete("cd Pe") == ["Perso/GitHub", "Perso/My Gmail"]     # goes on into the vault
    assert complete("cd Perso/my") == ["My Gmail"]
    assert complete("cd -n a") == ["a/b"] and complete("cd -i ") == []
    assert "a/b/" not in complete("cd ")                                # not reachable by path
    assert complete("help rem") == ["remove", "removefrom"]
    s.onecmd("cd Perso/GitHub")
    assert complete("copy we") == ["website"] and complete("add -k s") == ["secret"]
