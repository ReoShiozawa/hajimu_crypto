from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve().as_posix()
root = Path(__file__).resolve().parents[1]


def run(script):
    return subprocess.run([binary, Path(script).as_posix()], check=True, timeout=25, cwd=root,
                          capture_output=True, encoding="utf-8").stdout.splitlines()


def call(name, *args, fail=False):
    values = ",".join(json.dumps(v, ensure_ascii=False) for v in args)
    script = folder / "test.jp"
    script.write_text(f'取り込む "./hajimu_crypto.hjp" として P\n'
                      f'表示(P["{name}"]({values}))\n表示(P["last_error"]())\n', encoding="utf-8")
    lines = run(script)
    assert len(lines) == 2, (name, lines)
    result, error = lines
    if fail:
        assert result == "null" and error, (name, lines)
    else:
        assert not error and result != "null", (name, lines)
    return result


with tempfile.TemporaryDirectory(dir=root) as tmp:
    folder = Path(tmp)
    assert run("examples/quickstart.jp") == ["秘密", "真", "真"]
    private = folder / "private"
    private.mkdir(mode=0o700)
    keypath = private / "records.key"
    shutil.copyfile(root / "hajimu_crypto.hjp", folder / "hajimu_crypto.hjp")
    for example in ["init_key.jp", "keyfile.jp"]:
        result = subprocess.run([binary, (root / "examples" / example).as_posix()], cwd=folder, check=True,
                                capture_output=True, encoding="utf-8", timeout=25)
        assert result.stdout.splitlines() == ["真"] and not result.stderr
    if os.name == "nt":
        assert keypath.stat().st_size > 32
    else:
        assert keypath.stat().st_mode & 0o777 == 0o600 and keypath.stat().st_size == 32
    path = keypath.as_posix()
    box = call("encrypt_with_key_file", path, "test", "id")
    call("create_key_file", path, fail=True)
    assert call("decrypt_with_key_file", path, box, "id") == "test"
    call("decrypt_with_key_file", path, box, "other", fail=True)
    signing = private / "signing.key"
    sp = signing.as_posix()
    assert call("署名鍵ファイル作成", sp) == "真"
    if os.name != "nt":
        assert signing.stat().st_mode & 0o777 == 0o600
    public = call("public_key_from_file", sp)
    signature = call("保存鍵署名", sp, "請求書")
    assert call("verify", public, "請求書", signature) == "真"
    assert call("署名検証", public, "別の文書", signature) == "偽"
    call("create_signing_key_file", sp, fail=True)
    assert call("保存鍵公開鍵", sp) == public
    assert call("sign_with_key_file", sp, "請求書") == signature
    call("sign_with_key_file", path, "本文", fail=True)
    call("encrypt_with_key_file", sp, "本文", "", fail=True)
    assert not list(private.glob(".hjp-*"))
    hard = private / "hard.key"
    os.link(signing, hard)
    call("public_key_from_file", hard.as_posix(), fail=True)
    hard.unlink()
    if os.name == "nt":
        call("create_key_file", path+":stream", fail=True)
        raw = private / "raw.key"
        raw.write_bytes(bytes(32))
        call("encrypt_with_key_file", raw.as_posix(), "test", "", fail=True)
    else:
        alias = folder / "alias"
        alias.symlink_to(private, target_is_directory=True)
        call("create_signing_key_file", str(alias / "blocked.key"), fail=True)
        call("public_key_from_file", str(alias / signing.name), fail=True)
        signing.chmod(0o640)
        call("sign_with_key_file", sp, "本文", fail=True)
        signing.chmod(0o600)
    with signing.open("r+b") as keyfile:
        keyfile.write(b"?")
    call("public_key_from_file", sp, fail=True)
    signing.write_bytes(b"short")
    call("sign_with_key_file", sp, "", fail=True)
    if os.name != "nt":
        link = private / "link"
        link.symlink_to(keypath)
        call("encrypt_with_key_file", str(link), "", "", fail=True)
        keypath.chmod(0o644)
        call("decrypt_with_key_file", path, box, "id", fail=True)
        private.chmod(0o755)
        call("create_key_file", str(private / "other"), fail=True)
    assert call("sha256", "abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert len(call("乱数生成", 1)) == 2
    for v in [0, 1.5, 65537, "2"]:
        call("random_hex", v, fail=True)
    h = call("password_hash", "abc")
    assert h.startswith("$argon2id$") and h != call("password_hash", "abc")
    assert call("password_verify", "abc", h) == "真"
    assert call("password_verify", "xyz", h) == "偽"
    call("password_verify", "abc", h.replace("65536", "999999999"), fail=True)
    call("password_hash", "", fail=True)
    call("password_hash", "a"*4097, fail=True)
    k = call("generate_key")
    assert len(k) == 64
    for m in ["", "日本語"]:
        box = call("encrypt", k, m, "aad")
        assert box != call("encrypt", k, m, "aad")
        assert call("decrypt", k, box, "aad") == m
        call("decrypt", k, box, "", fail=True)
        call("decrypt", k, box[:-2] + ("%02x" % (int(box[-2:], 16)^1)), "aad", fail=True)
        call("decrypt", call("鍵生成"), box, "aad", fail=True)
    for bad in ["aa", "gg"*32, "0"*65]:
        call("encrypt", bad, "", "", fail=True)
    seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    pk = call("public_key", seed)
    assert pk == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = call("sign", seed, "")
    assert sig == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                   "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert call("verify", pk, "", sig) == "真"
    assert call("verify", pk, "a", sig) == "偽"
    call("verify", pk, "", sig[:-1], fail=True)
print("crypto OK")
