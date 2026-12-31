from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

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
    # 公開関数を両名で呼び、正規の発行形式だけを比較する。
    issued = call("乱数生成", 32)
    assert len(issued) == 64
    assert call("トークン照合", issued, issued) == "真"
    fixed = "ab" * 32
    for candidate in [fixed[:-1], fixed+"0", "", "0"+fixed[1:], fixed[:-1]+"0",
                      fixed.upper(), "!"*64, "あ"*64, 32, []]:
        assert call("verify_token", fixed, candidate) == "偽"
    for malformed in [fixed.upper(), "x"*64, 32, []]:
        assert call("verify_token", malformed, fixed) == "偽"
        assert call("verify_token", malformed, malformed) == "偽"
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
    (folder / "examples").mkdir()
    shutil.copyfile(root / "examples/quickstart.jp", folder / "examples/quickstart.jp")
    result = subprocess.run([binary, (root / "examples/file_sign.jp").as_posix()], cwd=folder,
                            check=True, capture_output=True, encoding="utf-8", timeout=25)
    assert result.stdout.splitlines() == ["真", "真"] and not result.stderr
    shutil.copyfile(root / "examples/advanced.jp", folder / "examples/advanced.jp")
    result = subprocess.run([binary, "examples/advanced.jp"], cwd=folder, check=True,
                            capture_output=True, encoding="utf-8", timeout=25)
    assert result.stdout.splitlines() == ["真"]*3 and not result.stderr
    assert (private / "restored.jp").read_bytes() == (folder / "examples/quickstart.jp").read_bytes()
    shutil.copyfile(root / "examples/workflow.jp", folder / "examples/workflow.jp")
    result = subprocess.run([binary, "examples/workflow.jp"], cwd=folder, check=True,
                            capture_output=True, encoding="utf-8", timeout=25)
    assert result.stdout.splitlines() == ["真", "真", "偽"] and not result.stderr, result
    if os.name != "nt":
        assert signing.stat().st_mode & 0o777 == 0o600
    public = call("public_key_from_file", sp)
    # Same bytes in separate domains must produce different fingerprints.
    sample="日本語"
    fp=call("用途付き指紋","document.v1",sample)
    assert fp==hashlib.sha256(b"hajimu-fingerprint-v1\ndocument.v1\n"+sample.encode()).hexdigest()
    assert call("fingerprint_bytes","document.v1",list(sample.encode()))==fp
    fpfile=private/"fingerprint.txt"
    fpfile.write_bytes(sample.encode())
    assert call("fingerprint_file","document.v1",fpfile.as_posix())==fp
    assert call("fingerprint","cache.v1",sample)!=fp
    call("fingerprint","bad purpose",sample,fail=True)
    now=int(time.time())
    sig=call("期限付き保存鍵指紋署名",sp,"document.v1",fp,now-30,now+300)
    assert call("期限付き指紋署名検証",public,"document.v1",fp,now-30,now+300,sig)=="真"
    assert call("verify_fingerprint",public,"cache.v1",fp,now-30,now+300,sig)=="偽"
    assert call("verify_fingerprint",public,"document.v1","0"*64,now-30,now+300,sig)=="偽"
    assert call("verify_fingerprint",public,"document.v1",fp,now-30,now+301,sig)=="偽"
    other=call("public_key",call("generate_key"))
    assert call("verify_fingerprint",other,"document.v1",fp,now-30,now+300,sig)=="偽"
    expired=call("sign_fingerprint",sp,"document.v1",fp,now-300,now-30)
    assert call("verify_fingerprint",public,"document.v1",fp,now-300,now-30,expired)=="偽"
    future=call("sign_fingerprint",sp,"document.v1",fp,now+30,now+300)
    assert call("verify_fingerprint",public,"document.v1",fp,now+30,now+300,future)=="偽"
    signature = call("保存鍵署名", sp, "請求書")
    assert call("verify", public, "請求書", signature) == "真"
    assert call("署名検証", public, "別の文書", signature) == "偽"
    call("create_signing_key_file", sp, fail=True)
    assert call("保存鍵公開鍵", sp) == public
    assert call("sign_with_key_file", sp, "請求書") == signature
    call("sign_with_key_file", path, "本文", fail=True)
    call("encrypt_with_key_file", sp, "本文", "", fail=True)

    # 鍵・暗号文・署名の形式は従来の文字列 API と共通。
    binary_key = call("generate_key")
    binary_seed = call("generate_key")
    binary_pub = call("public_key", binary_seed)
    payload = list("請求書".encode())
    assert call("保存鍵バイト列署名", sp, payload) == signature
    assert call("verify_bytes", public, payload, signature) == "真"
    assert call("sign_bytes", binary_seed, payload) == call("sign", binary_seed, "請求書")
    text_box = call("encrypt", binary_key, "請求書", "記録")
    assert json.loads(call("バイト列復号", binary_key, text_box, list("記録".encode()))) == payload
    byte_box = call("バイト列暗号化", binary_key, payload, "記録")
    assert call("decrypt", binary_key, byte_box, "記録") == "請求書"
    context = [255, 0, 42]
    for packet in [[], [0], [255, 0, 128, 0], list(range(256))]:
        assert call("sha256_bytes", packet) == hashlib.sha256(bytes(packet)).hexdigest()
        sealed = call("encrypt_bytes", binary_key, packet, context)
        assert len(sealed) == (len(packet)+40)*2
        assert json.loads(call("decrypt_bytes", binary_key, sealed, context)) == packet
        assert call("encrypt_bytes", binary_key, packet, context) != sealed
        detached = call("バイト列署名", binary_seed, packet)
        assert call("バイト列署名検証", binary_pub, packet, detached) == "真"
        assert call("verify_bytes", binary_pub, packet+[0], detached) == "偽"
        saved_sig = call("sign_bytes_with_key_file", sp, packet)
        assert call("verify_bytes", public, packet, saved_sig) == "真"
    call("decrypt_bytes", binary_key, sealed, [255, 0, 43], fail=True)
    call("decrypt_bytes", call("鍵生成"), sealed, context, fail=True)
    modified = sealed[:-2]+format(int(sealed[-2:], 16)^1, "02x")
    call("decrypt_bytes", binary_key, modified, context, fail=True)
    call("decrypt_bytes", binary_key, "01"*39, context, fail=True)
    call("sign_bytes_with_key_file", path, packet, fail=True)
    call("verify_bytes", public, packet, "zz"*64, fail=True)
    for invalid in ["abc", 1, [-1], [256], [1.5], ["1"], [True], [[12]]]:
        call("バイト列ハッシュ", invalid, fail=True)
        call("encrypt_bytes", binary_key, invalid, "", fail=True)
        call("sign_bytes", binary_seed, invalid, fail=True)
        call("verify_bytes", binary_pub, invalid, detached, fail=True)
    call("encrypt_bytes", binary_key, [], [256], fail=True)
    call("decrypt_bytes", binary_key, sealed, [1.5], fail=True)

    # RFC 8032 7.3 の Ed25519ph 署名と照合する。
    data = folder / "検査対象.bin"
    target = data.as_posix()
    data.write_bytes(b"abc")
    file_seed = "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
    file_pk = "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
    detached = call("ファイル署名", file_seed, target)
    assert detached == ("98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41"
                        "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406")
    assert call("verify_file", file_pk, target, detached) == "真"
    assert call("verify", file_pk, "abc", detached) == "偽"
    assert call("verify_file", file_pk, target, call("sign", file_seed, "abc")) == "偽"
    assert call("sha256_file", target) == call("sha256", "abc")
    data.write_bytes(b"")
    assert call("ファイルハッシュ", target) == hashlib.sha256(b"").hexdigest()
    assert call("verify_file", file_pk, target, call("sign_file", file_seed, target)) == "真"

    # 文字列の上限を超え、ブロック境界の後ろにもデータを置く。
    chunk = bytes(range(256))*256
    digest = hashlib.sha256()
    with data.open("wb") as stream:
        for _ in range(256):
            stream.write(chunk)
            digest.update(chunk)
        stream.write(b"\0\r\n\xff")
        digest.update(b"\0\r\n\xff")
    assert call("sha256_file", target) == digest.hexdigest()
    assert call("ファイルハッシュ照合", target, digest.hexdigest().upper()) == "真"
    encrypted = folder / "保管.hss"
    restored = folder / "復元.bin"
    enc, dest = encrypted.as_posix(), restored.as_posix()
    assert call("encrypt_file_with_key_file", path, target, enc, "資料:1") == "真"
    other_key = (private / "other-encryption.key").as_posix()
    assert call("create_key_file", other_key) == "真"
    call("decrypt_file_with_key_file", other_key, enc, dest, "資料:1", fail=True)
    call("decrypt_file_with_key_file", path, enc, dest, "資料:2", fail=True)
    assert not restored.exists() and not list(folder.glob(".hjp-*"))
    assert call("decrypt_file_with_key_file", path, enc, dest, "資料:1") == "真"
    assert call("sha256_file", dest) == digest.hexdigest()
    if os.name != "nt":
        assert not (restored.stat().st_mode & 0o077 or encrypted.stat().st_mode & 0o077)
    encrypted.unlink()
    restored.unlink()
    file_sig = call("保存鍵ファイル署名", sp, target)
    assert call("sign_file_with_key_file", sp, target) == file_sig
    assert call("ファイル署名検証", public, target, file_sig) == "真"
    assert call("verify_file", file_pk, target, file_sig) == "偽"
    with data.open("r+b") as stream:
        stream.seek(-1, os.SEEK_END)
        stream.write(b"!")
    assert call("verify_file", public, target, file_sig) == "偽"
    assert call("verify_file_sha256", target, digest.hexdigest()) == "偽"
    call("verify_file_sha256", target, "zz"*32, fail=True)
    call("verify_file", public, target, file_sig[:-2], fail=True)
    call("sign_file", "bad", target, fail=True)
    call("sign_file_with_key_file", path, target, fail=True)
    if os.name != "nt":
        link = folder / "linked.bin"
        link.symlink_to(data)
        call("sha256_file", link.as_posix(), fail=True)
        fifo = folder / "pipe"
        os.mkfifo(fifo)
        call("sign_file_with_key_file", sp, fifo.as_posix(), fail=True)
    # 空、境界の前後、複数ブロックで形式とサイズを確認する。
    key = call("鍵生成")
    for size in [0, 1, 65535, 65536, 65537, 131072, 131075]:
        raw = (chunk*3)[:size]
        data.write_bytes(raw)
        aad = "a"*4096 if not size else "用途:1"
        assert call("ファイル暗号化", key, target, enc, aad) == "真"
        sealed = encrypted.read_bytes()
        assert sealed[:8] == b"HJPSS001"
        assert len(sealed) == 32 + size + 17*max(1, (size+65535)//65536)
        assert call("ファイル復号", key, enc, dest, aad) == "真"
        assert restored.read_bytes() == raw
        encrypted.unlink()
        restored.unlink()
    assert call("encrypt_file", key, target, enc, aad) == "真"
    assert encrypted.read_bytes() != sealed
    assert call("decrypt_file", key, enc, dest, aad) == "真"
    assert restored.read_bytes() == raw
    restored.unlink()
    # 先頭・中間・最終の改変、認証済みブロック単位の欠落や追記も拒否する。
    frame = 65536+17
    invalid = [b"", sealed[:32], sealed[:-1], sealed[:32+frame], sealed+b"x",
               sealed+sealed[-20:], sealed[:32]+sealed[32+frame:],
               sealed[:32]+sealed[32+frame:32+2*frame]+sealed[32:32+frame]+sealed[32+2*frame:]]
    for pos in [0, 8, 32, 32+frame, len(sealed)-1]:
        invalid.append(sealed[:pos]+bytes([sealed[pos]^1])+sealed[pos+1:])
    for damaged in invalid:
        encrypted.write_bytes(damaged)
        call("decrypt_file", key, enc, dest, aad, fail=True)
        assert not restored.exists() and not list(folder.glob(".hjp-*"))
    encrypted.write_bytes(sealed)
    call("decrypt_file", key, enc, dest, "別用途", fail=True)
    call("decrypt_file", call("鍵生成"), enc, dest, aad, fail=True)
    call("encrypt_file", key, target, dest, "a"*4097, fail=True)
    call("encrypt_file", "ab", target, dest, "", fail=True)
    call("保存鍵ファイル暗号化", sp, target, dest, "", fail=True)
    call("保存鍵ファイル復号", sp, enc, dest, aad, fail=True)
    assert not restored.exists()
    restored.write_bytes(b"original")
    call("decrypt_file", key, enc, dest, aad, fail=True)
    call("encrypt_file", key, target, enc, aad, fail=True)
    call("encrypt_file", key, target, target, aad, fail=True)
    assert restored.read_bytes() == b"original" and data.read_bytes() == raw
    assert encrypted.read_bytes() == sealed and not list(folder.glob(".hjp-*"))
    restored.unlink()
    if os.name != "nt":
        restored.symlink_to(data)
        call("decrypt_file", key, enc, dest, aad, fail=True)
        assert restored.is_symlink() and data.read_bytes() == raw
        restored.unlink()
        # 疎ファイルで上限超過時に読み込みを開始しないことを確認する。
        with data.open("wb") as sparse:
            sparse.truncate((64 << 30)+1)
        call("encrypt_file", key, target, dest, "", fail=True)
        with data.open("wb") as sparse:
            sparse.truncate(32+(64 << 30)+17*(1 << 20)+1)
        call("decrypt_file", key, target, dest, "", fail=True)
        assert not restored.exists() and not list(folder.glob(".hjp-*"))
    data.unlink()
    for invalid_path in ["", target, folder.as_posix()]:
        call("sha256_file", invalid_path, fail=True)
        call("verify_file", public, invalid_path, file_sig, fail=True)
        call("sign_file_with_key_file", sp, invalid_path, fail=True)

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
    assert call("sign_bytes", seed, []) == sig
    assert call("verify_bytes", pk, [], sig) == "真"
    assert call("verify", pk, "a", sig) == "偽"
    call("verify", pk, "", sig[:-1], fail=True)
print("crypto OK")
