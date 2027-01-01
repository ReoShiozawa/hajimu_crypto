import os,pathlib,subprocess,tempfile,sys,time
runtime=pathlib.Path(sys.argv[1]).resolve()
plugin=pathlib.Path(__file__).resolve().parents[1]/"hajimu_crypto.hjp"
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp)
    root.chmod(0o700)
    f=root/"rotation.jp"
    now=int(time.time())
    f.write_text(f'''取り込む "{plugin}" として C
print(C["create_signing_key_file"]("./old.key"))
print(C["create_signing_key_file"]("./new.key"))
print(C["create_signing_key_file"]("./other.key"))
var old=C["public_key_from_file"]("./old.key")
var next_pub=C["public_key_from_file"]("./new.key")
var a=C["保存鍵移行署名"]("./old.key","artifact.example",4,old,next_pub,{now-60},{now+600})
var b=C["sign_key_rotation"]("./new.key","artifact.example",4,old,next_pub,{now-60},{now+600})
print(C["鍵移行二重検証"]("artifact.example",4,old,next_pub,{now-60},{now+600},a,b))
print(C["verify_key_rotation"]("artifact.other",4,old,next_pub,{now-60},{now+600},a,b))
print(C["verify_key_rotation"]("artifact.example",5,old,next_pub,{now-60},{now+600},a,b))
print(C["verify_key_rotation"]("artifact.example",4,old,next_pub,{now-60},{now+600},b,a))
print(C["sign_key_rotation"]("./other.key","artifact.example",4,old,next_pub,{now-60},{now+600}))
print(C["sign_key_rotation"]("./old.key","artifact.example",4,old,old,{now-60},{now+600}))
var x=C["sign_key_rotation"]("./old.key","artifact.example",4,old,next_pub,{now-600},{now-300})
var y=C["sign_key_rotation"]("./new.key","artifact.example",4,old,next_pub,{now-600},{now-300})
print(C["verify_key_rotation"]("artifact.example",4,old,next_pub,{now-600},{now-300},x,y))
print(C["sign_key_rotation"]("./old.key","artifact.example",4,old,next_pub,{now-60},{now+32*86400}))
print(old)
print(next_pub)
print(a)
print(b)
''',encoding="utf8")
    r=subprocess.run([runtime,f],cwd=root,capture_output=True,text=True,check=False,timeout=20)
    assert r.returncode==0 and not r.stderr,r
    lines=r.stdout.splitlines()
    assert lines[:11]==["真"]*4+["偽"]*3+["null"]*2+["偽","null"],lines[:11]
    old,next_pub,sig_a,sig_b=lines[11:]
    assert len(old)==len(next_pub)==64 and len(sig_a)==len(sig_b)==128
    if os.environ.get("OPENSSL"):
        message=f"hajimu-artifact-key-rotation-v1\nartifact.example\n4\n5\n{old}\n{next_pub}\n{now-60}\n{now+600}\n".encode()
        (root/"message").write_bytes(message)
        for public,sig in [(old,sig_a),(next_pub,sig_b)]:
            (root/"public.der").write_bytes(bytes.fromhex("302a300506032b6570032100"+public))
            (root/"signature").write_bytes(bytes.fromhex(sig))
            proof=subprocess.run([os.environ["OPENSSL"],"pkeyutl","-verify","-pubin","-keyform","DER",
                    "-inkey",str(root/"public.der"),"-rawin","-in",str(root/"message"),"-sigfile",str(root/"signature")],
                    capture_output=True,text=True,timeout=20)
            assert proof.returncode==0,proof
        print("PASS independent OpenSSL Ed25519 verification of both canonical messages")
print("PASS dual key rotation, scope/generation/order binding, unknown key refusal, expiry and interval bounds")
