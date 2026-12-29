#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "common.hpp"
#include <sodium.h>
#include <string_view>
#include <filesystem>
#ifdef _WIN32
#include <wincrypt.h>
#include <dpapi.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

namespace {
using Byte = unsigned char;
static void init(){
    static int status=sodium_init();
    check(status>=0,"libsodium初期化失敗");
}
static string_view input(const Value& v,size_t limit=16<<20){
    init();
    check(v.type==VALUE_STRING && v.string.data && size_t(v.string.byte_length)<=limit,
          "文字列の型または長さが不正です");
    string_view s(v.string.data,v.string.byte_length);
    check(s.find('\0')==s.npos,"NULは使えません");
    return s;
}
static const Byte* bytes(string_view s){return reinterpret_cast<const Byte*>(s.data());}
struct Buffer : vector<Byte>{
    using vector<Byte>::vector;
    Buffer(Buffer&&)=default;
    Buffer(const Buffer&)=delete;
    ~Buffer(){if(!empty()) sodium_memzero(data(),size());}
};
struct WipedText {
    string value;
    ~WipedText(){sodium_memzero(value.data(),value.size());}
};
static Value hexOut(const Buffer& b){
    WipedText out{string(2*b.size(),0)};
    auto& s=out.value;
    sodium_bin2hex(s.data(),s.size()+1,b.data(),b.size());
    return textValue(s);
}
static Buffer decode(const Value& v,size_t low,size_t high){
    auto s=input(v,2*high);
    check(s.size()>=2*low && s.size()%2==0,"16進データの長さが不正です");
    Buffer b(s.size()/2);
    check(!sodium_hex2bin(b.data(),b.size(),s.data(),s.size(),nullptr,nullptr,nullptr),"16進形式が不正です");
    return b;
}
static Value randomHex(int,Args a){
    init();
    Buffer b(integer(a[0],1,65536));
    randombytes_buf(b.data(),b.size());
    return hexOut(b);
}
static Value key(int,Args){
    init();
    Buffer b(32);
    randombytes_buf(b.data(),b.size());
    return hexOut(b);
}
static Value digest(int,Args a){
    auto s=input(a[0]);
    Buffer b(crypto_hash_sha256_BYTES);
    crypto_hash_sha256(b.data(),bytes(s),s.size());
    return hexOut(b);
}
static Value hashPassword(int,Args a){
    auto p=input(a[0],4096);
    check(!p.empty(),"空のパスワードです");
    char out[crypto_pwhash_STRBYTES];
    check(!crypto_pwhash_str_alg(out,p.data(),p.size(),crypto_pwhash_OPSLIMIT_INTERACTIVE,
          crypto_pwhash_MEMLIMIT_INTERACTIVE,crypto_pwhash_ALG_ARGON2ID13),"パスワード処理失敗");
    return textValue(out);
}
static Value verifyPassword(int,Args a){
    auto p=input(a[0],4096);
    string h(input(a[1],crypto_pwhash_STRBYTES-1));
    // Bound verifier cost even for attacker-controlled PHC parameters.
    constexpr string_view prefix="$argon2id$v=19$m=65536,t=2,p=1$";
    check(!p.empty() && string_view(h).substr(0,prefix.size())==prefix &&
          crypto_pwhash_str_needs_rehash(h.c_str(),crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                         crypto_pwhash_MEMLIMIT_INTERACTIVE)==0,"未対応のパスワード形式です");
    return hajimu_bool(!crypto_pwhash_str_verify(h.c_str(),p.data(),p.size()));
}
constexpr size_t nonceSize=crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr size_t overhead=nonceSize+crypto_aead_xchacha20poly1305_ietf_ABYTES;
#ifdef _WIN32
#include "windows_keys.hpp"
#else
struct File {
    int fd;
    explicit File(int value):fd(value){}
    File(const File&)=delete;
    ~File(){if(fd>=0) ::close(fd);}
};
struct KeyPath {
    File dir;
    string name;
    explicit KeyPath(const filesystem::path& path):
        dir(open(path.parent_path().c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)),
        name(path.filename().string()){
        init();
        struct stat st{};
        check(dir.fd>=0 && !fstat(dir.fd,&st) && S_ISDIR(st.st_mode) &&
              st.st_uid==geteuid() && !(st.st_mode&0077),"所有者専用の鍵ディレクトリが必要です");
        check(!name.empty() && name!="." && name!="..","鍵ファイル名が不正です");
    }
};
constexpr string_view signingTag="HJP-Ed25519-v1:";
template<bool signing> static Value createKeyFile(int,Args a){
    KeyPath path(str(a[0]));
    // Keep all operations relative to the same checked directory descriptor.
    Byte id[16];
    char hex[33];
    randombytes_buf(id,sizeof id);
    string tmp=string(".hjp-")+sodium_bin2hex(hex,sizeof hex,id,sizeof id);
    int dir=path.dir.fd;
    File out(openat(dir,tmp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600));
    check(out.fd>=0,"鍵作成失敗");
    struct Cleanup {
        int dir;
        const string& name;
        ~Cleanup(){unlinkat(dir,name.c_str(),0);}
    } cleanup{dir,tmp};
    Buffer k(32);
    randombytes_buf(k.data(),k.size());
    if(signing)
        check(write(out.fd,signingTag.data(),signingTag.size())==ssize_t(signingTag.size()),"鍵形式の保存失敗");
    check(write(out.fd,k.data(),k.size())==ssize_t(k.size()) && !fsync(out.fd),"鍵の保存失敗");
    check(!linkat(dir,tmp.c_str(),dir,path.name.c_str(),0),"鍵ファイルを新規作成できません");
    return hajimu_bool(true);
}
static Buffer loadKey(const Value& v,bool signing=false){
    KeyPath path(str(v));
    File file(openat(path.dir.fd,path.name.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    struct stat st{};
    check(file.fd>=0 && !fstat(file.fd,&st) && S_ISREG(st.st_mode) && st.st_uid==geteuid() &&
          !(st.st_mode&0077) && st.st_nlink==1 &&
          st.st_size==off_t(32+(signing?signingTag.size():0)),"鍵の用途・形式または権限が不正です");
    if(signing){
        Buffer tag(signingTag.size());
        check(read(file.fd,tag.data(),tag.size())==ssize_t(tag.size()) &&
              !memcmp(tag.data(),signingTag.data(),tag.size()),"署名鍵の形式が不正です");
    }
    Buffer k(32);
    check(read(file.fd,k.data(),k.size())==32,"鍵の読込失敗");
    return k;
}
#endif
template<bool fromFile> static Value seal(int,Args a){
    auto k=fromFile?loadKey(a[0]):decode(a[0],32,32);
    auto m=input(a[1]), aad=input(a[2]);
    Buffer b(overhead+m.size());
    randombytes_buf(b.data(),nonceSize);
    check(!crypto_aead_xchacha20poly1305_ietf_encrypt(b.data()+nonceSize,nullptr,bytes(m),m.size(),
          bytes(aad),aad.size(),nullptr,b.data(),k.data()),"暗号化失敗");
    return hexOut(b);
}
template<bool fromFile> static Value unseal(int,Args a){
    auto k=fromFile?loadKey(a[0]):decode(a[0],32,32);
    auto b=decode(a[1],overhead,overhead+(16<<20));
    auto aad=input(a[2]);
    Buffer m(b.size()-overhead+1);
    check(!crypto_aead_xchacha20poly1305_ietf_decrypt(m.data(),nullptr,nullptr,b.data()+nonceSize,
          b.size()-nonceSize,bytes(aad),aad.size(),b.data(),k.data()),"認証失敗");
    WipedText plain{string(reinterpret_cast<char*>(m.data()),m.size()-1)};
    return textValue(plain.value);
}
template<bool fromFile> static Value publicKey(int,Args a){
    auto seed=fromFile?loadKey(a[0],true):decode(a[0],32,32);
    Buffer pk(32), sk(64);
    check(!crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data()),"鍵生成失敗");
    return hexOut(pk);
}
template<bool fromFile> static Value signMessage(int,Args a){
    auto seed=fromFile?loadKey(a[0],true):decode(a[0],32,32);
    auto m=input(a[1]);
    Buffer pk(32), sk(64), sig(64);
    check(!crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data()) &&
          !crypto_sign_detached(sig.data(),nullptr,bytes(m),m.size(),sk.data()),"署名失敗");
    return hexOut(sig);
}
static Value verify(int,Args a){
    auto pk=decode(a[0],32,32), sig=decode(a[2],64,64);
    auto m=input(a[1]);
    return hajimu_bool(!crypto_sign_verify_detached(sig.data(),bytes(m),m.size(),pk.data()));
}
}
PLUGIN("hajimu_crypto",
    API("乱数生成","random_hex",randomHex,1),
    API("鍵生成","generate_key",key,0),
    API("ハッシュ","sha256",digest,1),
    API("パスワード保護","password_hash",hashPassword,1),
    API("パスワード照合","password_verify",verifyPassword,2),
    API("暗号化","encrypt",seal<false>,3),
    API("復号","decrypt",unseal<false>,3),
    API("鍵ファイル作成","create_key_file",createKeyFile<false>,1),
    API("署名鍵ファイル作成","create_signing_key_file",createKeyFile<true>,1),
    API("保存鍵公開鍵","public_key_from_file",publicKey<true>,1),
    API("保存鍵署名","sign_with_key_file",signMessage<true>,2),
    API("保存鍵暗号化","encrypt_with_key_file",seal<true>,3),
    API("保存鍵復号","decrypt_with_key_file",unseal<true>,3),
    API("公開鍵","public_key",publicKey<false>,1),
    API("署名","sign",signMessage<false>,2),
    API("署名検証","verify",verify,3))
