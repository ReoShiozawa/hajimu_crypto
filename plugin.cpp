#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "common.hpp"
#include <sodium.h>
#include <string_view>
#include <filesystem>
#include <ctime>
#ifdef _WIN32
#include <wincrypt.h>
#include <dpapi.h>
#else
#include <cerrno>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif
#include "output.hpp"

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
// はじむの配列は各要素が Value なので、文字列とは別に上限を設ける。
constexpr size_t maxBytes=1<<20;
static string_view byteInput(const Value& v,Buffer& buf){
    init();
    int n=len(v);
    check(size_t(n)<=maxBytes,"バイト列は1 MiBまでです");
    if(!n) return "";
    buf.resize(n);
    for(int i=0;i<n;i++) buf[i]=Byte(integer(v.array.elements[i],0,255));
    return {reinterpret_cast<const char*>(buf.data()),buf.size()};
}
static Value byteOutput(const Byte* data,size_t size){
    auto out=hajimu_array();
    try{
        for(size_t i=0;i<size;i++) hajimu_array_push(&out,hajimu_number(data[i]));
    }catch(...){
        sodium_memzero(out.array.elements,size_t(out.array.length)*sizeof(Value));
        hostFree(out.array.elements);
        throw;
    }
    return out;
}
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
// random_hex(32) が返す表記を、そのままトークンの公開仕様にする。
static Value verifyToken(int, Args a) {
    init();
    constexpr size_t tokenChars = 64;
    for (int i = 0; i < 2; ++i) {
        if (a[i].type != VALUE_STRING || a[i].string.data == nullptr ||
            a[i].string.byte_length != tokenChars) return hajimu_bool(false);
    }
    // 入力した人が知っている候補だけを検査する。長さは確認済みで、途中の NUL も拒否。
    string_view supplied(a[1].string.data, tokenChars);
    if (supplied.find_first_not_of("0123456789abcdef") != string_view::npos)
        return hajimu_bool(false);
    // 正規形の候補と一致すれば保存値も正規形。秘密の保存値は直接走査・複製しない。
    return hajimu_bool(sodium_memcmp(a[0].string.data, supplied.data(), tokenChars) == 0);
}
static Value key(int,Args){
    init();
    Buffer b(32);
    randombytes_buf(b.data(),b.size());
    return hexOut(b);
}
template<bool binary> static Value digest(int,Args a){
    Buffer data;
    auto s=binary?byteInput(a[0],data):input(a[0]);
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
static string_view additionalData(const Value& v,Buffer& buf,bool binary){
    if(!binary) return input(v);
    return v.type==VALUE_STRING?input(v,maxBytes):byteInput(v,buf);
}
template<bool fromFile,bool binary=false> static Value seal(int,Args a){
    auto k=fromFile?loadKey(a[0]):decode(a[0],32,32);
    Buffer data,context;
    auto m=binary?byteInput(a[1],data):input(a[1]);
    auto aad=additionalData(a[2],context,binary);
    Buffer b(overhead+m.size());
    randombytes_buf(b.data(),nonceSize);
    check(!crypto_aead_xchacha20poly1305_ietf_encrypt(b.data()+nonceSize,nullptr,bytes(m),m.size(),
          bytes(aad),aad.size(),nullptr,b.data(),k.data()),"暗号化失敗");
    return hexOut(b);
}
template<bool fromFile,bool binary=false> static Value unseal(int,Args a){
    auto k=fromFile?loadKey(a[0]):decode(a[0],32,32);
    auto b=decode(a[1],overhead,overhead+(binary?maxBytes:16<<20));
    Buffer context;
    auto aad=additionalData(a[2],context,binary);
    Buffer m(b.size()-overhead+1);
    check(!crypto_aead_xchacha20poly1305_ietf_decrypt(m.data(),nullptr,nullptr,b.data()+nonceSize,
          b.size()-nonceSize,bytes(aad),aad.size(),b.data(),k.data()),"認証失敗");
    if(binary) return byteOutput(m.data(),m.size()-1);
    WipedText plain{string(reinterpret_cast<char*>(m.data()),m.size()-1)};
    return textValue(plain.value);
}
template<bool fromFile> static Value publicKey(int,Args a){
    auto seed=fromFile?loadKey(a[0],true):decode(a[0],32,32);
    Buffer pk(32), sk(64);
    check(!crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data()),"鍵生成失敗");
    return hexOut(pk);
}
template<bool fromFile,bool binary=false> static Value signMessage(int,Args a){
    auto seed=fromFile?loadKey(a[0],true):decode(a[0],32,32);
    Buffer data;
    auto m=binary?byteInput(a[1],data):input(a[1]);
    Buffer pk(32), sk(64), sig(64);
    check(!crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data()) &&
          !crypto_sign_detached(sig.data(),nullptr,bytes(m),m.size(),sk.data()),"署名失敗");
    return hexOut(sig);
}
template<bool binary> static Value verify(int,Args a){
    auto pk=decode(a[0],32,32), sig=decode(a[2],64,64);
    Buffer data;
    auto m=binary?byteInput(a[1],data):input(a[1]);
    return hajimu_bool(!crypto_sign_verify_detached(sig.data(),bytes(m),m.size(),pk.data()));
}
// 用途が異なる値を同じ指紋・署名として取り扱わないための固定ドメイン。
static string purpose(const Value& value){
    auto p=input(value,128);
    check(!p.empty() && p.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")==p.npos,
          "用途は1〜128文字の英数字または._-です");
    return string(p);
}
static string fingerprintPrefix(const Value& value){
    return "hajimu-fingerprint-v1\n"+purpose(value)+"\n";
}
static uint64_t unixTime(const Value& value){
    double n=num(value);
    check(n>=0 && n<=253402300799.0 && floor(n)==n,"UTC秒が不正です");
    return uint64_t(n);
}
static string signedFingerprint(Args fields){
    auto scope=purpose(fields[0]);auto digest=input(fields[1],64);
    check(digest.size()==64 && digest.find_first_not_of("0123456789abcdef")==digest.npos,
          "指紋は小文字16進64文字です");
    auto begin=unixTime(fields[2]),end=unixTime(fields[3]);
    check(begin<end,"期限の順序が不正です");
    return "hajimu-signed-fingerprint-v1\n"+scope+"\n"+string(digest)+"\n"+
           to_string(begin)+"\n"+to_string(end)+"\n";
}
static Value signFingerprint(int,Args a){
    auto seed=loadKey(a[0],true);
    auto message=signedFingerprint(a+1);
    Buffer pk(32),sk(64),sig(64);
    check(!crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data()) &&
          !crypto_sign_detached(sig.data(),nullptr,bytes(message),message.size(),sk.data()),"署名失敗");
    return hexOut(sig);
}
static Value verifyFingerprint(int,Args a){
    auto pk=decode(a[0],32,32),sig=decode(a[5],64,64);
    auto message=signedFingerprint(a+1);
    auto now=std::time(nullptr);
    if(now<0 || uint64_t(now)<unixTime(a[3]) || uint64_t(now)>=unixTime(a[4])) return hajimu_bool(false);
    return hajimu_bool(!crypto_sign_verify_detached(sig.data(),bytes(message),message.size(),pk.data()));
}

// 事前に固定された現行鍵から新鍵への移行を、標準Ed25519の分離署名2本で確認。
// 鍵の保存先や信頼状態を変更しない。世代の永続化と失効判断は呼出側の責務。
static string canonicalPublic(const Value& v){
    auto s=input(v,64);
    check(s.size()==64&&s.find_first_not_of("0123456789abcdef")==s.npos,
        "公開鍵は小文字16進64文字です");
    return string(s);
}
static string rotationMessage(Args a){
    auto scope=purpose(a[0]);auto old=canonicalPublic(a[2]),next=canonicalPublic(a[3]);
    int current=integer(a[1],0,2147483646);
    auto begin=unixTime(a[4]),end=unixTime(a[5]);
    check(old!=next&&begin<end&&end-begin<=31u*86400u,"鍵または移行期限が不正です");
    return "hajimu-artifact-key-rotation-v1\n"+scope+"\n"+to_string(current)+"\n"+
        to_string(current+1)+"\n"+old+"\n"+next+"\n"+to_string(begin)+"\n"+to_string(end)+"\n";
}
static Value signRotation(int,Args a){
    auto message=rotationMessage(a+1);
    auto seed=loadKey(a[0],true);
    Buffer pub(32),secret(64),sig(64);
    check(!crypto_sign_seed_keypair(pub.data(),secret.data(),seed.data()),"鍵生成失敗");
    auto old=decode(a[3],32,32),next=decode(a[4],32,32);
    check(sodium_memcmp(pub.data(),old.data(),32)==0||sodium_memcmp(pub.data(),next.data(),32)==0,
        "移行の公開鍵に対応する署名鍵が必要です");
    check(!crypto_sign_detached(sig.data(),nullptr,bytes(message),message.size(),secret.data()),"署名失敗");
    return hexOut(sig);
}
static Value verifyRotation(int,Args a){
    auto message=rotationMessage(a);
    auto old=decode(a[2],32,32),next=decode(a[3],32,32);
    auto oldSig=decode(a[6],64,64),nextSig=decode(a[7],64,64);
    auto now=std::time(nullptr);
    if(now<0||uint64_t(now)<unixTime(a[4])||uint64_t(now)>=unixTime(a[5]))return hajimu_bool(false);
    int v1=crypto_sign_verify_detached(oldSig.data(),bytes(message),message.size(),old.data());
    int v2=crypto_sign_verify_detached(nextSig.data(),bytes(message),message.size(),next.data());
    return hajimu_bool(v1==0&&v2==0);
}
class FileInput {
#ifdef _WIN32
    NativeFile file{INVALID_HANDLE_VALUE};
#else
    File file{-1};
#endif
    uint64_t left;
    size_t readSome(Byte* dest,size_t size){
#ifdef _WIN32
        DWORD count=0;
        check(ReadFile(file.handle,dest,DWORD(size),&count,nullptr),"ファイル読込失敗");
#else
        ssize_t count;
        do{count=::read(file.fd,dest,size);}while(count<0 && errno==EINTR);
        check(count>=0,"ファイル読込失敗");
#endif
        return size_t(count);
    }
public:
    explicit FileInput(const Value& path){
        auto name=str(path);
        check(!name.empty(),"ファイル名が必要です");
#ifdef _WIN32
        auto full=filesystem::absolute(filesystem::u8path(name));
        check(full.root_name().native().size()==2 && full.native().find(L':',2)==wstring::npos,
              "ローカルファイルを指定してください");
        file.handle=CreateFileW(full.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr);
        BY_HANDLE_FILE_INFORMATION info{};
        check(GetFileType(file.handle)==FILE_TYPE_DISK && GetFileInformationByHandle(file.handle,&info) &&
              !(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)),
              "通常ファイルを開けません");
        left=(uint64_t(info.nFileSizeHigh)<<32)|info.nFileSizeLow;
#else
        file.fd=open(name.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        struct stat info{};
        check(file.fd>=0 && !fstat(file.fd,&info) && S_ISREG(info.st_mode) && info.st_size>=0,
              "通常ファイルを開けません");
        left=uint64_t(info.st_size);
#endif
    }
    uint64_t remaining()const{return left;}
    // 短い読み取りを補い、暗号ブロックの境界を保つ。
    void take(Byte* dest,size_t size){
        check(size<=left,"ファイル長が不足しています");
        while(size){
            auto count=readSome(dest,size);
            check(count!=0,"読込中にファイルが短くなりました");
            dest+=count;
            size-=count;
            left-=count;
        }
    }
    void finish(){
        Byte extra;
        check(!left && !readSome(&extra,1),"読込中にファイル長が変化しました");
    }
};
constexpr size_t blockSize=64*1024;
template<class Update> static void streamFile(const Value& path,Update update){
    FileInput file(path);
    Buffer block(blockSize);
    while(file.remaining()){
        auto count=size_t(min<uint64_t>(file.remaining(),block.size()));
        file.take(block.data(),count);
        check(!update(block.data(),count),"ファイル処理失敗");
    }
    file.finish();
}
#include "secretstream.hpp"
template<bool compare> static Value digestFile(int,Args a){
    init();
    constexpr size_t size=crypto_hash_sha256_BYTES;
    auto expected=compare?decode(a[1],size,size):Buffer{};
    crypto_hash_sha256_state state;
    check(!crypto_hash_sha256_init(&state),"ハッシュ初期化失敗");
    streamFile(a[0],[&](const Byte* p,size_t n){return crypto_hash_sha256_update(&state,p,n);});
    Buffer digest(size);
    check(!crypto_hash_sha256_final(&state,digest.data()),"ハッシュ計算失敗");
    if(compare) return hajimu_bool(!sodium_memcmp(expected.data(),digest.data(),size));
    return hexOut(digest);
}
template<bool binary> static Value fingerprint(int,Args a){
    auto prefix=fingerprintPrefix(a[0]);
    Buffer data;
    auto message=binary?byteInput(a[1],data):input(a[1]);
    crypto_hash_sha256_state state;
    Buffer digest(crypto_hash_sha256_BYTES);
    check(!crypto_hash_sha256_init(&state)&&
          !crypto_hash_sha256_update(&state,bytes(prefix),prefix.size())&&
          !crypto_hash_sha256_update(&state,bytes(message),message.size())&&
          !crypto_hash_sha256_final(&state,digest.data()),"指紋計算失敗");
    return hexOut(digest);
}
static Value fingerprintFile(int,Args a){
    auto prefix=fingerprintPrefix(a[0]);
    crypto_hash_sha256_state state;
    Buffer digest(crypto_hash_sha256_BYTES);
    check(!crypto_hash_sha256_init(&state)&&
          !crypto_hash_sha256_update(&state,bytes(prefix),prefix.size()),"指紋初期化失敗");
    streamFile(a[1],[&](const Byte* p,size_t n){return crypto_hash_sha256_update(&state,p,n);});
    check(!crypto_hash_sha256_final(&state,digest.data()),"指紋計算失敗");
    return hexOut(digest);
}
static void prehash(crypto_sign_ed25519ph_state& state,const Value& path){
    // ファイル専用の Ed25519ph。文字列署名の Ed25519 とは別形式。
    check(!crypto_sign_ed25519ph_init(&state),"署名初期化失敗");
    streamFile(path,[&](const Byte* p,size_t n){return crypto_sign_ed25519ph_update(&state,p,n);});
}
template<bool fromFile> static Value signFile(int,Args a){
    auto seed=fromFile?loadKey(a[0],true):decode(a[0],crypto_sign_SEEDBYTES,crypto_sign_SEEDBYTES);
    crypto_sign_ed25519ph_state state;
    prehash(state,a[1]);
    Buffer pk(crypto_sign_PUBLICKEYBYTES), sk(crypto_sign_SECRETKEYBYTES), sig(crypto_sign_BYTES);
    check(!crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data()) &&
          !crypto_sign_ed25519ph_final_create(&state,sig.data(),nullptr,sk.data()),"ファイル署名失敗");
    return hexOut(sig);
}
static Value verifyFile(int,Args a){
    auto pk=decode(a[0],crypto_sign_PUBLICKEYBYTES,crypto_sign_PUBLICKEYBYTES);
    auto sig=decode(a[2],crypto_sign_BYTES,crypto_sign_BYTES);
    crypto_sign_ed25519ph_state state;
    prehash(state,a[1]);
    return hajimu_bool(!crypto_sign_ed25519ph_final_verify(&state,sig.data(),pk.data()));
}
}
PLUGIN("hajimu_crypto",
    API("乱数生成","random_hex",randomHex,1),
    API("トークン照合","verify_token",verifyToken,2),
    API("用途付き指紋","fingerprint",fingerprint<false>,2),
    API("用途付きバイト列指紋","fingerprint_bytes",fingerprint<true>,2),
    API("用途付きファイル指紋","fingerprint_file",fingerprintFile,2),
    API("期限付き保存鍵指紋署名","sign_fingerprint",signFingerprint,5),
    API("期限付き指紋署名検証","verify_fingerprint",verifyFingerprint,6),
    API("保存鍵移行署名","sign_key_rotation",signRotation,7),
    API("鍵移行二重検証","verify_key_rotation",verifyRotation,8),
    API("鍵生成","generate_key",key,0),
    API("ハッシュ","sha256",digest<false>,1),
    API("ファイルハッシュ","sha256_file",digestFile<false>,1),
    API("ファイルハッシュ照合","verify_file_sha256",digestFile<true>,2),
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
    API("ファイル暗号化","encrypt_file",encryptFile<false>,4),
    API("ファイル復号","decrypt_file",decryptFile<false>,4),
    API("保存鍵ファイル暗号化","encrypt_file_with_key_file",encryptFile<true>,4),
    API("保存鍵ファイル復号","decrypt_file_with_key_file",decryptFile<true>,4),
    API("公開鍵","public_key",publicKey<false>,1),
    API("署名","sign",signMessage<false>,2),
    API("ファイル署名","sign_file",signFile<false>,2),
    API("保存鍵ファイル署名","sign_file_with_key_file",signFile<true>,2),
    API("ファイル署名検証","verify_file",verifyFile,3),
    API("署名検証","verify",verify<false>,3),
    API("バイト列暗号化","encrypt_bytes",(seal<false,true>),3),
    API("バイト列復号","decrypt_bytes",(unseal<false,true>),3),
    API("バイト列ハッシュ","sha256_bytes",digest<true>,1),
    API("バイト列署名","sign_bytes",(signMessage<false,true>),2),
    API("保存鍵バイト列署名","sign_bytes_with_key_file",(signMessage<true,true>),2),
    API("バイト列署名検証","verify_bytes",verify<true>,3))
