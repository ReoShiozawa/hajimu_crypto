#pragma once
// 形式識別子、libsodium ヘッダー、固定長ブロックの順。最終ブロックのみ短縮可。
constexpr string_view streamMagic="HJPSS001";
constexpr size_t headerSize=crypto_secretstream_xchacha20poly1305_HEADERBYTES;
constexpr size_t tagSize=crypto_secretstream_xchacha20poly1305_ABYTES;
constexpr size_t keySize=crypto_secretstream_xchacha20poly1305_KEYBYTES;
constexpr uint64_t maxPlain=64ULL<<30;
constexpr uint64_t maxSealed=streamMagic.size()+headerSize+maxPlain+(maxPlain/blockSize)*tagSize;
struct StreamState {
    crypto_secretstream_xchacha20poly1305_state state{};
    ~StreamState(){sodium_memzero(&state,sizeof state);}
};
static string newDestination(const Value& v){
    auto path=fs::u8path(str(v));
    check(path.has_filename() && path.filename()!="." && path.filename()!="..","出力ファイル名が必要です");
#ifdef _WIN32
    path=fs::absolute(path);
    check(path.root_name().native().size()==2 && path.native().find(L':',2)==wstring::npos &&
          path.native().back()!=L'.' && path.native().back()!=L' ',"ローカルの出力パスが必要です");
#endif
    check(fs::symlink_status(path).type()==fs::file_type::not_found,"出力先は新規ファイルに限ります");
    return path.u8string();
}
template<bool fromFile> static Value encryptFile(int,Args a){
    auto key=fromFile?loadKey(a[0]):decode(a[0],keySize,keySize);
    auto aad=input(a[3],4096);
    FileInput in(a[1]);
    check(in.remaining()<=maxPlain,"平文は64 GiBまでです");
    Output out(newDestination(a[2]));
    StreamState stream;
    Byte header[headerSize];
    check(!crypto_secretstream_xchacha20poly1305_init_push(&stream.state,header,key.data()),
          "暗号化初期化失敗");
    out.append(streamMagic.data(),streamMagic.size());
    out.append(reinterpret_cast<const char*>(header),headerSize);
    Buffer plain(blockSize),sealed(blockSize+tagSize);
    // 空ファイルにも認証済みの終了タグを必ず書く。
    do{
        size_t n=size_t(min<uint64_t>(in.remaining(),blockSize));
        in.take(plain.data(),n);
        Byte tag=in.remaining()?crypto_secretstream_xchacha20poly1305_TAG_MESSAGE:
                                crypto_secretstream_xchacha20poly1305_TAG_FINAL;
        check(!crypto_secretstream_xchacha20poly1305_push(&stream.state,sealed.data(),nullptr,
              plain.data(),n,bytes(aad),aad.size(),tag),"ファイル暗号化失敗");
        out.append(reinterpret_cast<const char*>(sealed.data()),n+tagSize);
    }while(in.remaining());
    in.finish();
    return out.finish(false);
}
template<bool fromFile> static Value decryptFile(int,Args a){
    auto key=fromFile?loadKey(a[0]):decode(a[0],keySize,keySize);
    auto aad=input(a[3],4096);
    FileInput in(a[1]);
    check(in.remaining()>=streamMagic.size()+headerSize+tagSize && in.remaining()<=maxSealed,
          "暗号ファイル長が不正です");
    Byte magic[streamMagic.size()],header[headerSize];
    in.take(magic,sizeof magic);
    check(!memcmp(magic,streamMagic.data(),sizeof magic),"暗号ファイル形式が不正です");
    in.take(header,sizeof header);
    StreamState stream;
    check(!crypto_secretstream_xchacha20poly1305_init_pull(&stream.state,header,key.data()),
          "復号初期化失敗");
    Output out(newDestination(a[2]));
    Buffer sealed(blockSize+tagSize),plain(blockSize);
    bool first=true;
    do{
        size_t n=size_t(min<uint64_t>(in.remaining(),sealed.size()));
        check(n>tagSize || (first && n==tagSize),"暗号ブロック長が不正です");
        in.take(sealed.data(),n);
        Byte tag=0;
        check(!crypto_secretstream_xchacha20poly1305_pull(&stream.state,plain.data(),nullptr,&tag,
              sealed.data(),n,bytes(aad),aad.size()),"ファイル認証失敗");
        // 終了タグと物理的な末尾の両方が一致してから公開する。
        check(tag==(in.remaining()?crypto_secretstream_xchacha20poly1305_TAG_MESSAGE:
                                   crypto_secretstream_xchacha20poly1305_TAG_FINAL),
              "暗号ファイルの終了位置が不正です");
        out.append(reinterpret_cast<const char*>(plain.data()),n-tagSize);
        first=false;
    }while(in.remaining());
    in.finish();
    return out.finish(false);
}
