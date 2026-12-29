#pragma once
// Included inside plugin.cpp. DPAPI user scope, never machine scope or plaintext fallback.
struct NativeFile {
    HANDLE handle;
    explicit NativeFile(HANDLE value):handle(value){}
    NativeFile(const NativeFile&)=delete;
    ~NativeFile(){if(handle!=INVALID_HANDLE_VALUE) CloseHandle(handle);}
};
struct ProtectedData {
    DATA_BLOB blob{};
    ~ProtectedData(){
        if(blob.pbData){
            sodium_memzero(blob.pbData,blob.cbData);
            LocalFree(blob.pbData);
        }
    }
};
struct WindowsKeyPath {
    filesystem::path path;
    NativeFile parent;
    static filesystem::path checked(const Value& v){
        init();
        auto raw=filesystem::u8path(str(v));
        check(raw.has_parent_path() && raw.has_filename(),"鍵ディレクトリを指定してください");
        auto full=filesystem::absolute(raw).lexically_normal();
        full.make_preferred();
        auto name=full.filename().native();
        check(full.root_name().native().size()==2 && full.native().find(L':',2)==wstring::npos &&
              !name.empty() && name.back()!=L'.' && name.back()!=L' ' &&
              GetDriveTypeW(full.root_path().c_str())==DRIVE_FIXED,"ローカル鍵パスが必要です");
        return full;
    }
    explicit WindowsKeyPath(const Value& v):path(checked(v)),
        parent(CreateFileW(path.parent_path().c_str(),FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)){
        BY_HANDLE_FILE_INFORMATION info{};
        check(GetFileInformationByHandle(parent.handle,&info) &&
              (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) &&
              !(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT),"鍵ディレクトリ不正");
    }
};
static BY_HANDLE_FILE_INFORMATION keyInfo(HANDLE h){
    BY_HANDLE_FILE_INFORMATION info{};
    check(GetFileType(h)==FILE_TYPE_DISK && GetFileInformationByHandle(h,&info) &&
          !(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) &&
          info.nNumberOfLinks==1 && !info.nFileSizeHigh && info.nFileSizeLow<=16384,"鍵ファイル不正");
    return info;
}
static DATA_BLOB purpose(bool signing){
    static BYTE signLabel[]="hajimu_crypto:Ed25519:v1";
    static BYTE boxLabel[]="hajimu_crypto:XChaCha20:v1";
    return signing ? DATA_BLOB{sizeof signLabel,signLabel} : DATA_BLOB{sizeof boxLabel,boxLabel};
}
template<bool signing> static Value createKeyFile(int,Args a){
    WindowsKeyPath path(a[0]);
    Buffer key(32);
    randombytes_buf(key.data(),key.size());
    DATA_BLOB plain{32,key.data()}, label=purpose(signing);
    ProtectedData wrapped;
    check(CryptProtectData(&plain,nullptr,&label,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,
                           &wrapped.blob),"DPAPI鍵保護失敗");
    NativeFile out(CreateFileW(path.path.c_str(),GENERIC_WRITE|GENERIC_READ|DELETE,0,nullptr,
                               CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    check(out.handle!=INVALID_HANDLE_VALUE,"鍵ファイルを新規作成できません");
    keyInfo(out.handle);
    DWORD count=0;
    if(!WriteFile(out.handle,wrapped.blob.pbData,wrapped.blob.cbData,&count,nullptr) ||
       count!=wrapped.blob.cbData || !FlushFileBuffers(out.handle)){
        FILE_DISPOSITION_INFO remove{TRUE};
        SetFileInformationByHandle(out.handle,FileDispositionInfo,&remove,sizeof remove);
        throw runtime_error("鍵の保存失敗");
    }
    return hajimu_bool(true);
}
static Buffer loadKey(const Value& v,bool signing=false){
    WindowsKeyPath path(v);
    NativeFile in(CreateFileW(path.path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                              OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    auto size=keyInfo(in.handle).nFileSizeLow;
    check(size>32,"DPAPI鍵ファイルが必要です");
    Buffer data(size);
    DWORD count=0;
    check(ReadFile(in.handle,data.data(),size,&count,nullptr) && count==size,"鍵の読込失敗");
    DATA_BLOB wrapped{size,data.data()}, label=purpose(signing);
    ProtectedData plain;
    check(CryptUnprotectData(&wrapped,nullptr,&label,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,
                             &plain.blob) && plain.blob.cbData==32,"DPAPI鍵の用途またはユーザーが不正です");
    return Buffer(plain.blob.pbData,plain.blob.pbData+32);
}
