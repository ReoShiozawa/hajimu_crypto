# hajimu_crypto

## 公式パッケージの導入

v0.1.1 の対象は macOS arm64、Linux x64（Ubuntu 24.04）、Windows x64（MSYS2 UCRT64）です。はじむ v1.6.0 を使用します。
新しいプロジェクトでは最初に `nihongo pkg init` を実行します。

```sh
brew install libsodium
nihongo pkg add hajimu_crypto
```

はじむからは `取り込む "hajimu_crypto" として P` で使用できます。
以下のビルド手順はソースから開発する場合のものです。

## ソースビルドと試験

はじむ v1.6.0 用の C++17 プラグイン。暗号処理には libsodium を使用。

- macOS：Xcode Command Line Tools、Homebrew の libsodium。
- Ubuntu 24.04 x64：build-essential、libsodium-dev、試験用の python3。
- Windows x64：MSYS2 UCRT64 の make、mingw-w64-ucrt-x86_64-gcc、
  mingw-w64-ucrt-x86_64-libsodium、試験用の mingw-w64-ucrt-x86_64-python。
  鍵保護にはOS標準の Crypt32 を使用。実行時も UCRT64 の bin を PATH に含める。

パッケージ直下で実行する。Windows 試験にはネイティブ python3 と NTFS のローカル作業領域を使う。

```sh
make
../../../jp/nihongo examples/quickstart.jp
make test HAJIMU=../../../jp/nihongo
# Windows UCRT64
make test HAJIMU=C:/path/to/hajimu.exe
```

Homebrew 以外では make に SODIUM=/path/to/prefix を指定可能。
実行には .hjp と libsodium が必要。Python 3 は回帰試験のみ。

```text
取り込む "./hajimu_crypto.hjp" として C
var key = C["鍵生成"]()
var box = C["encrypt"](key, "秘密", "user:123")
表示(C["復号"](key, box, "user:123"))
```

## 鍵を表示しない例

信頼できる作業ディレクトリで実行。最初の2行は初回のみ。どちらのスクリプトも
成功時の表示は「真」のみで、鍵ははじむの文字列・引数・標準出力に渡さない。

```sh
mkdir -m 700 private
../../../jp/nihongo examples/init_key.jp
../../../jp/nihongo examples/keyfile.jp
```

- 鍵ファイル作成 / create_key_file(path)：32バイトの乱数を新規保存。既存ファイルは上書きしない。
- 保存鍵暗号化 / encrypt_with_key_file(path, text, aad)：下記 encrypt と同じ暗号文形式。
- 保存鍵復号 / decrypt_with_key_file(path, box, aad)：認証済み本文を返す。失敗は null。

macOS・Linux では鍵の直上は自分が所有する専用ディレクトリ（0700）、鍵は自分だけが読める通常ファイル
（0600）。リンクは使わない。上位パスも第三者が書き換えられない場所を選び、ACL・共有設定を確認する。
例はテストデータのみ。実運用ではリポジトリ・同期対象外の固定絶対パスを使い、鍵と暗号文を
分離し、バックアップも保護する。macOS・Linux の鍵ファイルは暗号化されない。

Windows では上記 mkdir の代わりに、自分のみアクセス可能なローカル専用フォルダを
NTFS 権限で用意する。親と上位パスを第三者が変更できないことを確認する（ACL は自動設定しない）。
暗号鍵・署名鍵を別用途として Windows DPAPI のユーザー単位で保護する。
別ユーザー・別PC・別OSへの鍵ファイルのコピーは移行手段にならない。
プロファイルを失う前に復旧手順を確認する。どのOSでも同じユーザーの他プロセスからの保護は保証しない。

## 保存鍵で署名する

暗号用の records.key とは別に、一度だけ C["署名鍵ファイル作成"]("./private/signing.key")
を実行し、真を確認する。秘密シードをはじむに渡さずに署名できる。

```text
取り込む "./hajimu_crypto.hjp" として C
var signer = "./private/signing.key"
var pub = C["保存鍵公開鍵"](signer)
var sig = C["保存鍵署名"](signer, "契約書:123")
表示(C["署名検証"](pub, "契約書:123", sig))
```

- 署名鍵ファイル作成 / create_signing_key_file(path)：用途識別子と32バイトのEd25519シードを新規保存。上書き不可。
- 保存鍵公開鍵 / public_key_from_file(path)：公開鍵を16進文字列で返す。
- 保存鍵署名 / sign_with_key_file(path, text)：既存の verify と互換の分離署名を返す。

各段階で null なら中止する。公開鍵は配布前に信頼できる場所に固定し、
検証側は署名に添付された未知の公開鍵を信用しない。用途識別子は取り違え防止用で、
ファイル自体の改変検知や暗号化ではない。既存の暗号鍵ファイルは変更不要。
macOS・Linux は親ディレクトリを開いて所有者・権限を検査し、同じ記述子から鍵を作成・読み込みする。
Windows は直上ディレクトリとファイルの再解析ポイント、複数ハードリンクを拒否する。

## API

日英は同じ関数。文字列は NUL なしのテキスト。バイナリの鍵・署名・暗号文は
16進文字列（出力は小文字）。本文・追加認証データは各16 MiB以下。

| 日本語 | English（引数順） | 戻り値 |
|---|---|---|
| 乱数生成 | random_hex(n) | 1〜65536 バイトの乱数を16進化 |
| 鍵生成 | generate_key() | 32 バイトの秘密乱数 |
| ハッシュ | sha256(text) | SHA-256 の16進値。パスワード保存には使わない |
| パスワード保護 | password_hash(password) | ランダムなソルトを含む Argon2id PHC 文字列 |
| パスワード照合 | password_verify(password, phc) | 一致時のみ真 |
| 暗号化 | encrypt(key, text, aad) | XChaCha20-Poly1305-IETF の nonce 24 バイト、暗号文、タグ16バイトの連結を16進化 |
| 復号 | decrypt(key, box, aad) | 認証済み本文。改ざん・鍵違い・aad 違いは null |
| 公開鍵 | public_key(seed) | Ed25519 公開鍵32バイトを16進化 |
| 署名 | sign(seed, text) | Ed25519 分離署名64バイトを16進化 |
| 署名検証 | verify(publicKey, text, signature) | 有効なら真、不一致は偽 |

パスワードは1〜4096バイト。照合対象は本パッケージの設定
（Argon2id v19、64 MiB、t=2、p=1）に限定。ログインの試行回数・同時実行数はアプリで制限する。
暗号用 key と署名用 seed は別々に鍵生成し、秘密として保管する。
nonce は暗号化ごとに内部生成。aad は保存先の識別子などを指定し、不要なら空文字列。
署名は文字列のバイト列そのものが対象。公開鍵は信頼できる経路で取得する。

処理エラー・形式違いは null。直後に C["エラー"]() / last_error() または
エラー情報 / error_info を読む。照合・検証の成功判定は真に限定する。
秘密鍵用の作業バッファは消去するが、はじむ側の文字列やコピーの消去は保証しない。
秘密値はログやソースに残さない。

試験は実際の .hjp をロードし、RFC 8032 の署名例、SHA-256、誤パスワード、
長さ境界、改ざん、空本文、日本語などを確認する。
