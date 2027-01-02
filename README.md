# hajimu_crypto

## v0.2.0 の新機能

[バイト列の暗号化・復号、ハッシュ、署名・検証](examples/workflow.jp) を追加しました。
ファイルを分割して暗号化・復号し、SHA-256の照合やEd25519phの署名・検証も行えます。

新機能はこのディレクトリで `make` を実行し、`取り込む "./hajimu_crypto.hjp" として P` で試せます。

## 公式パッケージの導入

v0.2.0 の対象は macOS arm64、Linux x64（Ubuntu 24.04）、Windows x64（MSYS2 UCRT64）です。はじむ v1.6.0 を使用します。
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

## ファイルの照合と分離署名

画像や配布物などを、改行変換せずに64 KiBずつ読み込む。空ファイル、NULを含む
バイナリ、16 MiBを超えるファイルも扱える。ファイルへの書き込みは行わない。

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| ファイルハッシュ | sha256_file(path) | SHA-256 の小文字16進64文字 |
| ファイルハッシュ照合 | verify_file_sha256(path, expectedHex) | SHA-256 が一致すれば真 |
| 保存鍵ファイル署名 | sign_file_with_key_file(keyPath, path) | 保存済み署名鍵による分離署名（小文字16進128文字） |
| ファイル署名 | sign_file(seed, path) | 同じ形式の分離署名。seed は32バイトの16進表現 |
| ファイル署名検証 | verify_file(publicKey, path, signature) | 公開鍵で検証できれば真 |

上記の署名鍵を一度作成した後、パッケージ直下で実行する例（`examples/file_sign.jp`）。
照合と署名検証が成功すると「真」が2行表示される。配布時は
`file` を配布ファイルのパスに替え、`sum` と `sig` をファイルとは別に渡す。

```text
取り込む "./hajimu_crypto.hjp" として C
var file = "./examples/quickstart.jp"
var signer = "./private/signing.key"
var sum = C["ファイルハッシュ"](file)
var sig = C["保存鍵ファイル署名"](signer, file)
var pub = C["保存鍵公開鍵"](signer)
表示(C["ファイルハッシュ照合"](file, sum))
表示(C["ファイル署名検証"](pub, file, sig))
```

検証側は秘密鍵不要。事前に固定した公開鍵を `pub` に使い、照合・検証は真のときだけ成功とする。
不一致は偽、鍵・署名・ハッシュの形式違いや読込失敗は null。ハッシュ単独では配布元を確認できない。
[libsodium の分割署名](https://doc.libsodium.org/public-key_cryptography/public-key_signatures)（Ed25519ph）
を使うため、同じ鍵でも文字列用の `sign` / `verify` とは互換性がない。署名対象は内容のみで、
ファイル名や時刻は含まない。

信頼できるディレクトリの通常ファイルを指定する。対象自体のシンボリックリンクや
Windows の再解析ポイントは拒否する。Windows はドライブ上のパスを使う。
各呼び出しで読み直すため、処理中や検証から利用までの間に対象を変更・差し替えできない場所で扱う。

## ファイルの暗号化と復号

ローカルビルドと libsodium 1.0.14 以上を使用する。ストリームは
`crypto_secretstream_xchacha20poly1305` で処理する。既存の暗号用鍵を使えるが、
署名用の鍵ファイルや、文字列の `encrypt` / `decrypt` で作った暗号文は使えない。

| 日本語 | English（引数順） |
|---|---|
| 保存鍵ファイル暗号化 | encrypt_file_with_key_file(keyPath, source, destination, aad) |
| 保存鍵ファイル復号 | decrypt_file_with_key_file(keyPath, source, destination, aad) |
| ファイル暗号化 | encrypt_file(key, source, destination, aad) |
| ファイル復号 | decrypt_file(key, source, destination, aad) |

成功時は真、失敗時は null。鍵を文字列で渡す場合は `鍵生成` の出力（32バイトの16進表現）を使う。
保存鍵なら秘密をはじむに渡す必要はない。以下は [examples/advanced.jp](examples/advanced.jp) の抜粋。
各行の結果が真でないときは処理を中止し、直後に `C["エラー"]()` を確認する。

```text
取り込む "./hajimu_crypto.hjp" として C
var keyPath = "./private/records.key"
var context = "backup:quickstart:1"
表示(C["保存鍵ファイル暗号化"](keyPath, "./examples/quickstart.jp", "./private/backup.hss", context))
表示(C["保存鍵ファイル復号"](keyPath, "./private/backup.hss", "./private/restored.jp", context))
```

上の「鍵を表示しない例」で専用ディレクトリと `records.key` を用意した後、
パッケージ直下で `../../../jp/nihongo examples/advanced.jp` を実行する。
暗号化、復号、原本と復元先の SHA-256 照合に成功すれば「真」が3行表示される。
再実行時は別の出力名を指定する。試験では一時ディレクトリ内に鍵と入出力を用意する。

- 原本は通常ファイル（空から64 GiBまで）。バイナリのまま64 KiBずつ処理する。
  aad は最大4096バイトの追加認証データ。不要なら空文字列。ファイルには保存しないため、
  暗号化時と同じ文字列を別途管理する。例ではバックアップの識別子を使っている。
- 形式は ASCII の `HJPSS001`、24バイトのヘッダー、認証付きブロックの順。
  各ブロックの追加分は17バイトで、最後だけ短くできる。空でも終了タグ付きブロックが1個ある。
  鍵・aad 違い、内容や順序の変更、途中の欠落、末尾の追記は復号失敗となる。
- 出力先は新規ファイル限定。入力と同じパス、既存ファイル、既存リンクは上書きしない。
  同じディレクトリの一時ファイルに書き、末尾の確認・同期後にだけ公開する。
  macOS・Linux ではハードリンクをサポートするファイルシステムが必要。
- 復号時の一時ファイルには平文が含まれる。第三者が読み書きできない専用ディレクトリを使う。
  通常のエラーでは一時ファイルを削除するが、強制終了・停電後の残存や媒体上の消去は保証しない。
  処理中に入力や上位ディレクトリを変更しない。原本の自動削除や旧版への差し戻し検知は行わない。

## バイト列を暗号化・署名する

ローカルビルドで利用できる。バイト列は **0〜255 の整数の通常配列**。
空配列、途中の 0、UTF-8 として不正なバイトも変換せずに扱う。本文は最大 1 MiB。
追加認証データ aad は同じ形式の配列または NUL を含まない文字列で、最大 1 MiB。
鍵・暗号文・署名・ハッシュの入出力は従来と同じ16進文字列。

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| バイト列暗号化 | encrypt_bytes(key, bytes, aad) | XChaCha20-Poly1305-IETF の nonce 付き暗号文 |
| バイト列復号 | decrypt_bytes(key, box, aad) | 認証済みの整数配列 |
| バイト列ハッシュ | sha256_bytes(bytes) | SHA-256 の小文字16進64文字 |
| バイト列署名 | sign_bytes(seed, bytes) | Ed25519 分離署名 |
| 保存鍵バイト列署名 | sign_bytes_with_key_file(keyPath, bytes) | 署名鍵ファイルを使った同形式の署名 |
| バイト列署名検証 | verify_bytes(publicKey, bytes, signature) | 一致なら真、不一致なら偽 |

[examples/workflow.jp](examples/workflow.jp) は鍵を別々に生成し、署名・暗号化・復号を経て
復元した内容の署名とハッシュを確認する。パッケージ直下で `../../../jp/nihongo examples/workflow.jp`
を実行すると、署名の一致、ハッシュの一致、末尾を変えた場合の不一致の順に「真」「真」「偽」となる。

```text
取り込む "./hajimu_crypto.hjp" として C
var packet = [0, 255, 128, 13, 10, 0]
var key = C["鍵生成"]()
var box = C["バイト列暗号化"](key, packet, [1, 0, 2])
var restored = C["バイト列復号"](key, box, [1, 0, 2])
```

暗号文の形式は `encrypt` と共通。例えば文字列の「あ」とその UTF-8 バイト列
`[227, 129, 130]` は同じ署名鍵で同じ署名になる。バイト列署名はファイル用 Ed25519ph とは別形式。
復号時の鍵・aad 違い、改変、範囲外の数、真偽値や文字列の混入、形式不正は null。
署名検証結果は真のときだけ採用する。はじむの配列は1要素あたりのメモリ消費が大きく、
返した平文配列の消去は保証できない。大きなデータにはファイル API を使う。

## API

日英は同じ関数。文字列は NUL なしのテキスト。バイナリの鍵・署名・暗号文は
16進文字列（出力は小文字）。本文・追加認証データは各16 MiB以下。

| 日本語 | English（引数順） | 戻り値 |
|---|---|---|
| 乱数生成 | random_hex(n) | 1〜65536 バイトの乱数を16進化 |
| トークン照合 | verify_token(expected, supplied) | `乱数生成(32)` の小文字16進64文字を、固定長で照合。一致時のみ真 |
| 鍵生成 | generate_key() | 32 バイトの秘密乱数 |
| ハッシュ | sha256(text) | SHA-256 の16進値。パスワード保存には使わない |
| パスワード保護 | password_hash(password) | ランダムなソルトを含む Argon2id PHC 文字列 |
| パスワード照合 | password_verify(password, phc) | 一致時のみ真 |
| 暗号化 | encrypt(key, text, aad) | XChaCha20-Poly1305-IETF の nonce 24 バイト、暗号文、タグ16バイトの連結を16進化 |
| 復号 | decrypt(key, box, aad) | 認証済み本文。改ざん・鍵違い・aad 違いは null |
| 公開鍵 | public_key(seed) | Ed25519 公開鍵32バイトを16進化 |
| 署名 | sign(seed, text) | Ed25519 分離署名64バイトを16進化 |
| 署名検証 | verify(publicKey, text, signature) | 有効なら真、不一致は偽 |

#### 一時トークンを照合する

```
取り込む "./hajimu_crypto.hjp" として 暗号
var 発行値 = 暗号["乱数生成"](32)
// アプリはこの値を秘密として保持。以下は受信値が一致するかを判定する関数。
関数 受け付ける(受信値):
    返す 暗号["トークン照合"](発行値, 受信値)
終わり
```

32バイトの乱数を表す **小文字16進64文字** がトークンの形式です。型違い、長さ違い、空白・大文字を含む値は、例外や形を示す詳細エラーではなく **偽** を返します。候補の形式をチェックした後、保存値との比較には libsodium の `sodium_memcmp` を使います。表記を変換せず、両方の値が完全一致したときだけ真です。通信やアプリ全体の処理時間を一定にする機能ではありません。

トークンはパスワードや暗号鍵と使い回さず、ログ・URLには載せないでください。期限、失効、一度だけ使えるか、どの操作に使えるかは呼び出し側で管理します。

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

## 用途を分離した指紋と期限付き署名

| 日本語/English | 契約 |
|---|---|
| 用途付き指紋 / fingerprint(purpose,text) | SHA-256、用途文字列・本文を入力 |
| 用途付きバイト列指紋 / fingerprint_bytes(purpose,bytes) | 同じ形式でバイト列を入力 |
| 用途付きファイル指紋 / fingerprint_file(purpose,path) | ファイルを分割読込して同じ形式でハッシュ |
| 期限付き保存鍵指紋署名 / sign_fingerprint(keyPath,purpose,digest,notBefore,expires) | 保存した署名鍵で用途・指紋・UTC秒2つを署名 |
| 期限付き指紋署名検証 / verify_fingerprint(publicKey,purpose,digest,notBefore,expires,signature) | 事前に信頼した公開鍵で署名と有効時間を検証 |

用途は1〜128文字のASCII英数字または `._-`。例えば `cache.v1` と `document.v1` を分離すると、同じ本文でも別の指紋になります。指紋計算の入力は UTF-8の `hajimu-fingerprint-v1\n` + 用途 + 改行 + 本文バイト列です。署名対象も固定の `hajimu-signed-fingerprint-v1` ドメインに用途、64桁の小文字16進指紋、開始と終了のUTC秒の整数を改行で並べます。

検証はOSの実時間で `notBefore <= 現在 < expires` の範囲にある場合のみ成功します。署名された開始・終了・用途・指紋のいずれかが異なれば失敗。署名だけで利用者認証や文書内容の妥当性・失効・リプレイ防止を保証しません。公開鍵の固定、有効期間と失効台帳、アップロード/適用権限、文書の正規化はアプリ側で管理します。

## 配布物の検証鍵を段階的に切り替える（開発版）

信頼済みの現行公開鍵と新公開鍵の両方で、固定の移行票に署名します。
通常のファイル署名と区別したドメイン文字列、用途、現行世代、次世代、両公開鍵、開始・終了UTC秒を
Ed25519署名の対象にします。秘密鍵の文字列出力は行いません。

- `保存鍵移行署名 / sign_key_rotation(key_file, scope, current_generation, old_public, new_public, from_utc, until_utc)`
  は現行鍵か新鍵の保存ファイルに限って、分離署名を返します。
- `鍵移行二重検証 / verify_key_rotation(scope, current_generation, old_public, new_public, from_utc, until_utc, old_sig, new_sig)`
  は両署名が有効で、実行時刻が開始以上・終了未満の場合に真を返します。

世代は0〜2147483646、期間は最大31日、両公開鍵は異なる小文字16進64文字。
検証者自身が別の信頼済み保存先から用途、現行公開鍵、現行世代を指定してください。
署名票が提示する現行情報をそのまま信頼してはいけません。真を確認後、呼出元は
別の原子的操作で世代を一つ進めて新公開鍵を固定する必要があります。
このAPIは鍵の失効・期限管理・配布署名そのもの・現行鍵漏洩後の回復を自動化しません。
