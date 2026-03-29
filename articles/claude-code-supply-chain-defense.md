---
title: "AIが勝手にpip installする時代のサプライチェーン攻撃防御 — Claude Code Hooksで多層防御を実装した話"
emoji: "🛡️"
type: "tech"
topics: ["claudecode", "security", "supplychain", "python", "ai"]
published: true
---

## 取り組みのきっかけ: telnyx 4.87.1 事件

2026年3月27日、PyPIで広く利用されている通信APIライブラリ `telnyx` のバージョン 4.87.1 と 4.87.2 が攻撃者（TeamPCP）によって侵害されました。

```bash
# これだけで認証情報が外部に送信される
pip install telnyx==4.87.1
```

攻撃の手口は巧妙です:

- **正規パッケージの新バージョン**としてリリース（typosquatではない）
- `import` 文の実行時にバックドアが起動
- SSH鍵、AWS/GCP/Azure認証情報、環境変数を外部サーバに送信
- `.pth` ファイルによるPython起動時自動実行メカニズムを悪用

3日前の3月24日にも `litellm` 1.82.7/1.82.8 が同様に侵害されており（同じくTeamPCP）、**連続して正規パッケージが狙われる**パターンが明確になりました。

## 問題: AIが「pip install」を提案して即実行する

Claude CodeやCursorなどのAIコーディングツールは、コードを書く過程で依存パッケージのインストールを自律的に提案・実行します。

```text
Claude Code: "このコードにはtelnyx パッケージが必要です。インストールします。"
> pip install telnyx
```

人間の開発者であれば、見知らぬパッケージの新バージョンに対して直感的に警戒するかもしれません。しかしAIにはその「嫌な予感」がありません。指示されたタスクを完遂するために、必要なパッケージを淡々とインストールします。

**これがAI時代のサプライチェーン攻撃の新しいリスクです。** 攻撃の成功率が人間の判断力に依存しなくなります。

## 解決策: Claude Code Hooks による PreToolUse 検証

Claude Code には **Hooks** という仕組みがあります。ツール実行の前後に任意のスクリプトを挟み込める機能で、`settings.json` に定義します。

```json:~/.claude/settings.json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 ~/.claude/hooks/validate_package_install.py"
          }
        ]
      }
    ]
  }
}
```

ポイントは、hookが **exit code 2 を返すとツール実行がブロックされる** ことです。つまり `pip install telnyx==4.87.1` が実行される**前に**、パッケージの安全性を検証してブロックできます。

## 実装: validate_package_install.py

### アーキテクチャ

```text
pip install telnyx==4.87.1
       │
       ▼
┌─────────────────────────────────┐
│ validate_package_install.py     │
│                                 │
│ 1. コマンドからパッケージ名抽出  │
│    └ pip / npm / yarn / npx     │
│                                 │
│ 2. 脆弱性チェック (OSV.dev API) │
│    └ CVE/Advisory → BLOCK       │
│                                 │
│ 3. Yanked / Deprecated チェック │
│    └ PyPI / npm Registry → BLOCK│
│                                 │
│ 4. Typosquat検出                │
│    └ レーベンシュタイン距離 ≤ 2  │
│    └ → WARNING (ブロックしない) │
│                                 │
│ 5. 新リリース (< 48h) 検出      │
│    └ → WARNING (ブロックしない) │
└─────────────────────────────────┘
       │
       ▼ exit 0 (許可) or exit 2 (ブロック)
```

### コマンドからパッケージ名を抽出する

AIが実行するコマンドは多様なので、pip / npm / yarn / npx すべてのパターンに対応しています:

```python
def extract_pip_packages(command: str) -> list[tuple[str, str | None]]:
    """pip install コマンドから (パッケージ名, バージョン) を抽出"""
    pip_match = re.search(
        r"pip3?\s+install\s+(.+?)(?:\s*(?:&&|\|\||;|$))", command
    )
    if not pip_match:
        return []

    args_str = pip_match.group(1).strip()
    # requirements.txt 指定はスキップ（個別検証不可）
    if "-r " in args_str or "--requirement" in args_str:
        return []

    # フラグをスキップしてパッケージ名を抽出
    # package==version, package>=version 等をパース
    ...
```

`npx` は特に危険です。**未インストールのパッケージを自動ダウンロード&実行する**ため、サプライチェーン攻撃のハイリスクベクターになります:

```python
def extract_npx_packages(command: str) -> list[tuple[str, str | None]]:
    """npx コマンドから (パッケージ名, バージョン) を抽出

    対応パターン:
      npx <package>
      npx -y <package>          # 自動承認
      npx -p <package> <cmd>    # パッケージ指定実行
    """
```

### OSV.dev APIで脆弱性チェック

[OSV.dev](https://osv.dev/) はGoogleが運用するオープンソース脆弱性データベースです。PyPI/npm/Go/Rust等の主要エコシステムをカバーしています。

```python
def check_osv(ecosystem: str, package: str, version: str | None) -> list[dict]:
    """OSV.dev API で既知の脆弱性を問い合わせる"""
    payload = {"package": {"name": package, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version

    result = fetch_json(OSV_API_URL, method="POST",
                        body=json.dumps(payload).encode())
    return result.get("vulns", []) if result else []
```

脆弱性が見つかれば、CVSSスコア付きでブロックします:

```text
=== BLOCKED: Package Safety Check Failed ===
  [telnyx==4.87.1] VULN: 1 known vulnerability(ies) found (CVSS: 9.8): MAL-2026-2254

FIX: 安全なバージョンを使用するか、パッケージが侵害されていないことを確認してください。
     詳細: https://osv.dev/
```

### Yanked / Deprecated検出

PyPIの「yanked」やnpmの「deprecated」は、パッケージメンテナが「このバージョンは使うな」と宣言したマーカーです。侵害パッケージは多くの場合、発覚後にyankedされます:

```python
def check_pypi_metadata(package: str, version: str | None) -> dict:
    """PyPI で yanked ステータスとリリース日を確認"""
    if version:
        url = PYPI_VERSION_URL.format(package=package, version=version)
    else:
        url = PYPI_JSON_URL.format(package=package)

    data = fetch_json(url)
    if not data:
        return {}

    result = {"exists": True}
    releases = data.get("releases", {})

    # yanked チェック
    if version and version in releases:
        release_files = releases[version]
        if release_files and release_files[0].get("yanked", False):
            result["yanked"] = True
            result["yanked_reason"] = release_files[0].get("yanked_reason", "")

    return result
```

### Typosquat検出

`requesrs`（`requests` のtypo）のような偽パッケージを検出するために、人気パッケージ名とのレーベンシュタイン距離を計算しています:

```python
POPULAR_PYPI = {
    "requests", "numpy", "pandas", "flask", "django", "boto3",
    "openai", "anthropic", "litellm", "telnyx", "twilio", "stripe",
    ...
}

def check_typosquat(package: str, ecosystem: str) -> str | None:
    """パッケージ名が人気パッケージに酷似していないかチェック"""
    popular = POPULAR_PYPI if ecosystem == "PyPI" else POPULAR_NPM
    pkg_lower = package.lower()

    if pkg_lower in popular:
        return None  # 人気パッケージそのものならスキップ

    for pop_pkg in popular:
        dist = levenshtein_distance(pkg_lower, pop_pkg.lower())
        if 0 < dist <= 2 and len(pkg_lower) > 3:
            return pop_pkg  # "Did you mean 'requests'?"
    return None
```

typosquatは**WARNING**に留め、ブロックはしません。正規の新パッケージまでブロックしてしまうと作業効率が大幅に低下するため、判断は人間に委ねる設計にしています。

### パフォーマンス: キャッシュとタイムアウト

hookは毎回のツール実行で呼ばれるため、パフォーマンスが重要です:

- **HTTPキャッシュ**: `~/.cache/claude-hooks/pkg-vuln/` にTTL 1時間でキャッシュ
- **curlタイムアウト**: 4秒（hook全体8秒に収まるように）
- **macOS対応**: Python `urllib`のSSL証明書問題を回避するため、`curl`コマンドで通信

```python
CACHE_DIR = Path("~/.cache/claude-hooks/pkg-vuln").expanduser()
CACHE_TTL = 3600  # 1時間
REQUEST_TIMEOUT = 4  # 秒
```

## 第2層: リモートコード実行の防御

パッケージインストール以外にも、AIが危険なコマンドを実行するリスクがあります。`safety-gate.sh` で以下をブロックしています:

```bash
# curl|bash パターン（インストーラースクリプトの直接実行）
if echo "$COMMAND" | grep -qE \
    '(curl|wget)\s+[^|]*\|\s*(bash|sh|zsh)\b'; then
  block "Piped remote code execution (shell)" \
    "リモートからのスクリプトをシェルにパイプで直接実行すると危険" \
    "まずダウンロードして内容を確認してから実行してください"
fi

# curl|python パターン（ただし python -c "..." は許可）
if echo "$COMMAND" | grep -qE \
    '(curl|wget)\s+[^|]*\|\s*(python|python3)\b'; then
  if ! echo "$COMMAND" | grep -qE \
      '\|\s*(python|python3)\s+-[ce]\s'; then
    block "Piped remote code execution (interpreter)"
  fi
fi

# /tmp からのスクリプト実行（誰でも書き込み可能な領域）
if echo "$COMMAND" | grep -qE \
    '(bash|sh|python3?)\s+/tmp/'; then
  block "Script execution from /tmp"
fi
```

`curl ... | python3 -c "import json; ..."` のようなデータ処理パイプは許可しつつ、`curl ... | python3 malicious.py` はブロックします。**用途を見分ける**設計です。

## 第3層: askルールによる確認の明示

Claude Code の `permissions` には `allow` / `ask` / `deny` の3段階があり、**deny > ask > allow** の優先順位で評価されます。`allow` に入れたコマンドは確認なしで自動実行されますが、`ask` に入れたコマンドは**たとえallowにマッチしても毎回確認プロンプトが表示されます**。

パッケージインストール系コマンドは、この `ask` に明示的に入れています:

```json
{
  "permissions": {
    "ask": [
      "Bash(pip install:*)",
      "Bash(pip3 install:*)",
      "Bash(npm install:*)",
      "Bash(yarn add:*)",
      "Bash(npx:*)"
    ]
  }
}
```

`pip install` や `npm install` は `ask` に入れることで、**AIがどのような文脈で実行しようとしても必ず確認プロンプトが表示される**ようにしています。`allow` に入れないだけでも未登録コマンドとして確認は出ることがありますが、`ask` に明示することで「このコマンドは意図的にゲートしている」という設計意図がsettingsファイルから読み取れるようになります。

結果として:

1. AIが `pip install` を実行しようとする
2. **まずPreToolUse hookが起動**し、脆弱性チェックを実行
3. hookが通過しても、`ask` ルールにマッチするため確認プロンプトが表示される
4. 人間が内容を確認して許可/拒否を判断

hookによる自動検証と、askルールによる人間の判断を組み合わせることで、自動で防げる脅威はhookが止め、本当に必要なインストール操作かの判断は人間に委ねる構成です。

## 防御の全体像: 3階層の多層防御

```text
┌──────────────────────────────────────────┐
│          Layer 1: Global User Hooks      │
│  validate_package_install.py             │
│    → OSV.dev脆弱性 / Yanked / Typosquat │
│  safety-gate.sh                          │
│    → curl|bash / /tmp実行 / git --force  │
├──────────────────────────────────────────┤
│          Layer 2: Project Hooks          │
│  pre-tool-use.sh                         │
│    → git操作制限 / rm -rf防御            │
│  post-edit-lint.sh                       │
│    → 編集後の自動型チェック/lint          │
├──────────────────────────────────────────┤
│          Layer 3: Ask Rule Control        │
│  settings.json (permissions.ask)         │
│    → pip install等をaskに明示            │
│    → 毎回確認プロンプトで人間が最終判断  │
└──────────────────────────────────────────┘
```

Layer 1 は **user scope**（`~/.claude/settings.json`）で定義するため、全プロジェクトで共通動作します。新しいプロジェクトを開いても自動的に保護されます。

## 実際に防いだ事例

### telnyx 4.87.1 (MAL-2026-2254)

```bash
$ echo '{"tool_name":"Bash","tool_input":{"command":"pip install telnyx==4.87.1"}}' \
    | python3 ~/.claude/hooks/validate_package_install.py

=== BLOCKED: Package Safety Check Failed ===
  [telnyx==4.87.1] VULN: 1 known vulnerability(ies) found: MAL-2026-2254
  [telnyx==4.87.1] YANKED: This version has been yanked from PyPI
```

脆弱性チェックとyanked検出の**二重**でブロックされます。

### litellm 1.82.7 (侵害バージョン)

```bash
$ echo '{"tool_name":"Bash","tool_input":{"command":"pip install litellm==1.82.7"}}' \
    | python3 ~/.claude/hooks/validate_package_install.py

=== BLOCKED: Package Safety Check Failed ===
  [litellm==1.82.7] VULN: 1 known vulnerability(ies) found: MAL-2026-xxxx
```

## 残課題と今後

### 防げないケース

1. **`pip install -r requirements.txt`**: requirements.txtに書かれた個別パッケージの検証はスキップされます。requirements.txt自体のdiffチェックで対応予定です
2. **ゼロデイ**: OSV.devに登録される前の侵害パッケージは検知できません。48時間未満の新リリース警告が唯一のセーフティネットです
3. **vendored dependencies**: 既にnode_modules等に存在する依存の更新は検知しません

### 考えていること

- `requirements.txt` / `package.json` のdiff hookを追加し、バージョン変更時に個別チェック
- [Socket.dev](https://socket.dev/) や [Phylum](https://phylum.io/) APIとの統合（より高度な行動分析）
- lockfileの整合性チェック（`pip-audit` / `npm audit` の自動実行）

---

## 参考

- [Claude Code Hooks ドキュメント](https://docs.anthropic.com/en/docs/claude-code/hooks)
- [OSV.dev - Open Source Vulnerability Database](https://osv.dev/)
- [MAL-2026-2254 - telnyx compromised versions](https://osv.dev/vulnerability/MAL-2026-2254)
