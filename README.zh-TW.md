# ubuntu-sys-audit

[![build](https://github.com/guanting112/ubuntu-sys-audit/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/guanting112/ubuntu-sys-audit/actions/workflows/release.yml)
[![release](https://img.shields.io/github/v/release/guanting112/ubuntu-sys-audit?sort=semver)](https://github.com/guanting112/ubuntu-sys-audit/releases/latest)
[![license](https://img.shields.io/github/license/guanting112/ubuntu-sys-audit)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/guanting112/ubuntu-sys-audit)](go.mod)
[![build provenance: attested](https://img.shields.io/badge/provenance-attested-brightgreen?logo=github)](https://github.com/guanting112/ubuntu-sys-audit/attestations)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guanting112/ubuntu-sys-audit/badge)](https://scorecard.dev/viewer/?uri=github.com/guanting112/ubuntu-sys-audit)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16304/badge)](https://www.bestpractices.dev/projects/16304)
[![Ubuntu 18.04 to 26.04](https://img.shields.io/badge/Ubuntu-18.04%20%7C%2020.04%20%7C%2022.04%20%7C%2024.04%20%7C%2026.04-E95420?logo=ubuntu&logoColor=white)](#快速開始)
[![Linux amd64 and arm64](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-blue?logo=linux&logoColor=white)](#快速開始)

[English](README.md) | 繁體中文

![動畫：開場畫面之後，終端機介面即時掃描 Ubuntu 主機並顯示各項檢查](docs/tui-scan.gif)

**Ubuntu 主機的唯讀安全檢測工具與 CVE 弱點掃描器。**

`ubuntu-sys-audit` 會檢查 Ubuntu 18.04、20.04、22.04、24.04、26.04 主機是否缺少 CVE 修補、有沒有遭入侵的跡象，以及是否有高風險設定。它是單一靜態 Go 執行檔，下載後用 sudo 直接跑，結果可以在終端機介面（TUI）查看，也可以輸出 JSON。目標主機不需要安裝 agent、編譯器或任何套件。

它可以回答這類問題，一台或整批主機都適用：

- 新的 nginx、PHP 或 Linux kernel CVE 出來後，哪些主機還沒修補？
- 這台主機有沒有後門跡象，例如 BPFDoor、webshell、reverse shell 或挖礦程式？
- 誰有 root、sudo 或 SSH 金鑰權限？開機時會自動執行哪些東西？
- 哪些主機有待安裝的安全更新、需要重開機，或版本已超過支援期限？
- 每台主機跑了哪些資料庫、語言執行環境和伺服器？哪些已經 EOL？

![終端機介面依嚴重度列出 Ubuntu 主機的安全檢測結果](docs/tui-results.png)

![終端機介面顯示 Ubuntu 主機的技術堆疊：MariaDB、nginx、Node.js、Python、Ruby、SQLite 與 Valkey，以及各自的來源、監聽位址和支援期限](docs/tui-stack.png)

## 特色

- **CVE 結果會考慮 backport。** 已安裝套件與執行中 kernel 會比對 Canonical 的 Ubuntu 安全公告（USN）OVAL 資料，包含只有 ESM 才有的修補。已修補的 `nginx 1.18.0` 不會只因為版本號就被回報。
- **唯讀。** 除非你要求，否則不寫入任何檔案，也不會執行主機上的任何程式，所以被換掉的 `ps` 或 `ss` 無法提供假結果給它。
- **不用安裝。** amd64 和 arm64 各一個靜態執行檔，沒有 agent，也沒有常駐程式。
- **適合批次掃描。** 透過 SSH 收集 JSON 報告，再依結束代碼決定下一步。`fleet` 子指令會把報告彙整起來：哪些主機要處理、哪些主機有同一個問題、和上次掃描相比多了什麼，以及哪些主機還沒有某個 CVE 的修補。
- **可離線使用。** 指定本機的 OVAL 檔就能比對 CVE。
- **對生產環境溫和。** 以低 CPU 優先權與 idle I/O 執行，最多使用 2 個 CPU。
- **發布來源可驗證。** 執行檔由 GitHub Actions 編譯，並附上 build provenance attestation。

## 快速開始

每個 Release 都有兩個用來掃描的執行檔。在主機上執行 `dpkg --print-architecture`，就知道該用哪一個：

| 輸出 | 主機 | 執行檔 |
|---|---|---|
| `amd64` | x86-64 | `ubuntu-sys-audit-linux-amd64` |
| `arm64` | 64 位元 ARM | `ubuntu-sys-audit-linux-arm64` |

不支援其他架構，包括 32 位元的 `armhf`。Release 另外有兩個 macOS 執行檔，它們不能掃描，只能[彙整收集回來的報告](#彙整多台主機的報告)。

amd64 主機：

```sh
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/ubuntu-sys-audit-linux-amd64
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x ubuntu-sys-audit-linux-amd64
sudo ./ubuntu-sys-audit-linux-amd64
```

arm64 主機：

```sh
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/ubuntu-sys-audit-linux-arm64
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x ubuntu-sys-audit-linux-arm64
sudo ./ubuntu-sys-audit-linux-arm64
```

`SHA256SUMS` 和執行檔放在一起，只能抓出下載損毀。要確認執行檔確實由這個 repo 的 workflow 編譯（v0.1.3 之後的版本）：

```sh
gh attestation verify ubuntu-sys-audit-linux-amd64 -R guanting112/ubuntu-sys-audit   # amd64
gh attestation verify ubuntu-sys-audit-linux-arm64 -R guanting112/ubuntu-sys-audit   # arm64
```

從 v0.1.4 起，每個 Release 也附有同一份 attestation：`ubuntu-sys-audit.sigstore.json`，同一個 Release 的所有執行檔共用一個檔案。有了它，`gh` 不必登入 GitHub，可以直接在主機上驗證：

```sh
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/ubuntu-sys-audit.sigstore.json
gh attestation verify ubuntu-sys-audit-linux-amd64 -R guanting112/ubuntu-sys-audit --bundle ubuntu-sys-audit.sigstore.json
```

本文件其他範例用的是 amd64 的檔名，ARM 主機請改用 `ubuntu-sys-audit-linux-arm64`。

### 透過 SSH 批次掃描多台 Ubuntu 主機

沒有 TTY 時會自動輸出 JSON，所以可以直接透過 SSH 收集：

```sh
for h in web-01 web-02 db-01; do
  ssh "$h" 'sudo "./ubuntu-sys-audit-linux-$(dpkg --print-architecture)"' > "audit-$h.json"
  echo "$h exit=$?"
done
```

`dpkg --print-architecture` 會在各台主機上執行，所以只要每台都放好對應的執行檔，amd64 和 arm64 主機可以一起掃。

上面的迴圈需要主機上的 sudo 免密碼。如果 sudo 要輸入密碼，就要配置 TTY，並把報告存成檔案再取回，因為 TTY 會把 stdout 和密碼提示混在一起：

```sh
ssh -t "$h" 'sudo "./ubuntu-sys-audit-linux-$(dpkg --print-architecture)" --json -o audit.json > /dev/null'
scp "$h:audit.json" "audit-$h.json"
```

報告權限是 0600，擁有者會設回執行 sudo 的使用者，所以 scp 可以直接取回。`-o` 只會建立新檔案，舊報告要先刪除；在 sudo 底下，目錄也必須是執行 sudo 的使用者寫得進去的。

結束代碼可以直接用來判斷：

| 代碼 | 意義 |
| --- | --- |
| 0 | 沒有待處理項目 |
| 1 | 有中等級項目 |
| 2 | 有嚴重或高等級項目 |
| 3 | 掃描不完整：有項目未能檢查，不要當成主機沒問題 |
| 130 | 掃描被中止 |

### 彙整多台主機的報告

`fleet` 子指令會讀取收集回來的報告，一次回答所有主機的狀況：哪些主機要處理，哪些主機有同一個問題。

```sh
ubuntu-sys-audit fleet reports/                 # 目錄裡所有的 *.json
ubuntu-sys-audit fleet audit-*.json --detail    # 連同每台主機的證據
```

它在收集報告的那台電腦上執行，不需要 root，只讀取這些檔案，不會連線到任何主機或伺服器。Linux 執行檔本身就有這個子指令；每個 Release 另外附有給 Mac 用的 `ubuntu-sys-audit-darwin-arm64` 和 `ubuntu-sys-audit-darwin-amd64`，這兩個檔案只有這個子指令。

以下是四台測試主機的輸出（有刪節）：

```
4 hosts: critical 2, high 35, medium 96, info 108, not checked 4

HOST       UBUNTU  CRITICAL  HIGH  MEDIUM  NOT CHECKED  ACCEPTED  SCANNED
db-01      20.04          1    16      42            1         0  2026-12-17 13:21
legacy-01  18.04          1    13      42            1         0  2026-12-17 13:19
web-02     22.04          0     5       7            1         0  2026-12-17 13:26
web-01     24.04          0     1       5            1         0  2026-12-17 13:26

Findings, medium and above
[Critical] cve.pkg.php7.2 (CVE), 1 host
    php7.2: 14 security notices missing, 40 CVEs: legacy-01
[High] cve.pkg.nodejs (CVE), 3 hosts
    nodejs: 1 security notice missing, 1 CVE: db-01, web-02
    nodejs: 6 security notices missing, 18 CVEs: legacy-01
[High] system.os.eol (System), 2 hosts
    Ubuntu 18.04 is past standard support and ESM is not enabled: legacy-01
    Ubuntu 20.04 is past standard support and ESM is not enabled: db-01
...
[Medium] ssh.password_auth (SSH), 4 hosts
    SSH allows password login: db-01, legacy-01, web-01, web-02
...
108 findings below medium not listed: --min-severity info lists them.
```

表格依急迫程度列出主機，最需要處理的排在最前面。表格下方，每個項目只出現一次，並列出有這個項目的主機。Notes 會指出容易讓人誤判的情況：報告超過 `--max-age` 的天數、掃描時不是 root、兩份報告的主機名稱相同，或報告來自不同版本的工具。

結束代碼涵蓋所有主機：

| 代碼 | 意義 |
| --- | --- |
| 0 | 沒有待處理項目 |
| 1 | 有中等級項目 |
| 2 | 有嚴重或高等級項目 |
| 3 | 有報告讀不出來，或有主機沒有完整檢查 |
| 64 | 用法錯誤，或接受清單讀不出來 |

`--json` 會以 JSON 輸出彙整結果，其中的 `"kind": "fleet"` 可以用來和單一主機的報告區分。

#### 接受已經決定不處理的項目

有些項目是已知而且刻意如此的，例如某個帳號必須有登入 shell。接受清單會讓這些項目不再出現在清單裡，也不計入結束代碼，但仍會連同你寫的理由另外列出：

```json
{
  "accept": [
    {
      "id": "ssh.password_auth",
      "severity": "medium",
      "hosts": ["web-*"],
      "reason": "The support vendor logs in with a password, from the VPN only",
      "until": "2027-06-30"
    },
    {
      "id": "network.forwarding",
      "severity": "medium",
      "evidence": ["net.ipv4.ip_forward = 1"],
      "reason": "These hosts route for the container network"
    }
  ]
}
```

```sh
ubuntu-sys-audit fleet reports/ --accept accept.json
```

上面兩條規則讓六個項目離開了清單：

```
Accepted, not counted above
  - [Medium] network.forwarding on db-01: These hosts route for the container network
  - [Medium] network.forwarding on legacy-01: These hosts route for the container network
  - [Medium] network.forwarding on web-01: These hosts route for the container network
  - [Medium] network.forwarding on web-02: These hosts route for the container network
  - [Medium] ssh.password_auth on web-01: The support vendor logs in with a password, from the VPN
    only (until 2027-06-30)
  - [Medium] ssh.password_auth on web-02: The support vendor logs in with a password, from the VPN
    only (until 2027-06-30)
```

| 欄位 | 意義 |
| --- | --- |
| `id` | 項目的 ID。`*` 代表任意文字，例如 `cve.pkg.*` |
| `severity` | 項目目前的等級：`critical`、`high`、`medium`、`info` 或 `skipped`。等級不同時，規則不會套用 |
| `hosts` | 主機名稱，可以用 `*`。省略時，規則適用於所有主機 |
| `evidence` | 證據裡必須包含的文字，包含了才算涵蓋那一行。`"*"` 涵蓋任何一行 |
| `reason` | 為什麼可以接受。必填，會顯示在彙整結果裡 |
| `until` | 規則適用的最後一天，格式是 `YYYY-MM-DD`。省略時不會過期 |

規則刻意設計得很窄，才不會把新出現的問題一起蓋掉：

- 規則要涵蓋**每一行**證據，項目才算接受。像連接埠清單這類項目，只要多出一行沒有規則涵蓋，整個項目就會重新列出，Notes 會指出是哪一行，`--detail` 也會用 `! not covered by the accept list` 標出這些行。
- 沒有 `evidence` 的規則，只會接受沒有證據的項目。
- 項目變嚴重後，就不再符合規則的 `severity`，會重新出現。
- 規則過期時，Notes 會提醒；沒有加篩選條件時，沒有用到的規則也會提醒。
- 出現工具不認得的欄位時會直接報錯，所以把 `hosts` 拼錯，不會讓只給一台主機的規則變成適用所有主機。

證據裡可能有 PID 或天數。請只寫不會變的部分，例如寫 `tcp 0.0.0.0:8080`，不要整行照抄。

清單只在執行 `fleet` 的地方套用，不會放到主機上。主機的報告一定會列出全部項目，取得主機控制權的人也無法在清單裡加東西。

#### 和上次掃描比較

把先前的報告留著，用 `--baseline` 指定。每台主機會和它最近一份較早的報告比較：

```sh
ubuntu-sys-audit fleet reports/2026-12-17/ --baseline reports/2026-12-10/
```

下面的 `web-01` 在上次掃描之後多了一個帳號和一個連接埠：

```
Changes since the earlier reports
  db-01, against 2026-12-10 10:20 (reports/2026-12-10/db-01.json)
    + [Info] network.listeners: udp 0.0.0.0:* uid=101 systemd-timesyn exe=/usr/lib/systemd/systemd-timesyncd
  legacy-01: no change, against 2026-12-10 10:19 (reports/2026-12-10/legacy-01.json)
  web-01, against 2026-12-10 10:26 (reports/2026-12-10/web-01.json)
    + [Info] accounts.summary: deploy2 uid=1001 shell=/bin/bash password locked
    + [Info] network.listeners: tcp 0.0.0.0:8088 uid=0 python3 exe=/usr/bin/python3.12
    + [Info] stack.inventory: Python 3.12.3 Ubuntu package python3.12, running, listening on 0.0.0.0:8088, judged by Ubuntu's security updates, not upstream dates
    - [Info] stack.inventory: Python 3.12.3 Ubuntu package python3.12, running, judged by Ubuntu's security updates, not upstream dates
  web-02: no change, against 2026-12-10 10:26 (reports/2026-12-10/web-02.json)
```

`+` 是新出現的，`-` 是消失的。比較的單位是證據的每一行，並去掉每次掃描都會不同的部分（例如 PID），所以服務重新啟動不算變動，新的帳號、SSH 金鑰、連接埠、SUID 檔案或 cron 項目才算。在項目清單裡，主機名稱後面的 `new` 和 `changed` 表示這個項目在那台主機上是新出現的，或內容有變。

- 差異不影響結束代碼。新出現的項目如果本身是問題，會依它自己的等級計入。
- 多份報告的主機名稱相同時（例如雲端映像檔都自稱 `localhost`），每份報告會和檔名相同的較早報告比較。找不到同檔名的就不比較，清單裡會註明。
- 這次沒有完成的檢查，它的項目不會被當成「消失」。彙整結果會說明有幾項無法比較。
- 證據是數量、log 片段或下載資料的檢查（例如登入失敗紀錄和 CVE 檢查），只會比較該項目在不在、是什麼等級。
- kernel 自動分配的 UDP 連接埠，比較時不看埠號，因為沒有先連線就送出封包的程式每次都會拿到不同的埠號。只是偶爾才開這種 socket 的程式（例如校時服務等待回應的那段時間），仍然可能被列為變動。
- v0.1.18 以前的報告沒有可供逐行比較的資料。遇到這種報告時，只能以整個項目為單位比較，彙整結果也會註明。
- 先前有報告、這次沒有的主機，會列在 Notes 裡。

#### 查詢所有主機是否受某個 CVE 影響

```sh
ubuntu-sys-audit fleet reports/ --cve CVE-2025-32462
```

輸出（有刪節）：

```
4 hosts: critical 0, high 2, medium 0, info 0, not checked 0
Only findings for CVE-2025-32462 are counted and listed.

HOST       UBUNTU  CRITICAL  HIGH  MEDIUM  NOT CHECKED  ACCEPTED  SCANNED
db-01      20.04          0     1       0            0         0  2026-12-17 13:21
legacy-01  18.04          0     1       0            0         0  2026-12-17 13:19
web-01     24.04          0     0       0            0         0  2026-12-17 13:26
web-02     22.04          0     0       0            0         0  2026-12-17 13:26
...
Findings, info and above
[High] cve.pkg.sudo (CVE), 2 hosts
    sudo: 2 security notices missing, 2 CVEs: db-01, legacy-01
```

這會列出報告裡提到這個 CVE 的主機，也會列出無法回答的主機：報告來自 v0.1.18 以前的版本（沒有記錄 CVE ID），或掃描時 CVE 檢查沒有完成。只要有這樣的主機，結束代碼就是 3；已經有嚴重或高等級項目時，仍然是 2。

kernel 沒辦法檢查的主機（例如容器，或使用 Ubuntu 沒有提供的 kernel），也算無法回答，因為這個 CVE 可能在 kernel 裡。如果主機本來就是這樣運作，可以針對它接受等級為 `skipped` 的 `cve.kernel`。

掃描只會列出 Ubuntu 已經釋出修補的 CVE，所以沒被列出的主機可能是已經修補，也可能是受到還沒有修補的 CVE 影響。遇到這種 CVE，請改在每台主機上[執行 `--cve`](#查詢特定-cve)，再彙整那些報告。那些報告只回答你問的 CVE，連「不受影響」也會明確回答。

#### 報告裡給程式讀的欄位

報告是 JSON。以下欄位是給其他工具用的，這樣就不必解析標題文字：

| 欄位 | 意義 |
| --- | --- |
| `schema_version` | `1`。欄位的意義改變時會加一。`fleet` 遇到數字比自己認得的還大的報告會拒絕讀取。v0.1.18 以前的報告沒有這個欄位 |
| `findings[].id` | 發現了什麼，例如 `ssh.root_login`。同一個 ID 在一份報告裡可能出現不只一次 |
| `findings[].check` | 產生這個項目的檢查，對應 `checks` 裡列出的 ID |
| `findings[].cves` | 這個項目涉及的 CVE ID |
| `findings[].keys` | 證據的每一行，去掉在主機沒有變動時兩次掃描仍會不同的部分。只以整個項目比較的項目沒有這個欄位 |

### 查詢特定 CVE

新的 CVE 公開時，可以直接問每台主機：

```sh
sudo ./ubuntu-sys-audit-linux-amd64 --cve CVE-2026-98432,CVE-2024-6387
```

這只會執行查詢。工具會讀取 Canonical 該版本的 CVE 資料，其中也包含還沒有修補的 CVE，然後逐一回答：受影響且已有修補、受影響但尚未釋出修補、已安裝的版本已修補，或不受影響。受影響的主機會以該 CVE 本身的優先等級作為嚴重度，所以在上面的 SSH 迴圈裡，結束代碼 2 代表 high 或 critical 的 CVE 影響到這台主機。

一般掃描不會列出未修補的 CVE，因為光是 kernel，每台主機就有好幾百個。Ubuntu 的資料分不出「修補中」和「還在分類」，所以「尚未釋出修補」最後可能證實不受影響。在容器裡，或使用 Ubuntu 沒有提供的 kernel 時，不會檢查 kernel，結果也會註明。

### 選項

| 選項 | 說明 |
| --- | --- |
| `--json` | 輸出 JSON 到 stdout，不開 TUI |
| `--text` | 輸出純文字到 stdout，不開 TUI |
| `--min-severity LV` | 純文字模式只列出此等級以上：`critical`、`high`、`medium`、`info`、`ok`（預設 `medium`）。未能檢查的項目一律會列出 |
| `--cve LIST` | 只查詢這些 CVE（以逗號分隔），包含尚未釋出修補的。見[查詢特定 CVE](#查詢特定-cve) |
| `-o, --output FILE` | 另外把 JSON 報告存成新檔案 FILE（權限 0600），不會覆寫既有檔案 |
| `--offline` | 不連網。沒有指定 `--oval-file` 時，不比對 CVE |
| `--oval-file PATH` | 使用本機的 OVAL 檔（`.xml` 或 `.xml.bz2`）。搭配 `--cve` 時要用 CVE 資料檔 |
| `--proxy URL` | 下載公告資料時使用的 HTTP proxy |
| `--skip-fs` | 略過全機檔案掃描 |
| `--fs-timeout TIME` | 全機檔案掃描的時間上限（預設 `5m`） |
| `--no-netlink` | 不讀取 BPF 過濾器，避免 kernel 載入 `af_packet_diag` |
| `--version` | 顯示版本 |

`ubuntu-sys-audit fleet` 的選項，可以放在報告前面或後面：

| 選項 | 說明 |
| --- | --- |
| `--json` | 以 JSON 輸出彙整結果 |
| `--detail` | 在每個項目底下列出各主機的證據與處理方式 |
| `--min-severity LV` | 只列出此等級以上：`critical`、`high`、`medium`、`info`（預設 `medium`，搭配 `--cve` 時為 `info`）。未能檢查的項目一律會列出 |
| `--cve LIST` | 只列出和這些 CVE 有關的項目（以逗號分隔），並指出哪些主機的報告無法回答 |
| `--id PATTERN` | 只列出 ID 符合的項目，例如 `ssh.root_login` 或 `'cve.pkg.*'` |
| `--accept FILE` | 套用[接受清單](#接受已經決定不處理的項目) |
| `--baseline PATH` | 先前的報告（檔案或目錄），用來[比較差異](#和上次掃描比較)。可以指定多次 |
| `--max-age DAYS` | 報告超過這個天數就提醒（預設 `7`，`0` 表示不提醒） |

### TUI 按鍵

`↑↓` 或 `jk` 移動 · `tab` 切換窗格 · `f` 篩選嚴重度 · `/` 搜尋 · `s` 存 JSON 到目前目錄 · `q` 離開

開場畫面會自動消失，也可以按任意鍵跳過。掃描在背景同時進行，不會多花時間。

## 檢查項目

| 類別 | 內容 |
| --- | --- |
| CVE | 已安裝套件與執行中 kernel 比對 Ubuntu USN，包含只有 ESM 才有的修補；USN 涵蓋不到的 LXD snap 則比對 Canonical 的 LXD 公告 |
| Web | nginx、PHP 的版本與來源；非 Ubuntu 套件比對 nginx.org 與 php.net；從執行檔讀取 Caddy 的版本、Go 版本與外掛，非 Ubuntu 套件（含 xcaddy 自編版）比對 Go 漏洞資料庫；常見危險設定，包含 Caddy 管理 API 對外開放與目錄列表；不帶網域名稱連 HTTPS 時拿到的憑證，這會讓主機 IP 和網域被對應起來；nginx、Apache 與 Caddy 網站目錄的 webshell 特徵；上傳目錄內的 PHP |
| 網路 | 53 Port 監聽與擁有者、連到非系統 DNS 的流量、所有監聽 Port、Packet 與 Raw socket、BPFDoor 特徵值、混雜模式、MPTCP 是否啟用（建議關閉）、kernel TLS 模組（kTLS）是否沒有封鎖（執行中的 kernel 還沒有 Dirty Wrap，CVE-2026-145930 的修補時列為 High）、少用的網路協定（DCCP、SCTP、RDS、TIPC）、ufw 預設策略與 IPv6 缺口、Docker 與繞過 ufw 的容器 Port、隧道介面與持有它的程式、沒有合理原因的 IP 轉送、預設路由、`/etc/hosts` 覆寫 Ubuntu 網域、LXD API 是否對外與特權容器 |
| 程序 | 偽裝成 kernel thread 或系統服務、從暫存目錄或記憶體執行、reverse shell、Web 服務底下的 shell、挖礦程式、LD_PRELOAD、隱藏程序、已被更新但仍在使用的函式庫 |
| 完整性 | 系統執行檔與 dpkg 雜湊比對、`ld.so.preload`、隱藏的 kernel 模組、未簽章模組、PAM 模組與設定、NSS 模組、`core_pattern`、`modprobe` 路徑 |
| 持久化 | cron、anacron、at、rc.local、init.d、profile、motd、apt hook、udev、logrotate 腳本、網路介面與 DHCP hook、桌面自動啟動項目、家目錄登入腳本、TCP Wrappers 指令。systemd 部分：服務與 user unit、generator 及其輸出、transient unit、lingering 使用者、unit 和環境檔裡的 `LD_PRELOAD` 等變數、換掉套件服務 `ExecStart` 的 drop-in |
| 帳號 | 帳號數量與清單、UID 0 帳號、空白密碼、sudo 規則、高權限群組、登入紀錄、SSH 暴力嘗試 |
| SSH | `sshd_config` 有效設定、授權金鑰清單與指紋、系統帳號的金鑰、host key 權限 |
| 檔案 | SUID／SGID、Capabilities、暫存目錄的執行檔、`/dev` 內的一般檔案、任何人可寫的系統檔、非套件管理的系統執行檔 |
| 套件 | 待安裝的安全更新、apt 清單是否過舊、自動更新、apt hold、第三方來源、重要軟體版本 |
| 技術堆疊 | 資料庫（PostgreSQL、MySQL、MariaDB、Redis、Valkey、MongoDB、SQLite）、語言執行環境（Node.js、Python、Ruby、Java、PHP、Go）與伺服器（nginx、Apache、HAProxy、Docker、containerd），來源包括套件、nvm 和 pyenv 等版本管理工具、手動解壓的安裝、容器與執行中的行程；列出版本、是否監聽 loopback 以外的位址，以及所屬版本是否已經 EOL。Ubuntu 官方套件不以上游日期判斷，因為 Ubuntu 會把安全修補 backport 進自己的套件，這部分由 CVE 檢查涵蓋 |
| 系統 | 版本支援期限與 ESM、kernel 版本、是否需要重開機、kernel 安全參數、非特權 user namespace、CPU 漏洞緩解 |

## 和其他工具的差異

`ubuntu-sys-audit` 是給 Ubuntu 主機做初步判斷的工具，用來搭配這些常見工具，不是取代它們：

| 工具 | 主要用途 |
| --- | --- |
| `ubuntu-sys-audit` | 一次唯讀掃描，檢查 Ubuntu 的 CVE 修補狀況、入侵跡象與高風險設定 |
| Lynis | Linux 與 Unix 的系統強化與合規稽核 |
| rkhunter、chkrootkit | Rootkit 偵測 |
| Trivy | 容器映像、檔案系統與程式碼 repo 的弱點與錯誤設定 |

## 設計原則

**唯讀。** 工具不會寫入任何檔案，除非你用 `-o` 或按 `s`。以 root 執行時也不會 exec 主機上的任何程式，版本是直接從執行檔內容讀出來的，不會跑 `nginx -v`。`test/e2e/run.sh` 會用 strace 驗證這一點。

已知例外：讀取 BPF 過濾器時，kernel 可能自動載入 `af_packet_diag` 模組，效果和執行 `ss -0` 相同。發生時報告會註明，也可以用 `--no-netlink` 關閉。

為了看到 Censys 這類掃描器拿到的憑證，工具會對本機的 HTTPS port 做一次不帶網域名稱（SNI）的 TLS 握手。握手後不送任何請求，所以 TLS port 不會留下紀錄。80、8080 這類通常是明文 HTTP 的 port 不會連；web server 若在其他 port 跑明文 HTTP，可能會記下一筆錯誤請求。

**對外連線只下載公開資料。** 連線對象是 `security-metadata.canonical.com`、`nginx.org`、`www.php.net`、`vuln.go.dev`、`api.github.com` 和 `api.snapcraft.io`，都是單純的 GET，不會傳送主機資訊。其中 nginx.org、php.net 和 vuln.go.dev 只有在發現非 Ubuntu 套件的 nginx、PHP 或 Caddy 時才會連線，後兩個則只有在發現 LXD 時才會連線。EOL 日期來自 endoflife.date，但已經內建在執行檔裡，掃描時不會連線過去。

**CVE 不只比版本號。** Ubuntu 會把修補 backport 到舊版本，`nginx 1.18.0` 可能早已修補，所以 apt 套件一律比對 Canonical 的 OVAL 資料。自行編譯、官方套件庫或 PPA 的版本才比對上游公告。

**對生產環境溫和。** 工具會把執行緒調成低 CPU 優先權與 idle I/O，並限制最多使用 2 個 CPU。測試時多數掃描在 5 到 60 秒內完成，下載 OVAL 較慢時最久約 2.5 分鐘；測試用容器的檔案不多，檔案很多的主機在全機掃描上會花更久（上限見 `--fs-timeout`）。

**防範來自主機的惡意內容。** 不會跟著 symlink 讀取使用者可控制的檔案：家目錄裡的連結只會回報，不會讀取；FIFO 和裝置檔不會被開啟。主機資訊、process 名稱與檔名內的終端機控制字元會被轉義。`/etc/passwd` 和 `/etc/shadow` 的密碼雜湊讀取後立即丟棄，只保留狀態與演算法。指令列與設定內常見形式的帳密會被遮罩，但無法涵蓋所有寫法，報告仍要當成敏感資料保管。

## 使用限制

- **未發現異常不代表主機乾淨。** 如果 kernel 已被 rootkit 控制，本機工具看到的結果都可能被竄改。隱藏程序與隱藏模組的檢查能抓到常見手法，抓不到全部。懷疑遭入侵時，請從乾淨媒體開機做離線鑑識。
- **未檢查不等於通過。** 權限不足、逾時或連不上網路的項目會標示「Not checked」（JSON 內是 `skipped`），不會算成通過；沒有嚴重或高等級項目時，結束代碼會是 3。檢查逾時也會保留已找到的結果。
- **USN 只涵蓋 Ubuntu 已發布修補的漏洞與 apt 套件。** 還沒有修補的 CVE、snap、pip、npm、容器映像內的套件都不在比對範圍內。
- **雜湊比對的基準是本機 dpkg 資料庫。** 攻擊者若連資料庫一起改，這項就驗不出來。
- **webshell 檢查是特徵比對。** 能抓到常見樣本，抓不到客製或混淆過的版本。
- **不會判斷防火牆規則。** 工具會讀 ufw 的預設策略與 IPv6 設定，但不會執行 `iptables` 或 `nft`，也看不到雲端安全群組，所以「綁定在非 loopback」不等於真的對外開放。
- **Livepatch 不會納入判斷。** kernel 項目比對的是版本，已由 Livepatch 修補的 CVE 仍可能列出。
- **彙整時只能從報告認識主機。** `fleet` 的主機名稱、掃描時間和每個項目都來自報告檔。控制主機的人也控制它的報告，所以被入侵的主機可以把自己報成沒問題，或冒用別台的名稱；接受清單裡限定主機的規則，也只在主機名稱可信時才算數。兩份報告的主機名稱相同時會分開列出並提醒，不會合併。少了某台主機的報告時，只有 `--baseline` 裡有它先前的報告才會發現。
- **比較掃描結果時，看到的是報告列出的內容，不是所有變動。** `--baseline` 比的是證據。證據是數量、log 片段或下載資料的檢查，只會比較該項目在不在、是什麼等級；工具只算雜湊或只列出名稱的檔案，內容變了也看不出來。
- **偵測是用植入的樣本測試的。** `make e2e` 會在每個 Ubuntu 版本的容器裡植入假後門，沒有用真實的 rootkit 測試。

## 無法對外連線的主機

在有網路的機器下載對應版本的 OVAL 檔，複製過去後指定：

```sh
# bionic=18.04  focal=20.04  jammy=22.04  noble=24.04  resolute=26.04
curl -fsSLO https://security-metadata.canonical.com/oval/com.ubuntu.jammy.usn.oval.xml.bz2
sudo ./ubuntu-sys-audit-linux-amd64 --offline --oval-file com.ubuntu.jammy.usn.oval.xml.bz2

# --cve 改用 CVE 資料檔
curl -fsSLO https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2
sudo ./ubuntu-sys-audit-linux-amd64 --offline --oval-file com.ubuntu.jammy.cve.oval.xml.bz2 --cve CVE-2026-98432
```

資料超過 14 天時，報告會提醒你。

## 常見問題

### 怎麼檢查 Ubuntu 主機缺少哪些 CVE 修補？

依照[快速開始](#快速開始)用 sudo 執行即可。工具會把已安裝套件與執行中 kernel 比對 Canonical 的 USN 資料，包含只有 ESM 才有的修補，並列出對應的公告。

### 怎麼知道這台主機是否受某個 CVE 影響？

加上 `--cve CVE-ID` 執行。結果也涵蓋 Ubuntu 還沒修補的 CVE，這部分一般掃描不會列出。見[查詢特定 CVE](#查詢特定-cve)。

### 怎麼一次看所有主機的結果？

先從每台主機收集 JSON 報告，再對那個目錄執行 `ubuntu-sys-audit fleet`。它會依照需要處理的程度列出主機，並列出每個項目出現在哪些主機上。見[彙整多台主機的報告](#彙整多台主機的報告)。

### 怎麼知道哪些主機受某個 CVE 影響？

Ubuntu 已經釋出修補的 CVE，用 `ubuntu-sys-audit fleet reports/ --cve CVE-ID` 就能從現有的掃描報告回答。還沒有修補的 CVE，要先在每台主機上執行 `--cve CVE-ID`，再彙整那些報告。見[查詢所有主機是否受某個 CVE 影響](#查詢所有主機是否受某個-cve-影響)。

### 已經確認過的項目，怎麼讓它不要一直出現？

不是在主機上設定：報告一定會列出全部項目。請寫一份接受清單，交給 `fleet --accept`。那個項目就不再計入，但仍會連同你寫的理由另外列出；之後如果變嚴重，或多了規則沒涵蓋的證據，就會重新出現。見[接受已經決定不處理的項目](#接受已經決定不處理的項目)。

### 主機上多了帳號、SSH 金鑰或連接埠，怎麼發現？

把先前的報告留著，用 `fleet --baseline` 指定。見[和上次掃描比較](#和上次掃描比較)。

### 會檢查用 xcaddy 編譯的 Caddy 嗎？

會。Go 會把 Caddy 版本、編譯用的 Go 版本和所有外掛模組記錄在執行檔裡，工具直接讀取這些資訊，不會執行它；在容器裡執行的 Caddy 也一樣。不是 Ubuntu 套件的版本會比對 Go 漏洞資料庫，所以外掛有漏洞或 Go 版本太舊，也會和 Caddy 本身一起回報。

把自編版複製蓋掉 caddy 套件的 `/usr/bin/caddy`，或用 `caddy upgrade`、`caddy add-package` 換掉它之後，dpkg 仍會把這個檔案記在套件名下，但它已經不是套件的版本了。工具會拿執行檔的版本和 md5sum 比對套件的紀錄，不符就當成另一個版本來檢查，並提醒下次 `apt upgrade` 會換回不含外掛的原版。Caddy 官方的做法是用 `dpkg-divert` 和 `update-alternatives` 把自編版裝在套件旁邊。

### 主機躲在 Cloudflare 後面，IP 還會和網域被對應起來嗎？

會，只要用 IP 連 HTTPS 能拿到真實的憑證。Censys 和 Shodan 會不帶網域名稱連每一個 IPv4 位址，並收錄拿到的憑證，而這張憑證來自預設站台。工具會對每個 HTTPS port 和位址做同樣的握手，憑證上有網域就回報為 High。修法是讓預設站台拒絕這種握手（nginx 1.19.4 以後的 `ssl_reject_handshake on`），或改用 localhost 的自簽憑證。

### 怎麼確認 Ubuntu 上的 nginx 或 PHP 有沒有漏洞？

只比版本號不夠，因為 Ubuntu 會 backport 修補，`nginx 1.18.0` 可能早已修補。apt 套件會比對 Canonical 的 OVAL 資料；自行編譯、官方套件庫或 PPA 的版本則比對 nginx.org 與 php.net 的資料。工具也會回報常見危險設定、webshell 特徵，以及上傳目錄內的 PHP 檔案。

### 能偵測 BPFDoor 嗎？

工具會讀取 packet socket 上的 BPF 過濾器，資料和 `ss -0pb` 相同；過濾器含有已公開的 BPFDoor 特徵值時，會回報為 Critical。使用其他特徵值的變種不會符合這條規則，但持有 packet socket 的非套件程式，以及過濾 53 Port 的不明程序仍會被回報。偽裝成 kernel thread 或系統服務的程序也會被回報。

### 可以在生產環境執行嗎？

掃描是唯讀的，並以低 CPU 優先權與 idle I/O 執行，最多使用 2 個 CPU。kernel 可能載入 `af_packet_diag` 模組，效果和執行 `ss -0` 相同，可以用 `--no-netlink` 關閉。工具也會對本機的 HTTPS port 做 TLS 握手，但不送請求。檔案很多的主機可以用 `--fs-timeout` 限制全機掃描時間，或用 `--skip-fs` 略過。

### 會把主機資訊傳到外面嗎？

不會。工具只用單純的 GET 下載公開的公告資料，不會傳送主機資訊。`--offline` 可以完全不連網。連線對象都列在[設計原則](#設計原則)。

### 無法對外連線的主機也能掃描嗎？

可以。把 Canonical 的 OVAL 檔複製到主機上，再加上 `--offline --oval-file`。詳見[無法對外連線的主機](#無法對外連線的主機)。

### 一定要 root 嗎？

要完整檢查就請用 sudo 執行。沒有 root 也能跑，但讀不到的項目會標示「Not checked」，報告也會提醒你。

### 可以用在 Debian 或其他發行版嗎？

工具只針對上面列出的 Ubuntu 版本開發與驗證。在其他系統上，報告會提醒工具尚未在該系統驗證過。

### 掃描沒發現問題，就代表主機沒被入侵嗎？

不代表。控制 kernel 的 rootkit 可以竄改本機工具看到的任何結果，特徵比對也抓不到客製樣本。懷疑遭入侵時，請從乾淨媒體開機做離線鑑識。詳見[使用限制](#使用限制)。

## 開發

提出修改前請先看 [CONTRIBUTING.md](CONTRIBUTING.md)。每個版本的變更列在 [CHANGELOG.md](CHANGELOG.md)。

```sh
make build   # 編譯到 dist/，並產生 SHA256SUMS
make test    # 單元測試（需要 Docker）
make fuzz    # 同時 fuzz 所有解析主機內容的函式，每個 60 秒（FUZZTIME=5m 可加長）
make e2e     # 每個 Ubuntu 版本都開容器、植入假後門並驗證偵測結果
```

掃描的部分只能在 Linux 上編譯，在 macOS 開發時請把編輯器的 `GOOS` 設為 `linux`，`go build` 與 `go vet` 也要加上 `GOOS=linux`。不加的話，Go 只會編譯 `fleet` 子指令。

`test/e2e/plant.sh` 會建立 UID 0 帳號與 SUID shell，只能在測試容器內執行，腳本也會拒絕在其他環境執行。

## 發布

先用 `go run ./internal/eol/gen` 更新內建的 EOL 日期，再把 CHANGELOG.md 裡 `Unreleased` 底下的項目移到新版本的標題下，例如 `## [0.1.18] - 2026-11-05`，然後一起 commit。接著推送 `v` 開頭的 tag，GitHub Actions 就會編譯 Linux 與 macOS 各兩種架構的執行檔並建立 Release，以那一段作為發佈說明。CHANGELOG 沒有這個版本的話，流程會在編譯前就失敗：

```sh
git tag v0.1.0 && git push origin v0.1.0
```

## 回報資安漏洞

這個工具本身的漏洞請私下回報，不要開公開的 issue，詳見 [SECURITY.md](SECURITY.md)。

## 授權

[MIT](LICENSE)
