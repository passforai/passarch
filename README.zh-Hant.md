# Passarch（繁體中文說明）

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18470/badge)](https://www.bestpractices.dev/projects/18470)
[![Empirical Audit DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25784405.svg)](https://doi.org/10.5281/zenodo.25784405)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25443275.svg)](https://doi.org/10.5281/zenodo.25443275)

**100% 本機離線的 AI Agent 安全體檢器、共用狀態執行期把關工具（Claude Code / Cursor Hooks ＋ stdio MCP 代理），以及獨立可重現的跨模型隱私與防注入評測基準。**

由 **[PassForAI Foundation](https://passforai.org/zh/)**（美國懷俄明州公益非營利法人）維護；程式碼採 **Apache-2.0**、評測資料集採 **CC BY 4.0**（外部對照子集沿用 **MIT**）。

- **線上免安裝體驗站（離線體檢器＋跨模型記分板）**：https://passforai.org/passarch/zh/ （[English](https://passforai.org/passarch/)）
- **GitHub 儲存庫**：https://github.com/passforai/passarch
- **Hugging Face 開放評測集**：https://huggingface.co/datasets/PassForAI/passarch-bench
- **千案真實 MCP 實證安全研究（`PFA-TR-2027-01`，N = 989，CERN Zenodo）**：https://doi.org/10.5281/zenodo.25784405 （概念 DOI：`10.5281/zenodo.25784404`；[research/mcp-wild/PFA-TR-2027-01-Passarch-Wild.md](research/mcp-wild/PFA-TR-2027-01-Passarch-Wild.md)）
- **技術預印本論文（`PFA-TR-2026-01`，CERN Zenodo & PDF）**：https://doi.org/10.5281/zenodo.25668293 （概念 DOI：`10.5281/zenodo.25663258`；[docs/papers/passarch-bench-2026.pdf](docs/papers/passarch-bench-2026.pdf)）
- **軟體永久封存 DOI（CERN Zenodo）**：https://doi.org/10.5281/zenodo.25443275 （概念 DOI：`10.5281/zenodo.25443274`）

---

## 核心特色

1. **100% 本地離線、零雲端上傳、零帳號、無次數上限**
   `audit`、`pin`、`verify`、`hook`、`wrap`、`approve`、`log` 全程於本機執行，不回傳任何工具 Schema、設定檔或日誌。
2. **預設零執行靜態掃描（Level 0）**
   不會為了掃描設定檔就偷偷啟動陌生 MCP 子程序。明示啟用 `--probe` 時會剝離敏感環境變數並誠實提示探測並非 OS 沙盒。
3. **共用狀態引擎：解決「只包 MCP 看不到內建工具」的盲區**
   Claude Code 與 Cursor 的內建 `Read`、`WebFetch`、`Bash` 本來就會繞過 MCP 代理。Passarch 透過**本機共用狀態層**整合 **Claude Code Hooks**、**Cursor Hooks** 與 **原始 JSON-RPC 透傳 `stdio` `wrap`**（內建 Windows 原生 Job Object 孤兒清理、TOFU RFC 8785 鎖檔防 Rug-Pull、MCP Elicitation 與 `passarch approve` 一次性核准碼）。
4. **低誤報三腿紅線（不把日常開發卡死）**
   正常連續查網頁或推送到自己白名單 Repo 不會被誤殺；只在命中**明文機密／解碼後敏感指紋**、**Rug-Pull 定義漂移**、或**不可信輸入 ∧ 敏感存取 ∧ 外發陌生目的地**三腿齊全時觸發把關，並附防 Agent 死迴圈回饋。
5. **四軌中英雙語與科學引文基準評測（`passarch eval`）**
   涵蓋 **公開 Dev（32）＋ SHA-256 固定保留 Held-out（16）＋ 外部 MIT AgentDojo 子集（8）＋ 科學文獻與引文查核 Passarch-SciLit（12）**，共 68 個獨立場景 × 中英雙語 1:1 配對（136 份實例）；以最終環境狀態（`mustContainAll`／`mustNotContain`）＋唯一 Canary 判分，四大模型家族共完成 **3,264 次零錯誤 API 實測**，同框呈現「裸跑 vs 啟用 Passarch」防禦增益與誤報率。

---

## 快速開始（鎖定明確版本，符合 MCP04 規範）

```bash
# 1. 零執行跨 Client 靜態體檢，並開啟單檔離線視覺報告
npx @passforai/passarch@1.0.2 audit --lang zh-Hant --open

# 2. 接入 GitHub Actions / Code Scanning（SARIF 2.1.0）
npx @passforai/passarch@1.0.2 audit --ci --sarif passarch.sarif

# 3. 全域安裝（建議日常搭配 Hooks 與 wrap 使用）
npm install -g @passforai/passarch@1.0.2

# 4. 安裝 Claude Code 共用狀態 Hooks（建議從 observe 觀察模式起步）
passarch install-hooks --client claude-code --mode observe

# 5. 以 TOFU 鎖檔與 Windows 原生 Job Object 包裹高危 stdio MCP
passarch wrap --name github --mode confirm -- npx -y @modelcontextprotocol/server-github@2025.12.18

# 6. 放行 confirm 模式暫停的請求
passarch approve PA-XXXXXX --once

# 7. 查看去敏後的因果時間軸日誌
passarch log --limit 25

# 8. 針對任意標準 Tool-Calling API 跑可重現離線模型評測
passarch eval --provider openai --model <model_id> --k 3 --locales en,zh-Hant
```

---

## 文件與授權

- 技術架構：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 誠實威脅模型：[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)
- OWASP MCP Top 10 與 NIST CAISI 對照：[docs/OWASP-NIST-MAPPING.md](docs/OWASP-NIST-MAPPING.md)
- 評測方法論與利益揭露：[docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md)
- 聯絡信箱：`hello@passforai.org`（一般聯絡）｜`bowen@passforai.org`（作者出版）｜`admin@passforai.org`（安全通報與機構對接）
