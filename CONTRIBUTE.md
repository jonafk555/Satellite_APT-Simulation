# Contributing

## 分支策略

從 `main` 切分支開工，不直接 push 到 `main`。

分支名稱隨意。 但建議用 prefix 區分用途，例如：

| Prefix  | 用途                  | 範例                        |
| ------- | --------------------- | --------------------------- |
| `feat/` | 新增功能              | `feat/detection-model-v2`   |
| `fix/`  | 修正                  | `fix/packet-parser-bug`     |
| `note/` | Research note         | `note/sagin-attack-surface` |
| `exp/`  | 實驗（不強制 review） | `exp/gpt4-log-classify`     |

## Commit Conversion

遵循 [Conventional Commits](https://www.conventionalcommits.org/) 規範：

```
<type>[optional scope]: <description>

[optional body]
```

| Type       | 用途                  |
| ---------- | --------------------- |
| `feat`     | 新增功能              |
| `fix`      | 修正 bug              |
| `docs`     | 文書 / research notes |
| `refactor` | 重構                  |
| `exp`      | 實驗                  |
| `chore`    | 維護（依賴、CI 等）   |

範例：`feat: add research-note/20260203.md`

## Pull Request

1. 開 PR，說明**目的**和**內容概述**。
2. 經過至少 1 人 review 通過後 merge。
3. Merge 後刪除分支（`exp/` 除外，留存參考）。

## 注意事項

- 敏感資訊（API key、密碼等）不能 commit，用 `.env`。
- 大型文件（> 10 MB）放外部存儲，附連接。
- 引用論文或報告請附來源。
- 疑問開 [Issue](https://github.com/ntust-im-labyrinth/saginth/issues) 來說明。
