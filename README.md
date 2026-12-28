# Fenz News（news.fenz.ai）

Fenz.AI 出品的中文安全快讯站，纯静态、每日自动更新。

## 数据来源
- 快讯：本机 `~/fenz-video/docs/安全日报-*.json`（只发布 events，watchlist 不进站）
- 视频：本机 `~/fenz-video/video-daily/riban_*/out/*.mp4`，站内滚动保留最近 30 天

## 构建
```
python3 build.py            # 产物在 docs/（GitHub Pages 发布目录）
python3 build.py --url https://news.fenz.ai
```
- 分类规则见 `build.py` 的 RULES；个别分错的写进 `overrides.json`。
- 红线：构建时自动删除正文里的「中国」字样。

## 部署
- GitHub Pages：main 分支 `/docs` 目录，自定义域名 `news.fenz.ai`（见 `docs/CNAME`）。
- 自动更新：挂在每日安全视频流水线末尾，做完日报+视频即 `build.py` + 推送。
