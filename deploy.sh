#!/bin/bash
# Fenz News 构建并部署到 GitHub Pages（main 分支 /docs）。
# 可重复、幂等调用：无改动则跳过提交。由每日视频流水线末尾调用，也可手动跑。
set -uo pipefail
cd "$(dirname "$0")" || exit 1
PY=/opt/anaconda3/bin/python3; command -v "$PY" >/dev/null 2>&1 || PY=python3

"$PY" build.py || { echo "news: build 失败" >&2; exit 1; }

git add -A || exit 1
if git diff --cached --quiet; then
  echo "news: 无变化，跳过提交"
  exit 0
fi
git commit -q -m "更新 $(date +%F)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>" || { echo "news: commit 失败" >&2; exit 1; }
git push -q origin main || { echo "news: push 失败（已本地提交，下次会补推）" >&2; exit 1; }
echo "news: 已部署 $(date +%F)"
