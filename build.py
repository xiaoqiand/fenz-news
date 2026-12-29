#!/usr/bin/env python3
"""Fenz News 构建脚本：读安全日报 JSON，生成可直接部署的静态站点。
用法: python3 build.py [--src 日报目录] [--url https://正式域名] [--out 输出目录]
只发布 events；watchlist（待核实线索、内部备注）不会进站。
视频：自动把 ~/fenz-video/video-daily 里最近 N 天的日报视频拷进站内可播放。
红线：发布前删除正文里的「中国」字样。"""
import argparse, glob, hashlib, html, json, pathlib, re, shutil, subprocess
from collections import Counter
from email.utils import format_datetime
from datetime import datetime, timezone, timedelta, date as _date
HERE = pathlib.Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument('--src', default=str(pathlib.Path.home() / 'fenz-video/docs'))
ap.add_argument('--url', default='https://news.fenz.ai')
ap.add_argument('--out', default=str(HERE / 'docs'))          # GitHub Pages 发布目录
ap.add_argument('--cname', default='')                        # 自定义域名；留空则不写 CNAME。DNS 就绪后改回 'news.fenz.ai'
ap.add_argument('--video-src', default=str(pathlib.Path.home() / 'fenz-video/video-daily'))
ap.add_argument('--video-days', type=int, default=30)         # 站内滚动保留最近 N 天视频（Pages 站点有 1GB 硬顶，两语种约 19MB/天）
a = ap.parse_args()

# —— 红线：删除「中国」字样（标准规则；正常情况下日报不含，此处兜底）——
_RED = '中国'
_removed = [0]
def clean(t):
    t = t or ''
    if _RED in t:
        _removed[0] += t.count(_RED)
        t = t.replace(_RED, '')
    return t

# 按标题从上到下匹配，先中先得；分错的写进 overrides.json：{"标题": "分类"}
RULES = [
 ('web3', r'交易所|跨链|钱包|Ledger|代币|合约|Coinbase|Etherscan|ApeChain|Hegic|Hydration|加密货币|窃币|喂价'),
 ('ai', r'AI|Claude|OpenAI|LiteLLM|大模型|MCP|Gemini|PyMilvus|Interpreter|Docker Sandboxes'),
 ('supply', r'投毒|PyPI|npm|构建|GitHub|HashiCorp|Terraform|安装包|下载链接|下载站|签名密钥|发布令牌|CI遭|浏览器扩展'),
 ('vuln', r'漏洞|零日|缺陷|补丁|修复\d*|IIS2Bleed|认证绕过|虚拟机逃逸'),
 ('malware', r'间谍|后门|恶意软件|木马|勒索|RAT|窃密|诈骗|ShinyHunters|Cobalt|假公司|假面试|网军|仿冒|冒充|假验证'),
 ('leak', r'泄露|外泄|数据|护照|访问|记录|信息|密码'),
]
over = HERE / 'overrides.json'
over = json.loads(over.read_text()) if over.exists() else {}
def cat(h):
    return over.get(h) or next((c for c, r in RULES if re.search(r, h)), 'attack')
def score(s):
    s = re.sub(r'(CVSS|v)\s*\d\.[\dx]', '', s or '')
    n = [float(x) for x in re.findall(r'(?<![\d.])(10\.0|\d\.\d)(?![\d.])', s)]
    return max(n) if n else None

items, days = [], []
for f in sorted(glob.glob(a.src + '/安全日报-????-??-??.json')):
    j = json.loads(pathlib.Path(f).read_text())
    days.append(j['date'])
    for i, e in enumerate(j['events']):
        h, num = clean(e['headline'].strip()), (e.get('number') or '').strip()
        cves = list(dict.fromkeys(re.findall(r'CVE-\d{4}-\d+', (e.get('cve') or '') + num)))
        cv = (e.get('cvss') or '').strip()
        if not cv and num.startswith('CVSS'):
            cv = re.sub(r'^CVSS\s*|（通用漏洞评分系统）', '', num)
        if num.startswith('CVSS'): num = ''
        items.append(dict(id='n%s-%s' % (j['date'].replace('-', ''), hashlib.md5(h.encode()).hexdigest()[:5]),
            d=j['date'], top=i == 0, h=h, c=cat(h), what=clean(re.sub(r'（[^（）]*小时前[^（）]*）|^约[^，。]{0,8}小时前，', '', e['what'])), num=clean(num), cve=cves, cv=cv, s=score(cv),
            x=bool(re.search(r'遭利用(?!尝试)|在野(利用|漏洞)|遭大规模利用|零日攻击|漏洞遭|已遭利用', h)),
            why=clean(e.get('why', '')), view=clean(e.get('fenz_view', '')), conf=e.get('confidence') or '',
            src=[u for u in e['sources'] if re.match(r'https?://', u)]))
STOP = {'cisa', 'https', 'json'}
def toks(n):
    return {t.lower() for t in re.findall(r'[A-Za-z][A-Za-z0-9.]{3,}', n['h'])} - STOP | set(re.findall(r'雀巢|失业|捷克|微软|司法部', n['h']))
T = {n['id']: toks(n) for n in items}
for n in items:
    r = [(3 * len(set(n['cve']) & set(m['cve'])) + 2 * len(T[n['id']] & T[m['id']]), m['d'], m['id']) for m in items if m is not n]
    n['rel'] = [i for s, _, i in sorted(r, reverse=True) if s][:4]
items.sort(key=lambda n: n['d'], reverse=True)   # 稳定排序，保留当日重要性次序
assert len({n['id'] for n in items}) == len(items), 'id 冲突'

out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
vdir = out / 'videos'; vdir.mkdir(exist_ok=True)

# —— 视频：扫描 video-daily，最近 N 天、有成片的，拷进 out/videos 并登记 ——
def _dur(p):
    ffp = shutil.which('ffprobe')
    if not ffp: return None
    try:
        r = subprocess.run([ffp, '-v', 'quiet', '-show_entries', 'format=duration',
                            '-of', 'default=nk=1:nw=1', str(p)], capture_output=True, text=True, timeout=30)
        return round(float(r.stdout.strip()))
    except Exception:
        return None
def _first_mp4(d):
    g = sorted(pathlib.Path(d).glob('out/*.mp4')) if pathlib.Path(d).exists() else []
    return g[0] if g else None

cutoff = (_date.today() - timedelta(days=a.video_days)).isoformat()
title_by_day = {n['d']: n['h'] for n in items if n['top']}
vsrc = pathlib.Path(a.video_src)
vids, keep = [], set()
if vsrc.exists():
    for d in sorted(vsrc.glob('riban_????????'), reverse=True):
        stamp = d.name[len('riban_'):]
        if not re.fullmatch(r'\d{8}', stamp): continue
        iso = f'{stamp[:4]}-{stamp[4:6]}-{stamp[6:]}'
        if iso < cutoff: continue
        zh = _first_mp4(d)
        if not zh: continue
        en = _first_mp4(vsrc / f'riban_{stamp}_en')
        cover = d / 'out' / 'cover_9x16.png'
        rec = dict(d=iso, title=title_by_day.get(iso, '安全日报'), dur=_dur(zh))
        zf = f'videos/{stamp}_zh.mp4'; shutil.copy(zh, out / zf); keep.add(zf.split('/')[1]); rec['zh'] = zf
        if en:
            ef = f'videos/{stamp}_en.mp4'; shutil.copy(en, out / ef); keep.add(ef.split('/')[1]); rec['en'] = ef
        if cover.exists():
            cf = f'videos/{stamp}.jpg'
            # 封面转小图：有 ffmpeg 就压成 jpg，否则直接拷 png
            ff = shutil.which('ffmpeg')
            if ff:
                try:
                    subprocess.run([ff, '-y', '-v', 'quiet', '-i', str(cover), '-vf', 'scale=540:-1',
                                    '-q:v', '4', str(out / cf)], timeout=30, check=True)
                except Exception:
                    cf = f'videos/{stamp}.png'; shutil.copy(cover, out / cf)
            else:
                cf = f'videos/{stamp}.png'; shutil.copy(cover, out / cf)
            keep.add(cf.split('/')[1]); rec['cover'] = cf
        vids.append(rec)
# 清理窗口外的旧视频/封面，控制仓库体积
for f in vdir.iterdir():
    if f.is_file() and f.name not in keep:
        f.unlink()

# —— 产物 ——
if a.cname:
    (out / 'CNAME').write_text(a.cname.strip() + '\n')
(out / '.nojekyll').write_text('')   # 关掉 Jekyll，确保 videos/ 等原样托管

E = html.escape
base = a.url.rstrip('/')
BASE = base or 'https://news.fenz.ai'
CATN = {'vuln': '漏洞', 'attack': '网络攻击', 'leak': '数据泄露', 'ai': 'AI 安全', 'web3': 'Web3', 'supply': '供应链', 'malware': '恶意软件'}
md = lambda d: f'{int(d[5:7])}月{int(d[8:])}日'
vmap = {v['d']: v for v in vids}

js = json.dumps(dict(days=days, items=items, vids=vids), ensure_ascii=False, separators=(',', ':')).replace('},{"id"', '},\n{"id"')
(out / 'data.js').write_text('window.FENZ=' + js.replace('<', '\\u003c') + ';\n')

(out / 'feed.json').write_text(json.dumps(dict(version='https://jsonfeed.org/version/1.1', title='Fenz News', language='zh-CN', home_page_url=BASE + '/', feed_url=BASE + '/feed.json',
    items=[dict(id=n['id'], url=f"{BASE}/day/{n['d']}.html#{n['id']}", title=n['h'], content_text=n['what'] + '\n\nFenz 视角：' + n['view'],
                date_published=n['d'] + 'T12:00:00+08:00', tags=[CATN.get(n['c'], n['c'])] + n['cve'], external_url=(n['src'] or [''])[0]) for n in items[:60]]), ensure_ascii=False, indent=1))
rd = lambda d: format_datetime(datetime.strptime(d, '%Y-%m-%d').replace(hour=12, tzinfo=timezone(timedelta(hours=8))))
(out / 'rss.xml').write_text(f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>Fenz News</title><link>{E(BASE)}/</link><description>Fenz.AI 中文安全快讯</description>\n' + '\n'.join(
    f'<item><title>{E(n["h"])}</title><link>{E(BASE)}/day/{n["d"]}.html#{n["id"]}</link><guid isPermaLink="false">{n["id"]}</guid><pubDate>{rd(n["d"])}</pubDate><category>{E(CATN.get(n["c"], n["c"]))}</category><description>{E(n["what"])}</description></item>' for n in items[:60]) + '\n</channel></rss>\n')

# —— agent / 爬虫友好层 ——
daylist = sorted({n['d'] for n in items}, reverse=True)   # 日期降序
(out / 'day').mkdir(exist_ok=True)
DAYCSS = ("body{background:#08070a;color:#f4efe6;font:16px/1.75 -apple-system,BlinkMacSystemFont,'PingFang SC','Noto Sans SC',sans-serif;margin:0}"
 "a{color:#f0b45a;text-decoration:none}a:hover{text-decoration:underline}.wrap{max-width:720px;margin:auto;padding:26px 20px 80px}"
 "header{border-bottom:1px solid #262430;padding-bottom:14px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:baseline;font-size:14px}"
 "h1{font:600 30px/1.25 'Noto Serif SC',Georgia,serif;margin:22px 0 6px}.lead{color:#b4ab98}"
 "article{border-top:1px solid #262430;padding:22px 0}h2{font-size:21px;margin:0 0 8px;line-height:1.4}"
 ".m{font-size:13.5px;color:#857c6d;margin-bottom:8px}.cat{color:#f0b45a;font-weight:600}.hot{color:#ff7a5c;font-weight:700}"
 "p{margin:8px 0;color:#cfc6b4}.k{color:#f0b45a;font-weight:600;font-size:13px;letter-spacing:.06em;text-transform:uppercase}"
 ".view{border-left:2px solid #f0b45a;background:#111015;padding:10px 14px;border-radius:0 10px 10px 0;margin:10px 0}"
 ".src a{display:block;padding:4px 0}.vid{margin:10px 0}.vid video{width:280px;max-width:100%;border-radius:12px;background:#000}"
 "nav.pn{display:flex;justify-content:space-between;border-top:1px solid #262430;padding-top:16px;margin-top:24px;font-size:14px}"
 "footer{color:#857c6d;font-size:13px;border-top:1px solid #262430;margin-top:24px;padding-top:14px}")

def day_html(d):
    evs = [n for n in items if n['d'] == d]
    i = daylist.index(d)
    newer = daylist[i - 1] if i > 0 else None
    older = daylist[i + 1] if i + 1 < len(daylist) else None
    lead = evs[0]['what'][:140] if evs else ''
    ld = {"@context": "https://schema.org", "@type": "CollectionPage", "name": f"{d} 安全日报", "url": f"{BASE}/day/{d}.html", "inLanguage": "zh-CN",
          "isPartOf": {"@type": "WebSite", "name": "Fenz News", "url": BASE + "/"},
          "hasPart": [{"@type": "NewsArticle", "headline": n['h'], "datePublished": d + "T12:00:00+08:00", "inLanguage": "zh-CN",
                       "articleSection": CATN.get(n['c'], n['c']), "description": n['what'], "url": f"{BASE}/day/{d}.html#{n['id']}",
                       "keywords": ", ".join([CATN.get(n['c'], n['c'])] + n['cve']),
                       "isBasedOn": n['src'], "author": {"@type": "Organization", "name": "Fenz.AI"},
                       "publisher": {"@type": "Organization", "name": "Fenz.AI", "url": "https://www.fenz.ai"}} for n in evs]}
    v = vmap.get(d)
    parts = [f'<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>{E(d)} 安全日报 · 今日{len(evs)}事 | Fenz News</title>',
             f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="{E(d)} 安全事件日报：{E(lead)}">',
             f'<link rel="canonical" href="{BASE}/day/{d}.html"><meta name="robots" content="index,follow">',
             f'<meta property="og:title" content="{E(d)} 安全日报 | Fenz News"><meta property="og:type" content="article"><meta property="og:url" content="{BASE}/day/{d}.html">',
             f'<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False).replace("<", chr(92) + "u003c")}</script>',
             f'<style>{DAYCSS}</style></head><body><div class="wrap">',
             f'<header><a href="../"><b>Fenz News</b> 安全快讯</a><span>Fenz.AI 出品</span></header>',
             f'<h1>{E(d)} 安全日报</h1><p class="lead">当天收录 {len(evs)} 起安全事件，每条附来源与 Fenz 审计视角。</p>']
    if v:
        src = v.get('zh') or v.get('en')
        poster = (' poster="../' + E(v['cover']) + '"') if v.get('cover') else ''
        parts.append('<div class="vid"><div class="k">视频解读</div><video controls preload="none"' + poster + ' src="../' + E(src) + '"></video></div>')
    for n in evs:
        parts.append(f'<article id="{n["id"]}"><div class="m"><span class="cat">{E(CATN.get(n["c"], n["c"]))}</span>'
                     + (' · <span class="hot">已遭利用</span>' if n['x'] else '')
                     + (f' · CVSS {n["s"]:.1f}' if n['s'] else '')
                     + (f' · {E(n["cve"][0])}' + (f' 等{len(n["cve"])}个' if len(n['cve']) > 1 else '') if n['cve'] else '') + '</div>')
        parts.append(f'<h2>{E(n["h"])}</h2><p>{E(n["what"])}</p>')
        if n['num']:
            parts.append(f'<p><b>{E(n["num"])}</b></p>')
        if n['why']:
            parts.append(f'<p><span class="k">和你有什么关系</span><br>{E(n["why"])}</p>')
        if n['view']:
            parts.append(f'<div class="view"><span class="k">Fenz 视角</span><br>{E(n["view"])}</div>')
        if n['src']:
            parts.append('<div class="src"><span class="k">来源</span>' + ''.join(f'<a href="{E(u)}" rel="nofollow noopener" target="_blank">{E(u)}</a>' for u in n['src']) + '</div>')
        parts.append('</article>')
    pn = '<nav class="pn">' + (f'<a href="{older}.html">← {md(older)}</a>' if older else '<span></span>') + (f'<a href="{newer}.html">{md(newer)} →</a>' if newer else '<span></span>') + '</nav>'
    parts.append(pn + '<footer>内容由 AI 辅助整理自公开来源，事件可能有后续更新，请以原始来源和厂商公告为准。视频为 AI 生成。 · <a href="../">返回首页</a> · <a href="../llms.txt">llms.txt</a></footer></div></body></html>')
    return ''.join(parts)

for d in daylist:
    (out / 'day' / f'{d}.html').write_text(day_html(d))
# 清理窗口外残留的旧日报页（理论上日期只增不减，稳妥起见保留全部；此处不删）

# sitemap.xml
sm = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemap.org/schemas/sitemap/0.9">'.replace('sitemap.org', 'sitemaps.org')]
sm.append(f'<url><loc>{BASE}/</loc><lastmod>{daylist[0]}</lastmod><changefreq>daily</changefreq><priority>1.0</priority></url>')
for d in daylist:
    sm.append(f'<url><loc>{BASE}/day/{d}.html</loc><lastmod>{d}</lastmod></url>')
sm.append('</urlset>')
(out / 'sitemap.xml').write_text('\n'.join(sm))

# robots.txt —— 欢迎主流 AI 抓取器
bots = ['GPTBot', 'OAI-SearchBot', 'ChatGPT-User', 'ClaudeBot', 'Claude-Web', 'anthropic-ai', 'PerplexityBot', 'Perplexity-User',
        'Google-Extended', 'Googlebot', 'Applebot', 'Applebot-Extended', 'Bingbot', 'CCBot', 'Bytespider', 'Amazonbot', 'cohere-ai', 'Meta-ExternalAgent']
robo = '\n\n'.join(f'User-agent: {b}\nAllow: /' for b in bots) + '\n\nUser-agent: *\nAllow: /\n\n' + f'Sitemap: {BASE}/sitemap.xml\n'
(out / 'robots.txt').write_text(robo)

# llms.txt（简版索引）+ llms-full.txt（全量语料）
L = [f'# Fenz News（{BASE}）', '',
     '> Fenz.AI 出品的中文网络安全快讯：每日汇集漏洞、数据泄露、网络攻击、供应链、AI 与 Web3 安全事件，每条附原始来源与 Fenz 审计视角，并配每日视频解读。内容由 AI 辅助整理自公开来源，事件可能有后续更新，请以原始来源和厂商公告为准。',
     '', f'- 收录事件：{len(items)} 条，覆盖 {days[0]} 至 {days[-1]}', f'- 全量语料：{BASE}/llms-full.txt', f'- 站点地图：{BASE}/sitemap.xml', f'- RSS：{BASE}/rss.xml ｜ JSON Feed：{BASE}/feed.json',
     '', '## 每日日报（永久链接）', '']
for d in daylist:
    evs = [n for n in items if n['d'] == d]
    L.append(f'- [{d} 安全日报（{len(evs)} 事）]({BASE}/day/{d}.html)：{evs[0]["h"] if evs else ""}')
L += ['', '## 关于 Fenz.AI', '', 'Fenz.AI 为智能合约、AI 代理与应用提供安全审计。了解审计服务：https://www.fenz.ai']
(out / 'llms.txt').write_text('\n'.join(L) + '\n')

F = [f'# Fenz News 全量语料（{BASE}）', '', f'收录 {len(items)} 条，{days[0]} 至 {days[-1]}。内容由 AI 辅助整理自公开来源，请以原始来源为准。', '']
for d in daylist:
    F.append(f'\n## {d} 安全日报（{BASE}/day/{d}.html）\n')
    for n in [x for x in items if x['d'] == d]:
        tags = CATN.get(n['c'], n['c']) + ('｜已遭利用' if n['x'] else '') + (f'｜CVSS {n["s"]:.1f}' if n['s'] else '') + (f'｜{"、".join(n["cve"])}' if n['cve'] else '')
        F.append(f'### {n["h"]}')
        F.append(f'- 分类：{tags}')
        F.append(f'- 事件：{n["what"]}')
        if n['why']:
            F.append(f'- 和你有什么关系：{n["why"]}')
        if n['view']:
            F.append(f'- Fenz 视角：{n["view"]}')
        if n['src']:
            F.append('- 来源：' + ' ; '.join(n['src']))
        F.append('')
(out / 'llms-full.txt').write_text('\n'.join(F) + '\n')

# —— 首页注入：JSON-LD / noscript / 归档链接 ——
site_ld = {"@context": "https://schema.org", "@graph": [
    {"@type": "WebSite", "name": "Fenz News", "alternateName": "Fenz.AI 安全快讯", "url": BASE + "/", "inLanguage": "zh-CN",
     "description": "Fenz.AI 出品的中文网络安全快讯与每日视频解读。", "publisher": {"@type": "Organization", "name": "Fenz.AI", "url": "https://www.fenz.ai"}},
    {"@type": "ItemList", "name": "最新安全事件", "itemListElement": [
        {"@type": "ListItem", "position": i + 1, "url": f"{BASE}/day/{n['d']}.html#{n['id']}", "name": n['h']} for i, n in enumerate(items[:30])]}]}
ld_tag = f'<script type="application/ld+json">{json.dumps(site_ld, ensure_ascii=False).replace("<", chr(92) + "u003c")}</script>'
ns_items = [n for n in items if n['d'] == daylist[0]]
noscript = (f'<h1>Fenz News 安全快讯</h1><p>Fenz.AI 出品的中文网络安全快讯与每日视频解读。以下为 {daylist[0]} 最新事件，完整归档见下方链接。</p><ul>'
            + ''.join(f'<li><a href="day/{n["d"]}.html#{n["id"]}">{E(n["h"])}</a>（{E(CATN.get(n["c"], n["c"]))}）</li>' for n in ns_items)
            + '</ul><p>全部日报：<a href="sitemap.xml">站点地图</a> · <a href="llms.txt">llms.txt</a> · <a href="rss.xml">RSS</a></p>')
days_nav = '<b>日报归档</b>' + ''.join(f'<a href="day/{d}.html">{md(d)}</a>' for d in daylist)
tpl = (HERE / 'index.html').read_text()
tpl = tpl.replace('<!--LD-->', ld_tag).replace('<!--NOSCRIPT-->', noscript).replace('<!--DAYS-->', days_nav)
(out / 'index.html').write_text(tpl)

print(len(items), '条', days[0], '→', days[-1], dict(Counter(n['c'] for n in items)), '| 视频', len(vids), '期',
      '| 日报页', len(daylist), '| 删「中国」', _removed[0], '处')
