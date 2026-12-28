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
ap.add_argument('--cname', default='news.fenz.ai')            # 自定义域名；留空则不写 CNAME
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
shutil.copy(HERE / 'index.html', out / 'index.html')
if a.cname:
    (out / 'CNAME').write_text(a.cname.strip() + '\n')
(out / '.nojekyll').write_text('')   # 关掉 Jekyll，确保 videos/ 等原样托管

js = json.dumps(dict(days=days, items=items, vids=vids), ensure_ascii=False, separators=(',', ':')).replace('},{"id"', '},\n{"id"')
(out / 'data.js').write_text('window.FENZ=' + js.replace('<', '\\u003c') + ';\n')
base = a.url.rstrip('/')
(out / 'feed.json').write_text(json.dumps(dict(version='https://jsonfeed.org/version/1.1', title='Fenz News', language='zh-CN',
    items=[dict(id=n['id'], url=f"{base}/#{n['id']}", title=n['h'], content_text=n['what'] + '\n\nFenz 视角：' + n['view'],
                date_published=n['d'] + 'T12:00:00+08:00', tags=[n['c']] + n['cve'], external_url=(n['src'] or [''])[0]) for n in items[:60]]), ensure_ascii=False, indent=1))
E = html.escape
rd = lambda d: format_datetime(datetime.strptime(d, '%Y-%m-%d').replace(hour=12, tzinfo=timezone(timedelta(hours=8))))
(out / 'rss.xml').write_text(f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>Fenz News</title><link>{E(base or "https://www.fenz.ai")}</link><description>安全快讯</description>\n' + '\n'.join(
    f'<item><title>{E(n["h"])}</title><link>{E(base)}/#{n["id"]}</link><guid isPermaLink="false">{n["id"]}</guid><pubDate>{rd(n["d"])}</pubDate><description>{E(n["what"])}</description></item>' for n in items[:60]) + '\n</channel></rss>\n')
print(len(items), '条', days[0], '→', days[-1], dict(Counter(n['c'] for n in items)), '| 视频', len(vids), '期', '| 删「中国」', _removed[0], '处')
