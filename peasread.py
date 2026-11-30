#!/usr/bin/env python3
"""peasread - read linPEAS / winPEAS output like a human, on the OSCP.

The official PEASS-ng parsers (parsers/peas2json.py + json2html.py) break on real
captures:
  * peas2json opens the file as strict UTF-8, so it crashes on
      - real linPEAS output (it dumps raw bytes from files and browser DBs),
      - PowerShell `>` captures (UTF-16 with a BOM),
      - cmd.exe `>` captures (CP437 box characters);
  * it only knows the box headers, so winPEAS.ps1 output (`====||` headers)
    comes back as an empty {} with every finding silently dropped;
  * repeated section titles overwrite each other;
  * json2html pulls jQuery and Bootstrap from CDNs, so the report breaks offline.

peasread fixes those and puts triage first:
  [95%]  red-on-yellow = PEAS's "95% a privesc vector"
  [RED]  red            = PEAS's "you should take a look"

Usage:
  peasread wp.txt              triage on screen + wp.clean.txt / wp.json / wp.html
  peasread wp.txt -o ~/loot    write the reports somewhere else
  peasread wp.txt --top 60     show more [RED] findings on screen
"""
import argparse
import html
import json
import os
import re
import sys

__version__ = "1.0"

CSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')          # every ANSI control sequence
SGR = re.compile(r'\x1b\[([0-9;]*)m')                    # colour / style sequences
BARE_SGR = re.compile(r'\[(\d{1,3}(?:;\d{1,3})*)m')      # colour codes whose ESC byte was lost

# Box headers (linPEAS, macPEAS, winPEAS.exe), checked in upstream's order.
BOX_MAIN, BOX_SUB, BOX_SUB3, BOX_INFO = '══════════════╣', '╔══════════╣', '══╣', '╚ '
# winPEAS.ps1 headers:  ====||SYSTEM INFORMATION ||====   and   =========|| WINDOWS HOTFIXES
PS1_MAIN = re.compile(r'^\s*={10,}\|\|\s*(.+?)\s*\|\|\s*={3,}\s*$')
PS1_SUB = re.compile(r'^\s*={5,}\|\|\s*(.+?)\s*$')
BOX_CHARS = '═╔╗╚╝╠╣║'

FG = {30: 'dark', 31: 'red', 32: 'green', 33: 'yellow', 34: 'blue', 35: 'magenta',
      36: 'cyan', 37: 'grey', 90: 'dark', 91: 'red', 92: 'green', 93: 'yellow',
      94: 'blue', 95: 'magenta', 96: 'cyan', 97: 'white'}
# Colour names from the upstream JSON schema, so the official json2html still renders our JSON.
UPSTREAM = {'crit': 'REDYELLOW', 'red': 'RED', 'green': 'GREEN', 'yellow': 'YELLOW',
            'blue': 'BLUE', 'magenta': 'MAGENTA', 'cyan': 'CYAN', 'grey': 'LIGHT_GREY',
            'white': 'LIGHT_GREY', 'dark': 'DARKGREY'}
TAG = {'95%': '[95%]', 'red': '[RED]'}
PRE = 'Preamble (banner & legend)'
NO_HEADERS = 'Output (no section headers found)'


# --------------------------------------------------------------------- decoding
def read_text(path):
    """Decode any PEAS capture. Returns (text, how it was decoded)."""
    with open(path, 'rb') as f:
        data = f.read()
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return data.decode('utf-16', 'replace'), 'UTF-16 with BOM (PowerShell `>` capture)'
    if data[:3] == b'\xef\xbb\xbf':
        return data[3:].decode('utf-8', 'replace'), 'UTF-8 with BOM'
    head = data[:4096]
    if head and head.count(b'\x00') > len(head) // 4:
        return data.decode('utf-16-le', 'replace'), 'UTF-16-LE, no BOM'
    try:
        return data.decode('utf-8'), 'UTF-8'
    except UnicodeDecodeError:
        pass
    # Not clean UTF-8. Real linPEAS output is UTF-8 with stray bytes from files it dumped;
    # a cmd.exe `>` capture is the OEM codepage. The box characters tell the two apart,
    # and guessing wrong would mangle every header, so never fall back blindly.
    if data.count(b'\xcd\xcd\xcd') > data.count(b'\xe2\x95\x90'):
        return data.decode('cp437', 'replace'), 'CP437 (cmd.exe `>` capture)'
    text = data.decode('utf-8', 'replace')
    return text, 'UTF-8 (%d invalid bytes replaced)' % text.count('�')


def restore_lost_escapes(text):
    """Some copy/paste paths drop the ESC byte and leave '[1;31m' in the text."""
    if '\x1b' in text or len(BARE_SGR.findall(text)) < 20:
        return text, False
    return BARE_SGR.sub(lambda m: '\x1b[' + m.group(1) + 'm', text), True


def strip_ansi(s):
    return CSI.sub('', s).replace('\x1b', '').replace('\r', '')


# --------------------------------------------------------------------- colours
def sgr_class(params, current):
    """Colour class after an SGR sequence, given the class before it."""
    nums = [int(x) for x in params.split(';') if x.isdigit()] or [0]
    fg = bg = None
    reset = False
    for n in nums:
        if n == 0:
            fg = bg = None
            reset = True
        elif n in FG:
            fg = n
        elif 40 <= n <= 47 or 100 <= n <= 107:
            bg = n
    if fg is None and bg is None:
        return None if reset else current          # bold/italic alone keeps the colour
    if fg in (31, 91) and bg in (43, 103):
        return 'crit'                               # PEAS RED/YELLOW = 95% privesc vector
    return FG.get(fg, current)


def segments(raw):
    """Split a raw line into (colour class, plain text) runs."""
    out, cls, pos = [], None, 0
    for m in SGR.finditer(raw):
        if m.start() > pos:
            out.append((cls, strip_ansi(raw[pos:m.start()])))
        cls = sgr_class(m.group(1), cls)
        pos = m.end()
    out.append((cls, strip_ansi(raw[pos:])))
    return [(c, t) for c, t in out if t]


def severity(segs):
    classes = {c for c, t in segs if t.strip()}
    if 'crit' in classes:
        return '95%'
    if 'red' in classes:
        return 'red'
    return None


def colors_of(segs):
    """Upstream-style {COLOUR: [coloured strings]} (first colour wins, like upstream)."""
    out, seen = {}, set()
    for cls, text in segs:
        text = text.strip()
        if not cls or not text or text in seen:
            continue
        seen.add(text)
        out.setdefault(UPSTREAM[cls], []).append(text)
    return out


ATTACK_IDS = re.compile(r'\s*\(T\d{4}(?:\.\d{3})?(?:\s*,\s*T\d{4}(?:\.\d{3})?)*\)')


def clean_title(s):
    s = strip_ansi(s)
    for c in BOX_CHARS:
        s = s.replace(c, '')
    s = ATTACK_IDS.sub('', s)        # winPEAS stuffs MITRE ATT&CK id blobs in titles - noise in the path
    return s.strip() or '(untitled)'


# --------------------------------------------------------------------- parsing
class Tree:
    """Upstream JSON shape: {title: {sections, lines, infos}}, at most 3 levels."""

    def __init__(self):
        self.root = {}
        self.nodes = [None, None, None]
        self.names = [None, None, None]
        self.cur = None
        self.flat = []                       # (section path, line entry) for triage

    @staticmethod
    def _unique(parent, title):
        # Upstream overwrites a repeated title and loses the earlier section.
        if title not in parent:
            return title
        i = 2
        while '%s (%d)' % (title, i) in parent:
            i += 1
        return '%s (%d)' % (title, i)

    def open(self, level, title):
        if level == 1:
            parent = self.root
        elif level == 2:
            if self.nodes[0] is None:
                self.open(1, PRE)
            parent = self.nodes[0]['sections']
        else:
            base = self.nodes[1] or self.nodes[0]
            if base is None:
                self.open(1, PRE)
                base = self.nodes[0]
            parent = base['sections']
        title = self._unique(parent, title)
        node = {'sections': {}, 'lines': [], 'infos': []}
        parent[title] = node
        i = level - 1
        self.nodes[i], self.names[i] = node, title
        for j in range(i + 1, 3):
            self.nodes[j] = self.names[j] = None
        self.cur = node

    def path(self):
        return tuple(n for n in self.names if n)

    def info(self, text):
        if self.cur is None:
            self.open(1, PRE)
        self.cur['infos'].append(text)

    def line(self, entry):
        if self.cur is None:
            self.open(1, PRE)
        self.cur['lines'].append(entry)
        self.flat.append((self.path(), entry))


def parse(text):
    tree = Tree()
    stats = {'box': 0, 'ps1': 0, 'lines': 0, 'colored': 0}
    for raw in text.split('\n'):
        raw = raw.rstrip('\r')
        clean = strip_ansi(raw)
        stripped = clean.strip()
        if not stripped:
            continue
        if BOX_MAIN in clean:
            tree.open(1, clean_title(clean))
            stats['box'] += 1
        elif BOX_SUB in clean:
            tree.open(2, clean_title(clean))
            stats['box'] += 1
        elif BOX_SUB3 in clean:
            tree.open(3, clean_title(clean))
            stats['box'] += 1
        elif stripped.startswith(BOX_INFO):
            tree.info(clean_title(clean))
        else:
            m = PS1_MAIN.match(clean)
            if m:
                tree.open(1, m.group(1))
                stats['ps1'] += 1
                continue
            m = PS1_SUB.match(clean)
            if m:
                tree.open(2, m.group(1))
                stats['ps1'] += 1
                continue
            segs = segments(raw)
            sev = severity(segs)
            stats['lines'] += 1
            if any(c for c, _ in segs):
                stats['colored'] += 1
            tree.line({'raw_text': raw, 'clean_text': clean.rstrip(),
                       'colors': colors_of(segs), 'severity': sev})
    if not (stats['box'] or stats['ps1']) and PRE in tree.root:
        # No headers at all: it's not a preamble, it's the whole output.
        tree.root = {NO_HEADERS: tree.root.pop(PRE)}
        tree.flat = [((NO_HEADERS,) + p[1:], e) for p, e in tree.flat]
    return tree, stats


def triage(tree, stats):
    has_headers = bool(stats['box'] or stats['ps1'])
    crit, red, seen = [], [], set()
    for path, e in tree.flat:
        if has_headers and path and path[0] == PRE:
            continue                         # the colour legend lives here: not findings
        sev = e['severity']
        if not sev:
            continue
        key = (sev, e['clean_text'].strip())
        if key in seen:
            continue
        seen.add(key)
        (crit if sev == '95%' else red).append((path, e))
    return crit, red


def detect_tool(text):
    head = strip_ansi(text[:60000]).lower()
    for name, label in (('winpeas', 'winPEAS'), ('macpeas', 'macPEAS'), ('linpeas', 'linPEAS')):
        if name in head:
            return label
    return 'PEAS'


def describe_format(stats):
    if stats['box'] and stats['ps1']:
        return 'mixed box + ====|| headers'
    if stats['box']:
        return 'box headers (linPEAS / winPEAS.exe / macPEAS)'
    if stats['ps1']:
        return 'winPEAS.ps1 (====|| headers)'
    return 'no section headers found - kept as one block'


def warnings_for(stats, restored):
    w = []
    if restored:
        w.append("Colour codes had lost their ESC byte (copy/paste?) - restored them.")
    if stats['lines'] and not stats['colored']:
        w.append("No colour codes in this capture, so severity triage is OFF. winPEAS.exe: "
                 "don't pass `notcolor`. winPEAS.ps1 never writes colours to a file - read "
                 "the clean text and search it.")
    if stats['lines'] < 40 and not stats['box']:
        w.append("Capture looks almost empty. winPEAS.ps1 prints with Write-Host, which `>` "
                 "does not capture - re-run it as:  .\\winPEAS.ps1 *> wp.txt")
    return w


# --------------------------------------------------------------------- outputs
def count_sections(node_map):
    n = 0
    for node in node_map.values():
        n += 1 + count_sections(node['sections'])
    return n


def fmt_path(path):
    return ' > '.join(path)


def write_text(dest, meta, tree, crit, red):
    out = []
    o = out.append
    o('peasread %s - %s' % (__version__, meta['input']))
    o('Tool: %s   Format: %s   Encoding: %s' % (meta['tool'], meta['format'], meta['encoding']))
    o('Sections: %d   Lines: %d   Coloured: %d' % (meta['sections'], meta['lines'], meta['colored']))
    o("Tags:  [95%] red-on-yellow = 95% privesc vector    [RED] = take a look")
    o("Quick: grep -F '[95%%]' %s      grep -F '[RED]' %s" % (meta['name'], meta['name']))
    for w in meta['warnings']:
        o('!! ' + w)
    o('')
    o('=' * 30 + ' TOP FINDINGS ' + '=' * 30)
    if not crit and not red:
        o('(none tagged)' if meta['colored'] else '(no colour codes - severity unknown)')
    for path, e in crit + red:
        o('%s %s :: %s' % (TAG[e['severity']], fmt_path(path), e['clean_text'].strip()))
    o('')
    o('=' * 30 + ' FULL OUTPUT ' + '=' * 31)

    def walk(node_map, depth):
        for title, node in node_map.items():
            mark = {0: '\n######## %s ########', 1: '\n==== %s ====', 2: '\n-- %s --'}[min(depth, 2)]
            o(mark % title)
            for e in node['lines']:
                o('%-6s%s' % (TAG.get(e['severity'], ''), e['clean_text']))
            for i in node['infos']:
                o('      -> ' + i)
            walk(node['sections'], depth + 1)

    walk(tree.root, 0)
    with open(dest, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out) + '\n')


def _line_html(e):
    parts = []
    for cls, text in segments(e['raw_text']):
        t = html.escape(text)
        parts.append('<span class="%s">%s</span>' % (cls, t) if cls else t)
    sev = e['severity']
    badge = ('<b class="tag t95">95%</b>' if sev == '95%' else
             '<b class="tag tred">RED</b>' if sev == 'red' else '')
    return '<div class="ln%s">%s%s</div>' % (' hit' if sev else '', badge, ''.join(parts))


def _subtree_hits(node):
    c = sum(1 for e in node['lines'] if e['severity'] == '95%')
    r = sum(1 for e in node['lines'] if e['severity'] == 'red')
    for child in node['sections'].values():
        cc, rr = _subtree_hits(child)
        c, r = c + cc, r + rr
    return c, r


def write_html(dest, meta, tree, crit, red):
    ids = {}
    counter = [0]
    body = []

    def walk(node_map, prefix):
        for title, node in node_map.items():
            counter[0] += 1
            sid = 's%d' % counter[0]
            ids[prefix + (title,)] = sid
            c, r = _subtree_hits(node)
            badges = (('<b class="tag t95">%d&times;95%%</b>' % c if c else '') +
                      ('<b class="tag tred">%d&times;RED</b>' % r if r else ''))
            body.append('<details id="%s"%s><summary>%s%s</summary><div class="bd">'
                        % (sid, ' open' if (c or r) else '', html.escape(title), badges))
            body.extend(_line_html(e) for e in node['lines'])
            if node['infos']:
                links = []
                for i in node['infos']:
                    if re.match(r'https?://', i):
                        links.append('<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>'
                                     % (html.escape(i, quote=True), html.escape(i)))
                    else:
                        links.append(html.escape(i))
                body.append('<div class="infos">' + '<br>'.join(links) + '</div>')
            walk(node['sections'], prefix + (title,))
            body.append('</div></details>')

    walk(tree.root, ())
    top = []
    for path, e in crit + red:
        sid = ids.get(path, '')
        top.append('<li><b class="tag %s">%s</b> <a class="path" href="#%s">%s</a><br>'
                   '<span class="find">%s</span></li>'
                   % ('t95' if e['severity'] == '95%' else 'tred',
                      '95%' if e['severity'] == '95%' else 'RED',
                      sid, html.escape(fmt_path(path)), html.escape(e['clean_text'].strip())))
    if not top:
        top.append('<li>%s</li>' % ('Nothing tagged red or red-on-yellow.' if meta['colored']
                                    else 'No colour codes in this capture - severity unknown.'))
    warn = ''.join('<p class="warn">%s</p>' % html.escape(w) for w in meta['warnings'])
    page = TEMPLATE.format(
        title=html.escape('peasread - ' + meta['name_in']),
        file=html.escape(meta['input']), tool=html.escape(meta['tool']),
        fmt=html.escape(meta['format']), enc=html.escape(meta['encoding']),
        sections=meta['sections'], lines=meta['lines'], ncrit=len(crit), nred=len(red),
        warn=warn, top='\n'.join(top), body='\n'.join(body), version=__version__)
    with open(dest, 'w', encoding='utf-8') as f:
        f.write(page)


TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#0e1015;--card:#161a22;--line:#262c38;--fg:#d7dbe2;--mut:#8a93a3;--y:#ffe14d;--yr:#a40000}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;padding:16px 20px 60px}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:15px;margin:18px 0 8px}}
.meta{{color:var(--mut);font-size:12.5px}}
.warn{{background:#3a2a10;border:1px solid #7a5a1a;color:#ffd99a;padding:8px 10px;border-radius:6px;margin:8px 0}}
.bar{{position:sticky;top:0;z-index:2;background:var(--bg);padding:10px 0;display:flex;flex-wrap:wrap;gap:8px;align-items:center;border-bottom:1px solid var(--line)}}
.bar input{{flex:1 1 260px;min-width:0;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 10px;font:inherit}}
.bar button{{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 10px;cursor:pointer;font:inherit}}
.top ol{{margin:0;padding-left:22px}} .top li{{margin:6px 0}}
.path{{color:var(--mut);font-size:12.5px}} .find,.ln{{font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace}}
details{{border:1px solid var(--line);border-radius:6px;margin:6px 0;background:var(--card)}}
details details{{margin:6px 0 6px 10px;background:transparent}}
summary{{cursor:pointer;padding:6px 10px;font-weight:600}}
.bd{{padding:2px 10px 8px}}
.ln{{white-space:pre-wrap;word-break:break-word;padding:1px 0}}
.ln.hit{{background:rgba(255,80,80,.06)}}
.tag{{display:inline-block;font:700 10.5px/1 system-ui;padding:3px 6px;border-radius:9px;margin:0 6px 0 4px;vertical-align:1px}}
.t95{{background:var(--y);color:var(--yr)}} .tred{{background:#5c1f1f;color:#ffb4b4}}
.crit{{background:var(--y);color:var(--yr);font-weight:700}}
.red{{color:#ff5f5f}} .green{{color:#5fd37a}} .yellow{{color:#ffd166}} .blue{{color:#6ea8ff}}
.magenta{{color:#e27ad6}} .cyan{{color:#4fd6e0}} .grey,.white{{color:#c9ced6}} .dark{{color:#6b7380}}
.infos{{margin-top:6px;font-size:12px}} .infos a{{color:var(--mut)}}
.gone{{display:none!important}}
footer{{margin-top:24px;color:var(--mut);font-size:12px}}
</style></head><body>
<h1>peasread report</h1>
<div class="meta">{file} &middot; {tool} &middot; {fmt} &middot; {enc} &middot; {sections} sections &middot; {lines} lines &middot; {ncrit}&times;95% &middot; {nred}&times;RED</div>
{warn}
<div class="bar">
<input id="q" type="search" placeholder="Filter lines - password, writable, sudo, SeImpersonate&hellip;" aria-label="Filter lines">
<button data-a="hits">Findings only</button><button data-a="open">Expand all</button><button data-a="close">Collapse all</button>
</div>
<section class="top"><h2>Top findings</h2><ol>
{top}
</ol></section>
<h2>Full output</h2>
<main>
{body}
</main>
<footer>peasread {version} &middot; offline report, no external resources</footer>
<script>
(function(){{
var D=document,lines=[].slice.call(D.querySelectorAll('.ln')),dets=[].slice.call(D.querySelectorAll('main details'));
function up(el){{for(var p=el.parentElement;p;p=p.parentElement)if(p.tagName==='DETAILS')p.open=true}}
function show(fn){{dets.forEach(function(d){{d.classList.remove('gone')}});
 lines.forEach(function(l){{var ok=fn(l);l.classList.toggle('gone',!ok);if(ok)up(l)}});
 dets.slice().reverse().forEach(function(d){{var any=d.querySelector('.ln:not(.gone)');if(!any)d.classList.add('gone')}})}}
function reset(){{lines.forEach(function(l){{l.classList.remove('gone')}});dets.forEach(function(d){{d.classList.remove('gone')}})}}
var q=D.getElementById('q'),hitsOnly=false;
q.addEventListener('input',function(){{var v=q.value.toLowerCase().trim();hitsOnly=false;
 if(!v){{reset();return}} show(function(l){{return l.textContent.toLowerCase().indexOf(v)>-1}})}});
D.querySelector('.bar').addEventListener('click',function(e){{var a=e.target.getAttribute('data-a');if(!a)return;
 if(a==='open')dets.forEach(function(d){{d.open=true}});
 if(a==='close')dets.forEach(function(d){{d.open=false}});
 if(a==='hits'){{hitsOnly=!hitsOnly;q.value='';if(hitsOnly)show(function(l){{return l.classList.contains('hit')}});else reset()}}}});
[].forEach.call(D.querySelectorAll('.top a'),function(a){{a.addEventListener('click',function(){{
 var t=D.getElementById(a.getAttribute('href').slice(1));if(t){{t.open=true;up(t)}}}})}});
}})();
</script>
</body></html>
"""


# --------------------------------------------------------------------- CLI
def _c(code, s, on):
    return '\x1b[%sm%s\x1b[0m' % (code, s) if on else s


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='peasread',
        description='Read linPEAS / winPEAS output: triage first, then clean text, JSON and an offline HTML report.')
    ap.add_argument('capture', help='saved PEAS output (any encoding)')
    ap.add_argument('-o', '--outdir', help='where to write reports (default: next to the capture)')
    ap.add_argument('--top', type=int, default=25, help='how many [RED] findings to print (default 25; all [95%%] always shown)')
    ap.add_argument('--no-text', action='store_true', help="don't write .clean.txt")
    ap.add_argument('--no-json', action='store_true', help="don't write .json")
    ap.add_argument('--no-html', action='store_true', help="don't write .html")
    ap.add_argument('-q', '--quiet', action='store_true', help='only print the files written')
    ap.add_argument('-V', '--version', action='version', version='peasread ' + __version__)
    a = ap.parse_args(argv)

    try:
        text, encoding = read_text(a.capture)
    except OSError as e:
        print('peasread: %s' % e, file=sys.stderr)
        return 1
    text, restored = restore_lost_escapes(text)
    tree, stats = parse(text)
    crit, red = triage(tree, stats)

    outdir = a.outdir or os.path.dirname(os.path.abspath(a.capture))
    os.makedirs(outdir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(a.capture))[0]
    base = os.path.join(outdir, stem)
    meta = {
        'input': a.capture, 'name_in': os.path.basename(a.capture),
        'name': stem + '.clean.txt', 'tool': detect_tool(text),
        'format': describe_format(stats), 'encoding': encoding,
        'sections': count_sections(tree.root), 'lines': stats['lines'],
        'colored': stats['colored'], 'warnings': warnings_for(stats, restored),
    }
    written = []
    src = os.path.abspath(a.capture)
    if not a.no_text:
        p = base + '.clean.txt'
        if os.path.abspath(p) != src:
            write_text(p, meta, tree, crit, red)
            written.append((p, 'read / grep it'))
    if not a.no_json:
        p = base + '.json'
        if os.path.abspath(p) != src:
            with open(p, 'w', encoding='utf-8') as f:
                json.dump(tree.root, f, ensure_ascii=False)
            written.append((p, 'upstream schema - official json2html still renders it'))
    if not a.no_html:
        p = base + '.html'
        if os.path.abspath(p) != src:
            write_html(p, meta, tree, crit, red)
            written.append((p, 'offline report - xdg-open it'))

    if a.quiet:
        for p, _ in written:
            print(p)
        return 0

    on = sys.stdout.isatty() and 'NO_COLOR' not in os.environ
    print('%s %s' % (_c('1', 'peasread ' + __version__, on), a.capture))
    print('  tool      %s' % meta['tool'])
    print('  format    %s' % meta['format'])
    print('  encoding  %s' % encoding)
    print('  parsed    %d sections, %d lines, %d coloured' % (meta['sections'], stats['lines'], stats['colored']))
    for w in meta['warnings']:
        print(_c('1;33', '  !! ' + w, on))
    print()
    print(_c('1', ' TOP FINDINGS', on))
    if not crit and not red:
        print('  ' + ('nothing tagged red or red-on-yellow' if stats['colored'] else 'no colour codes - severity unknown'))
    for path, e in crit:
        print('  %s %s' % (_c('1;31;103', '[95%]', on), _c('2', fmt_path(path), on)))
        print('        %s' % e['clean_text'].strip())
    for path, e in red[:max(a.top, 0)]:
        print('  %s %s' % (_c('1;31', '[RED]', on), _c('2', fmt_path(path), on)))
        print('        %s' % e['clean_text'].strip())
    if len(red) > a.top:
        hint = "grep -F '[RED]' %s" % meta['name'] if not a.no_text else 'see the HTML report'
        print('  ... %d of %d [RED] shown - %s' % (min(a.top, len(red)), len(red), hint))
    if written:
        print()
        print(_c('1', ' WROTE', on))
        for p, why in written:
            print('  %-40s %s' % (p, _c('2', why, on)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
