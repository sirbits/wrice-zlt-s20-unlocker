# Extract each view's inline JS to /tmp/js_<NAME>.js, then: node --check /tmp/js_*.js
import re
src = open('gui/server.py', encoding='utf-8').read()
for m in re.finditer(r'^(_[A-Z0-9_]+) = r"""(.*?)"""', src, re.S | re.M):
    name, body = m.group(1), m.group(2)
    scripts = re.findall(r'<script>(.*?)</script>', body, re.S)
    if scripts:
        open('/tmp/js_%s.js' % name, 'w').write('\n;\n'.join(scripts))
        print('wrote /tmp/js_%s.js (%d script blocks)' % (name, len(scripts)))
