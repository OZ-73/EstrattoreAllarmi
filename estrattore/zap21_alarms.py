#!/usr/bin/env python3
"""zap21_alarms.py - estrae gli allarmi di programma (Program_Alarm) da un archivio TIA Portal .zap21

Uso:  python zap21_alarms.py progetto.zap21 [-o uscita.json]

Legge direttamente System/PEData.plf dallo ZIP (nessun Openness).
Perimetro: allarmi di programma; allarmi di sistema esclusi.
"""
import argparse
import fnmatch
import traceback
import json
import bisect
import os
import re
import struct
import sys
import zipfile
import zlib
from xml.etree import ElementTree as ET

PLF = 'System/PEData.plf'

# Classi di messaggio standard (uguali in tutti i progetti): sigla -> (nome, con conferma, priorita')
LCID_NAMES = {0x407: 'de-DE', 0x410: 'it-IT', 0x409: 'en-US', 0x80a: 'es-MX', 0x40a: 'es-ES', 0x415: 'pl-PL', 0x407: 'de-DE',
              0x40c: 'fr-FR', 0x809: 'en-GB', 0x816: 'pt-PT', 0x416: 'pt-BR', 0x804: 'zh-CN', 0x419: 'ru-RU'}
STD_CLASSES = {
    'A':  ('Acknowledgement', True, 0),
    'NA': ('No Acknowledgement', False, 0),
    'DR': ('Drive', False, 1),
    'AL': ('Allarmi', False, 1),
    'W':  ('Anomalie', False, 0),
    'GR': ('Allarmi Gravi', False, 2),
    'EM': ('Allarmi di Emergenza', False, 3),
    'EE': ('Allarmi da Confermare', True, 4),
    'MP': ('Manutenzione Predittiva', False, 0),
    'EO': ('Errore Operativo', False, 1),
    'MA': ('Manutenzione', False, 0),
}

GRAPH_ALARMS = {'IL_ALARM_INST', 'SUP_ALARM_INST', 'STEP_TIME_ALARM_INST', 'WARNING_ALARM_INST',
                'ERROR_ALARM_INST', 'OPERATOR_ALARM_INST'}
U16 = struct.Struct('<H')
U32 = struct.Struct('<I')


def load_plf(path):
    with zipfile.ZipFile(path) as z:
        # alcuni archivi (es. .zap17) hanno i separatori con backslash nei nomi
        for i in z.infolist():
            if i.filename.replace('\\', '/') == PLF:
                return z.read(i)
        return z.read(PLF)


ZRE = re.compile(rb'\x78[\x01\x5e\x9c\xda]')


def _zchunk(d, o):
    try:
        do = zlib.decompressobj()
        r = do.decompress(d[o:o + 40000])
    except Exception:
        return None
    if not do.eof:
        return None
    return r, len(d[o:o + 40000]) - len(do.unused_data)


ZERO_RE = re.compile(rb'\x00{256,}')


def _trim(b):
    """i lunghi tratti di zeri (riempimento delle pagine) sono ridotti: non servono e occupano GB"""
    return ZERO_RE.sub(b'\x00' * 32, b)


KEEP_MARKS = (b'IdentXmlPart', b'FlgNet', b'SCLSource', b'ProjectText', b'InstanceAlarm', b'TypeAlarm',
              b'Range ', b'TextListTextCategoryData', b'\x03FB', b'\x03DB', b'\x03OB', b'\x03FC', b'OB.Program',
              b'\x04\x22\x22\x00\x02\x12\x22\x00',
              # lingue del progetto: oggetti cultura, record del progetto e della biblioteca di progetto
              b'T\x00\x02\x00\x25\x20\x01\x00\x08\x10\x01\x00', b'\x0bProjectLib',
              b'\x40\x20\x01\x00\x09\x10\x01\x00')
OPEN_CLOSE = ((b'<FlgNet', b'</FlgNet>'), (b'<IdentXmlPart', b'</IdentXmlPart>'),
              (b'<SCLSource', b'</SCLSource>'), (b'<ProjectText', b'</ProjectText>'))


def _unclosed(r):
    return any(r.rfind(o) > r.rfind(c) for o, c in OPEN_CLOSE)


def expand(d, skip_over=200000):
    """Flusso logico: ogni blocco zlib e' sostituito dal suo contenuto decompresso.
    - il flusso iniziale da ~1,7 MB, identico in tutti i progetti, viene scartato;
    - i blocchi da 4 KB senza nulla di interessante (nei progetti grandi sono centinaia di migliaia,
      GB di dati dei dispositivi/HMI) vengono scartati; si tengono quelli con i marcatori
      e quelli che continuano un documento XML rimasto aperto."""
    out = bytearray()
    pos = 0
    prev_open = False
    prev_full = False
    prev_end = -10
    for m in ZRE.finditer(d):
        o = m.start()
        if o < pos:
            continue
        z = _zchunk(d, o)
        if not z:
            continue
        r, c = z
        if o + c > len(d):
            continue
        keep = len(r) <= skip_over and (
            any(k in r for k in KEEP_MARKS) or (prev_open and o - prev_end <= 700))
        joined = prev_full and o - prev_end <= 2      # pezzo consecutivo: i 2 byte di separazione si scartano
        # documento > 128 KB: continua nel record successivo (ID+1); l'intestazione di record in mezzo si scarta
        if (not joined and keep and prev_open and o - prev_end <= 700
                and b'\x13\x00\x07\x00' in d[pos:o]):
            joined = True
        if not joined:
            out += _trim(d[pos:o])
        if keep:
            out += _trim(r)
        prev_open = keep and (_unclosed(r) or (prev_open and not any(c in r for _, c in OPEN_CLOSE)))
        prev_full = len(r) == 4096
        prev_end = o + c
        pos = o + c
    out += _trim(d[pos:])
    return bytes(out)


# --------------------------------------------------------------------------- record allarme
RE_REF = re.compile(rb'(.)\x20([\x01\x40])\x00(.)\x10([\x40\x22\x01\x02\x10])\x00(....)\x00\x00\x00\x00', re.S)


def refs_in(d, a, b):
    """riferimenti a oggetto <t> 20 .. 00 <t2> 10 .. 00 <id16> nell'intervallo."""
    return [(m.group(1)[0], m.group(3)[0], U32.unpack(m.group(5))[0], m.start() + a)
            for m in RE_REF.finditer(d[a:b])]


def parse_alarm_records(d, kind):
    """kind = 'InstanceAlarm' | 'TypeAlarm'"""
    tag = bytes([len(kind) + 1]) + kind.encode()
    out = []
    starts = [m.start() for m in re.finditer(re.escape(tag), d)]
    for i, o in enumerate(starts):
        p = o + len(tag)
        n = d[p]
        if not 2 <= n <= 120:
            continue
        raw = d[p + 1:p + n]
        if not all(32 <= c < 127 for c in raw):
            continue
        name = raw.decode()
        end_name = p + n
        nxt = starts[i + 1] if i + 1 < len(starts) else end_name + 1500
        out.append(dict(name=name, off=o, end_name=end_name, end=min(nxt, end_name + 1500)))
    return out


def parse_instances(d):
    res = []
    # il record finisce dove inizia il record di allarme successivo (istanza o tipo)
    bounds = sorted(m.start() for m in re.finditer(rb'\x0eInstanceAlarm|\x0aTypeAlarm', d))
    for r in parse_alarm_records(d, 'InstanceAlarm'):
        a = r['end_name']
        j = bisect.bisect_right(bounds, r['off'])
        if j < len(bounds):
            r['end'] = min(r['end'], bounds[j])
        rf = refs_in(d, a, r['end'])
        # primo riferimento tipo 02/22: oggetto "gruppo" = DB di istanza
        gref = next((x for x in rf if x[0] == 5 and x[1] in (2, 0x14)), None)
        grp = gref[2] if gref else None
        techobj = bool(gref and gref[1] == 0x14)    # allarme di un oggetto tecnologico (asse, ...): fuori perimetro
        typ = next((x[2] for x in rf if x[0] == 0x1b), None)
        vals = [x[2] for x in rf if x[0] == 1 and x[1] == 8][:11]
        if grp is None or typ is None or not vals:
            continue           # non e' un record istanza completo
        mm = re.search(rb'\x3f\x00\x00\x00(....)\x03\x00\x00\x00', d[a:r['end']], re.S)
        number = U32.unpack(mm.group(1))[0] if mm else None
        cls = next((x[2] for x in rf if x[0] == 3 and x[1] == 3), None)   # classe impostata sull'istanza
        cont = next((x[2] for x in refs_in(d, r['off'], r['off'] + 400) if x[0] == 3 and x[1] == 0x1c), None)  # software della CPU
        res.append(dict(name=r['name'], off=r['off'], number=number, group=grp, type_obj=typ,
                        inst_obj=vals[0] - 1, value_ids=vals, class_obj=cls, techobj=techobj, cpu_obj=cont))
    return res


OWN_HDR_RE = re.compile(rb'\x0c\x10\x40\x00(....)\x00{4}', re.S)


def parse_types(d):
    """Tipi di allarme. ID dell'oggetto tipo = intestazione dell'oggetto subito prima del record
    (`.. 0c 10 40 00 <id32> 00*4`); in mancanza, primo valore associato − 1 (vecchia regola).
    La classe (`03 20 40 00 03 10 40 00 <id>`) si cerca in tutto il record, fino al record di allarme successivo."""
    res = []
    starts = sorted(m.start() for m in re.finditer(rb'\x0eInstanceAlarm|\x0aTypeAlarm', d))
    for r in parse_alarm_records(d, 'TypeAlarm'):
        a = r['end_name']
        j = bisect.bisect_right(starts, r['off'])
        end = min(starts[j] if j < len(starts) else len(d), r['off'] + 30000)
        rf = refs_in(d, a, end)
        cls = next((x[2] for x in rf if x[0] == 3 and x[1] == 3), None)
        vals = [x[2] for x in refs_in(d, a, r['end']) if x[0] == 1 and x[1] == 8][:11]
        insts = [x[2] for x in rf if x[0] == 0x1c]
        ms = list(OWN_HDR_RE.finditer(d, max(0, r['off'] - 220), r['off']))
        tobj = U32.unpack(ms[-1].group(1))[0] if ms else (vals[0] - 1 if vals else None)
        if tobj is None:
            continue
        res.append(dict(name=r['name'], off=r['off'], class_obj=cls, type_obj=tobj,
                        value_ids=vals, instance_objs=insts))
    return res


# --------------------------------------------------------------------------- DB, classi
def parse_dbs(d):
    """DB: <id oggetto> ... 01 01 03 'DB' ... <nome>. Ritorna {id_oggetto: nome}.
    Il nome segue subito il tipo (DB di istanza) oppure dopo ~60 byte di intestazione (DB di unita')."""
    dbs = {}
    name_re = re.compile(rb'([\x04-\x50])([A-Za-z_][A-Za-z0-9_\.]*)')
    for m in re.finditer(rb'\x01\x01\x03DB', d):
        seg = d[m.end():m.end() + 140]
        nm = None
        for k in name_re.finditer(seg):
            if len(k.group(2)) == k.group(1)[0] - 1 and len(k.group(2)) >= 3:
                nm = k.group(2).decode()
                break
        if not nm:
            continue
        lo = max(0, m.start() - 1500)
        ids = [U32.unpack(x.group(1))[0] for x in
               re.finditer(rb'[\x02\x14]\x10\x22\x00(....)\x00{4}', d[lo:m.start()], re.S)]
        ids = [i for i in ids if i > 0x20]
        if ids:
            dbs.setdefault(ids[-1], nm)
    # DB globali con nome davanti al record: <nome>T 00 04 00 ... 02 10 22 00 <id>
    bive = {x.group(1) for x in re.finditer(rb'BIVE:([A-Za-z_][A-Za-z0-9_\.]*)/[0-9a-f]{8}-', d)}
    have = set(dbs.values())
    for nm in bive:
        if nm.decode() in have:
            continue
        pat = re.compile(re.escape(bytes([len(nm) + 1]) + nm) + rb'T\x00\x04\x00')
        for m in pat.finditer(d):
            mm = re.search(rb'[\x02\x14]\x10\x22\x00(....)\x00{4}', d[m.end():m.end() + 160], re.S)
            if mm:
                dbs.setdefault(U32.unpack(mm.group(1))[0], nm.decode())
                break
    return dbs


def parse_classes(d):
    """{id oggetto: (nome interno/sigla)}"""
    cls = {}
    pat = re.compile(rb'\x01([\x02-\x40])([\x20-\x7e]{1,63})\x54\x00\x03\x00.\x20\x40\x00\x03\x10\x40\x00(....)', re.S)
    for m in pat.finditer(d):
        if len(m.group(2)) == m.group(1)[0] - 1:
            cls[U32.unpack(m.group(3))[0]] = m.group(2).decode()
    return cls


# --------------------------------------------------------------------------- testi
XML_RE = re.compile(rb'<\?xml version="1\.0" encoding="utf-16"\?><ProjectText.*?</ProjectText>', re.S)
OWN_RE = re.compile(rb'\x54\x00\x04\x00\x02\x20\x40\x00\x0c\x10\x40\x00(....)\x00{4}', re.S)


def parse_projecttext(xml):
    root = ET.fromstring(xml.decode('utf-8', 'replace').replace('encoding="utf-16"', 'encoding="utf-8"'))
    ns = '{http://www.siemens.com/Industry/2009/10/01/Automation/FormattedText}'
    p = root.find('.//%sp' % ns)
    parts, fields = [], {}
    if p is not None:
        if p.text:
            parts.append(p.text)
        for f in p:
            if f.tag == ns + 'field':
                parts.append('{%s}' % f.get('ref'))
            if f.tail:
                parts.append(f.tail)
    for fi in root.iter(ns + 'fieldinfo'):
        info = dict(domain=fi.get('domaintype'))
        sd = fi.find('.//%ssd' % ns)
        if sd is None:
            sd = fi.find('.//sd')
        if sd is not None:
            info['sd'] = int(sd.text)
        tl = fi.find('.//%stextlist' % ns)
        if tl is None:
            tl = fi.find('.//textlist')
        if tl is not None:
            info['textlist'] = tl.findtext('name') or tl.findtext(ns + 'name')
            raw = tl.findtext('id') or tl.findtext(ns + 'id') or ''
            mm = re.search(r'-(\d+)\}', raw)
            info['textlist_id'] = int(mm.group(1)) if mm else None
        kw = fi.find('.//%skeyword' % ns)
        if kw is None:
            kw = fi.find('.//keyword')
        if kw is not None:
            info['keyword'] = kw.text
        ty = fi.find('.//%stype' % ns)
        if ty is None:
            ty = fi.find('.//type')
        if ty is not None:
            info['format'] = ty.text
        for tag_ in ('precision', 'length'):
            el_ = fi.find('.//%s%s' % (ns, tag_))
            if el_ is None:
                el_ = fi.find('.//' + tag_)
            if el_ is not None and (el_.text or '').lstrip('-').isdigit():
                info[tag_] = int(el_.text)
        fields[fi.get('name')] = info
    return ''.join(parts), fields


LCID_SET = None   # inizializzato dopo KNOWN_LCIDS
NUM_RE = re.compile(rb'([\x01-\x10])\x00\x00\x00', re.S)


def lang_structs(blk):
    """Strutture di testo per lingua: <n32> <n LCID16> <n offset32> {len32 + dati}*n.
    Ritorna [(pos, {lcid: bytes})]. LCID 0xFFFF = forma neutra (solo campi), non e' una lingua."""
    out = []
    for m in NUM_RE.finditer(blk):
        n = m.group(1)[0]
        p = m.end()
        if p + 6 * n + 4 > len(blk):
            continue
        lc = [U16.unpack_from(blk, p + 2 * i)[0] for i in range(n)]
        if any(l not in LCID_SET for l in lc):
            continue
        q = p + 6 * n
        tx = {}
        for l in lc:
            ln = struct.unpack_from('<i', blk, q)[0]
            if not 0 <= ln < 60000 or q + 4 + ln > len(blk):
                tx = None
                break
            tx[l] = blk[q + 4:q + 4 + ln]
            q += 4 + ln
        if tx:
            out.append((m.start(), tx))
    return out


def parse_texts_lang(d):
    """{id oggetto (tipo o istanza): {lcid: (template, campi)}} dal primo blocco testi del proprietario.
    Per i tipi e' il testo dell'allarme; per le istanze c'e' solo se il testo e' stato modificato
    nell'istanza (lucchetto aperto). Preferisce la forma XML (con i campi), altrimenti il testo semplice."""
    owners = list(OWN_RE.finditer(d))
    res = {}
    for i, m in enumerate(owners):
        tid = U32.unpack(m.group(1))[0]
        if tid in res:
            continue
        end = owners[i + 1].start() if i + 1 < len(owners) else m.end() + 6000
        blk = d[m.start():min(end, m.start() + 40000)]
        xml, plain = {}, {}
        for _, tx in lang_structs(blk):
            for l, b in tx.items():
                if l == 0xffff:
                    continue
                if b.startswith(b'<?xml'):
                    xml.setdefault(l, b)
                elif b:
                    plain.setdefault(l, b)
        by = {}
        for l, b in xml.items():
            try:
                by[l] = parse_projecttext(b)
            except ET.ParseError:
                pass
        for l, b in plain.items():
            if l not in by:
                by[l] = (b.decode('utf-8', 'replace'), {})
        res[tid] = by
    return res


def parse_texts(d):
    """{id oggetto tipo allarme: (template, campi)} - primo blocco proprietario con testo"""
    owners = list(OWN_RE.finditer(d))
    res = {}
    for i, m in enumerate(owners):
        tid = U32.unpack(m.group(1))[0]
        if tid in res:
            continue
        end = owners[i + 1].start() if i + 1 < len(owners) else m.end() + 3000
        blk = d[m.start():min(end, m.start() + 3000)]
        x = XML_RE.search(blk)
        if x:
            res[tid] = parse_projecttext(x.group())
            continue
        pl = re.search(rb'(?<=[\x00])([\x00]{3})', blk)  # testo semplice: len32 + stringa
        for mm in re.finditer(rb'([\x01-\x7f])\x00\x00\x00([\x20-\x7e\xc0-\xff]{1,127})', blk):
            if len(mm.group(2)) == mm.group(1)[0]:
                res[tid] = (mm.group(2).decode('latin1'), {})
                break
    return res


# --------------------------------------------------------------------------- elenchi di testo
KNOWN_LCIDS = {0x410, 0x409, 0x80a, 0x40a, 0x415, 0x407, 0x40c, 0x809, 0x816, 0x416, 0x804, 0x419, 0x406, 0x413, 0x41f}
LCID_SET = KNOWN_LCIDS | {0xffff}
LIST_HDR = re.compile(rb'Range ([^\x00]{0,40}?)T\x00\x03\x00\x04\xa2\x02\x00\x6a\x10\x02\x00(....)\x00{4}', re.S)
LIST_ENTRY = re.compile(rb'(....)(....)\x10\x00\x00\x00.{4,24}?\xff\xff\xff\xff(....)', re.S)


def parse_textlists(E):
    """{id elenco: [(min, max, testo, {lcid: testo})]}.
    Ogni voce ha un blocco testi: ff ff ff ff <n> <n LCID da 2 byte> <n offset da 4 byte> poi, per lingua, len32+testo
    UTF-8, preceduto da `min32 max32 10 00 00 00`. Il riferimento all'elenco (`04 a2 02 00 6a 10 02 00 <id>`)
    segue il testo (oppure, se manca, lo precede)."""
    par = re.compile(rb'\x04\xa2\x02\x00\x6a\x10\x02\x00(....)\x00{4}', re.S)
    pars = [(m.start(), U32.unpack(m.group(1))[0]) for m in par.finditer(E)]
    ps = [p for p, _ in pars]
    hdrs = [(m.start(), U32.unpack(m.group(2))[0], m.group(1)) for m in LIST_HDR.finditer(E)]
    hs = [h[0] for h in hdrs]
    lists, seen, suspects = {}, set(), {}
    for k in LIST_ENTRY.finditer(E):
        n = struct.unpack('<i', k.group(3))[0]
        if not 1 <= n <= 16:
            continue
        p = k.end()
        if p + 6 * n + 4 > len(E):
            continue
        lcids = [U16.unpack(E[p + 2 * i:p + 2 * i + 2])[0] for i in range(n)]
        if any(l not in KNOWN_LCIDS for l in lcids):
            continue
        q = p + 6 * n
        texts = {}
        for lc in lcids:
            ln = struct.unpack('<i', E[q:q + 4])[0]
            if not 0 <= ln < 2000:
                texts = None
                break
            texts[lc] = E[q + 4:q + 4 + ln].decode('utf-8', 'replace')
            q += 4 + ln
        if not texts:
            continue
        # elenco = riferimento nell'intestazione della voce ("Range N" T 00 03 00 04 a2 02 00 6a 10 02 00 <id>),
        # che precede il blocco testi; in mancanza, il riferimento piu' vicino (vecchia regola)
        mn = struct.unpack('<i', k.group(1))[0]
        j = bisect.bisect_right(hs, k.start()) - 1
        lid = None
        hdr_range = None
        mx_ = struct.unpack('<i', k.group(2))[0]
        suspect = None
        if j >= 0 and k.start() - hdrs[j][0] < 700 and mx_ != mn:
            nums = [int(x) for x in re.findall(rb'-?\d+', hdrs[j][2])]
            if len(nums) == 1:
                suspect = nums[0]       # valore dell'intestazione subito prima (da usare solo se manca nell'elenco)
        # di norma l'intestazione "Range N" segue subito il blocco testi della sua voce
        mn_m = suspect if suspect is not None else mn      # intervallo letto male: vale il numero dell'intestazione
        # l'intestazione che precede subito la voce (stesso numero) e' la sua: la successiva puo' essere
        # di un altro elenco con lo stesso valore (es. voce 21 di due elenchi consecutivi)
        if j >= 0 and k.start() - hdrs[j][0] < 130 and re.match(rb'-?%d(?!\d)' % mn_m, hdrs[j][2].strip()):
            lid = hdrs[j][1]
        i_ = bisect.bisect_left(hs, q)
        if lid is None and i_ < len(hdrs) and hdrs[i_][0] - q < 300 and re.match(rb'-?%d(?!\d)' % mn_m, hdrs[i_][2].strip()):
            lid = hdrs[i_][1]
        while lid is None and j >= 0 and k.start() - hdrs[j][0] < 5000:
            if re.match(rb'-?%d(?!\d)' % mn_m, hdrs[j][2].strip()):
                lid = hdrs[j][1]
                break
            j -= 1
        if lid is None:
            i = bisect.bisect_left(ps, q)
            if i < len(pars) and pars[i][0] - q < 600:
                lid = pars[i][1]
            elif i > 0 and k.start() - pars[i - 1][0] < 600:
                lid = pars[i - 1][1]
            else:
                continue
        mn, mx = struct.unpack('<i', k.group(1))[0], struct.unpack('<i', k.group(2))[0]
        if hdr_range:
            mn, mx = hdr_range
        key = (lid, mn, mx, texts[lcids[0]])
        if key in seen:
            continue
        seen.add(key)
        lists.setdefault(lid, []).append((mn, mx, texts[lcids[0]], texts))
        if suspect is not None:
            suspects[(lid, mn, mx, texts[lcids[0]])] = suspect
    # voci con intervallo sospetto (byte letti male, es. 'Vasca 16' come 0..78) in un elenco di valori singoli:
    # si usa il valore dell'intestazione solo se quel valore manca nell'elenco
    for lid, v in lists.items():
        singles = {e[0] for e in v if e[0] == e[1]}
        for n_, e in enumerate(v):
            x = suspects.get((lid, e[0], e[1], e[2]))
            if x is not None and e[0] != e[1] and x not in singles:
                v[n_] = (x, x, e[2], e[3])
                singles.add(x)
    return lists


# Servizi (contapezzi, cronometri, contaore): l'allarme Servizi_PA_<x>[n] e' usato se nel programma qualcosa scrive
# il bit di comando dell'elemento n (regola di Oscar): .Inc per i contapezzi, .Start per cronometri e contaore.
SERVIZI_RULES = (('ContaP', 'Contapezzi', 'Inc'), ('ContaO', 'Contaore', 'Start'), ('Crono', 'Cronometro', 'Start'))


def servizi_used(groups):
    """{(db, array, membro): {indici scritti}} dalle scritture globali (bobine, set, assegnazioni SCL)"""
    used = {}
    for g in groups:
        for e in g.values():
            if e['kind'] != 'GlobalAccess' or not any(c[2] == 'Write' for c in e['cs']):
                continue
            aol = e.get('aol') or []
            if len(aol) != 3 or aol[2][0] not in ('Inc', 'Start'):
                continue
            (db, _, _, _), (arr, abo, abs_, at), (mem, mbo, _, _) = aol
            # indice: costante citata da RIDI del livello array (nella stessa tabella identificatori)
            rr = (e.get('ridi') or [None, None])[1]
            ie = g.get(int(rr)) if rr and rr.isdigit() else None
            if ie is not None and ie.get('value') is not None:
                try:
                    used.setdefault((db, arr, mem), set()).add(int(str(ie['value'])))
                except ValueError:
                    pass
            elif rr:
                used.setdefault((db, arr, mem), set()).add('variabile')    # indice calcolato: non determinabile
    return used


def check_named_values(E, tlists, tl_names, base_lc):
    """Coerenza tra i tipi "named value" (numeri di istanza con nome, es. Inst_PosEV) e gli elenchi di testi.
    Gli elenchi non possono usare i named come valori: i numeri devono coincidere a mano (segno compreso).
    [dict(tipo, elenco, nome, valore, esito, avviso)]; esito: assente | testo | alias.
    Dei tipi si conoscono solo i membri usati nel codice."""
    nv = {}
    for m in re.finditer(rb'<NamedValue><ID N="([^"]+)"[^>]*>(.{0,900}?)</NamedValue>', E, re.S):
        v = re.search(rb'<CB [^>]*? V="(-?\d+)"', m.group(2))
        t = re.search(rb'<NVCD NVT="([^"]+)"', m.group(2))
        if v and t:
            nv[(t.group(1).decode('utf-8', 'replace'), m.group(1).decode('utf-8', 'replace'))] = int(v.group(1))
    bytype = {}
    for (t, n), v in nv.items():
        bytype.setdefault(t, {})[n] = v
    ids_by_name = {k.lower(): v for k, v in tl_names.items()}
    name_of = {v: k for k, v in tl_names.items()}

    def cover(lid, vals):
        return sum(1 for v in vals if any(a <= v <= b for a, b, *_ in tlists[lid]))

    def testo(lid, v):
        # il numero di istanza deve coincidere nell'elenco anche come segno
        for a, b, tx, per in tlists[lid]:
            if a <= v <= b:
                return (per.get(base_lc) if base_lc in per else tx) or tx or ''
        return None

    def parole(s_):
        return [p.lower() for p in re.findall(r'[^\W\d_]+', s_)]
    out = []
    for t, vals in sorted(bytype.items()):
        lid = None
        if not t.lower().startswith('inst_'):
            continue        # i tipi (Type_PosEV...) sono standard di libreria: si controllano solo i numeri di istanza
        pre, _, rest = t.partition('_')
        if not rest:
            pre, rest = '', t
        # convenzione dei nomi: Inst_X -> Instances_X, Type_X -> X_Tipi / Types_X (altri tipi: nessun elenco associato)
        conv = {'inst': ('instances_%s', 'istanze_%s'), 'type': ('%s_tipi', 'types_%s', '%s_types', 'tipi_%s')}
        for pat in conv.get(pre.lower(), ()):
            if (pat % rest).lower() in ids_by_name:
                lid = ids_by_name[(pat % rest).lower()]
                break
        # nomi diversi con lo stesso valore (alias): avviso come fa TIA, da segnare come verificato
        per_val = {}
        for n, v in vals.items():
            per_val.setdefault(v, []).append(n)
        for v, ns in sorted(per_val.items()):
            if len(ns) > 1:
                out.append(dict(tipo=t, elenco=name_of.get(lid), nome=', '.join(sorted(ns)), valore=v, esito='alias',
                                avviso='Named value del tipo %s con lo stesso valore %d: %s' % (t, v, ', '.join(sorted(ns)))))
        if lid is None:
            continue
        el = name_of.get(lid) or str(lid)
        for n, v in sorted(vals.items(), key=lambda x: x[1]):
            tx = testo(lid, v)
            if tx is None:
                out.append(dict(tipo=t, elenco=el, nome=n, valore=v, esito='assente',
                                avviso='Named value %s.%s = %d: valore assente nell\'elenco di testi %s' % (t, n, v, el)))
                continue
            toks = [x.lower() for x in re.findall(r'[A-Z][a-z]*|[a-z]+|\d+', n)]
            toks = [x for x in toks if len(x) >= 2 and not x.isdigit()]
            ws = parole(tx)
            if toks and not any(w.startswith(x) or x.startswith(w) and len(w) >= 3 for x in toks for w in ws):
                out.append(dict(tipo=t, elenco=el, nome=n, valore=v, esito='testo',
                                avviso='Named value %s.%s = %d: il testo dell\'elenco %s («%s») non sembra concordare col nome'
                                       % (t, n, v, el, tx.strip())))
    return out


def textlist_names(E, tlists):
    """{nome elenco: id}: il record dell'elenco (intestazione ff + 32 byte + .. <id>) e' seguito dal nome
    con prefisso di lunghezza. Serve quando il testo dell'allarme cita un ID vecchio dell'elenco
    (elenco ricreato, OMB2600: CicloJB_MSG citato come 54242/24785, nel file e' 70280)."""
    out = {}
    for lid in tlists:
        pat = re.compile(rb'\xff.{32}.{2,4}.\x10.\x00' + re.escape(U32.pack(lid)) + rb'\x00{4}', re.S)
        for m in pat.finditer(E):
            seg = E[m.end():m.end() + 300]
            for k in re.finditer(rb'([\x03-\x60])([A-Za-z_][A-Za-z0-9_]*)', seg):
                if len(k.group(2)) >= k.group(1)[0] - 1 >= 2:
                    out.setdefault(k.group(2)[:k.group(1)[0] - 1].decode(), lid)
                    break
            break
    return out


# --------------------------------------------------------------------------- valori iniziali dei DB
DB_LAYOUT = {}     # (db, membro, ...) -> (bit offset, bit size, tipo)
UDT_LAYOUT = {}    # (tipo, membro, ...) -> (bit offset relativo, bit size, tipo)
DB_IMAGES = {}     # nome DB -> immagine di memoria dei valori iniziali (bytes) o None
DB_CTX = {}        # 'raw': .plf grezzo, 'E': flusso logico


def build_db_layout(groups):
    """Disposizione dei membri dei DB dagli accessi nelle tabelle ident (GlobalAccess: AO con BO/BS e TD)."""
    DB_LAYOUT.clear()
    UDT_LAYOUT.clear()
    cand = {}
    for g in groups:
        for e in g.values():
            if e['kind'] == 'InterfaceAccess' and e.get('aol') and len(e['aol']) >= 2:
                # membri di un tipo (UDT) visti da una variabile locale/riferimento: offset relativi al tipo
                m_ = re.search(r'Block&quot;\d+&quot;([^}]+)\}|Block"\d+"([^}]+)\}|UDT:-?\d+:(\S+)', e['aol'][0][3] or '')
                if m_:
                    udt = next(x for x in m_.groups() if x)
                    names_ = [udt]
                    for n, bo, bs, t in e['aol'][1:]:
                        if not n:
                            break
                        names_.append(n)
                        UDT_LAYOUT.setdefault(tuple(names_), (bo, bs, t))
            if e['kind'] != 'GlobalAccess' or not e.get('aol'):
                continue
            names = []
            for n, bo, bs, t in e['aol']:
                if not n:
                    continue
                names.append(n)
                c = cand.setdefault(tuple(names), {'bot': {}, 'bs': set()})
                c['bot'][(bo, t)] = c['bot'].get((bo, t), 0) + 1
                c['bs'].add(bs)
    for k, c in cand.items():
        (bo, t) = max(c['bot'], key=lambda x: c['bot'][x])     # versione piu' frequente (le vecchie sono rare)
        m = re.search(r'Array\[(-?\d+)\.\.(-?\d+)\]', t or '')
        bss = sorted(b for b in c['bs'] if b > 0)
        bs = bss[0] if bss else -1
        if m and bss:
            cnt = int(m.group(2)) - int(m.group(1)) + 1
            if len(bss) == 1 and cnt > 1 and bss[0] % cnt == 0:
                bs = bss[0] // cnt      # visto solo l'accesso all'intero array
        DB_LAYOUT[k] = (bo, bs, t)


def _payload(d, oid, maxchunks=4000):
    pat = re.compile(rb'\xff.{32}.{2,4}.\x10.\x00' + re.escape(U32.pack(oid)) + rb'\x00{4}', re.S)
    m = pat.search(d)
    if not m:
        return None
    out, last, n = bytearray(), m.end(), 0
    for zm in ZRE.finditer(d, m.end()):
        if zm.start() - last > 700:
            break
        r = _zchunk(d, zm.start())
        if not r:
            continue
        out += r[0]
        last = zm.start() + r[1]
        n += 1
        if n > maxchunks:
            break
    return bytes(out)


def db_image(name):
    """Immagine dei valori iniziali del DB `name`. Regola galvanica: se esiste il gemello 'c'+name
    (dati macchina in EPROM, es. cDBM_Campo) si usano i suoi valori."""
    for nm in ('c' + name, name):
        if nm in DB_IMAGES:
            if DB_IMAGES[nm] is not None:
                return nm, DB_IMAGES[nm]
            continue
        img = None
        E, d = DB_CTX.get('E'), DB_CTX.get('raw')
        if E is not None and d is not None:
            # V20/Software Unit: intestazione tra 'DB' e il nome. Lo stesso nome puo' avere piu' intestazioni (es. DB in
            # memoria di caricamento nei .zap17): la prima puo' puntare a un oggetto condiviso senza dati (immagine
            # vuota), quindi vale la prima che ha un'immagine non vuota
            for m in re.finditer(rb'\x01\x01\x03DB(?:.{30,80}?)?' + re.escape(bytes([len(nm) + 1]) + nm.encode()), E, re.S):
                r = re.search(rb'\x4e\x20..\x11\x10\x22\x00(....)\x00{4}', E[m.start():m.start() + 4000], re.S)
                if not r:
                    continue
                p_ = _payload(d, U32.unpack(r.group(1))[0])
                if img is None:
                    img = p_
                if p_:
                    img = p_
                    break
        DB_IMAGES[nm] = img
        if img is not None:
            return nm, img
    return None, None


TYPE_FMT = {'UInt': '<H', 'Int': '<h', 'USInt': '<B', 'SInt': '<b', 'Byte': '<B', 'Word': '<H', 'DWord': '<I',
            'DInt': '<i', 'UDInt': '<I', 'Real': '<f', 'LReal': '<d', 'Char': '<B'}


def db_value(path):
    """Valore iniziale di 'DB.membro[i].membro...' (indici numerici). None se non determinabile."""
    toks = re.findall(r'([A-Za-z_][A-Za-z0-9_]*)(?:\[(\d+)\])?', path)
    if len(toks) > 2 and (toks[0][0],) not in DB_LAYOUT and (toks[0][0] + '.' + toks[1][0],) in DB_LAYOUT:
        toks = [(toks[0][0] + '.' + toks[1][0], toks[1][1])] + toks[2:]     # nome del DB con il punto (Carro01.DBM_Carro)
    if len(toks) < 2:
        return None
    db = toks[0][0]
    names, bit = [db], 0
    udt_path = None
    lay = None
    for n, idx in toks[1:]:
        names.append(n)
        lay = DB_LAYOUT.get(tuple(names)) if udt_path is None else None
        if lay is None:
            # membro non visto come accesso globale: disposizione del tipo dell'elemento (es. UCmp_DM_Dosatrice)
            if udt_path is None:
                prev = DB_LAYOUT.get(tuple(names[:-1])) or (0, 0, '')
                m_ = re.search(r'of "?([^"\]]+)"?$', (prev[2] or '').replace('&quot;', '"'))
                if not m_:
                    return None
                udt_path = [m_.group(1)]
            udt_path.append(n)
            lay = UDT_LAYOUT.get(tuple(udt_path))
            if not lay:
                return None
        bo, bs, t = lay
        bit += bo
        if idx:
            m = re.search(r'Array\[(-?\d+)\.\.(-?\d+)\]', t or '')
            lo = int(m.group(1)) if m else 0
            bit += (int(idx) - lo) * bs
    typ = (lay or (0, 0, ''))[2] or ''
    base = typ.split(':')[0]
    nm, img = db_image(db)
    if not img or bit < 0:
        return None          # immagine assente o indice fuori dall'array (es. indice 0 di Array[1..n])
    if base in ('String', 'WString') and bit % 8 == 0:
        p = bit // 8
        if base == 'String':
            if p + 2 > len(img):
                return None
            ln = img[p + 1]
            return "'%s'" % img[p + 2:p + 2 + ln].decode('latin1', 'replace')
        if p + 4 > len(img):
            return None
        ln = struct.unpack_from('>H', img, p + 2)[0]
        return "'%s'" % img[p + 4:p + 4 + 2 * ln].decode('utf-16-be', 'replace')
    if base == 'Bool':
        p = bit // 8
        return bool(img[p] >> (bit % 8) & 1) if p < len(img) else None
    fmt = TYPE_FMT.get(base)
    if not fmt or bit % 8:
        return None
    p = bit // 8
    if p + struct.calcsize(fmt) > len(img):
        return None
    v = struct.unpack_from(fmt, img, p)[0]
    return round(v, 6) if isinstance(v, float) else v


def db_value_at(db, aol):
    """Valore iniziale di un membro di un DB passato come parametro (es. DBM_Carro: Carri_Base.UDB_DM_Carro):
    aol = disposizione dell'accesso nel blocco chiamato [(param, bo, bs, tipo), (membro, bo, bs, tipo), ...];
    l'offset del membro nel DB e' la somma degli offset dei membri (il primo e' il parametro)."""
    if not aol or len(aol) < 2 or any('[' in (n or '') for n, _, _, _ in aol):
        return None
    bit = sum(bo for _, bo, _, _ in aol[1:])
    typ = (aol[-1][3] or '').split(':')[-1]
    nm, img = db_image(db)
    if not img or bit < 0:
        return None
    if typ == 'Bool':
        p = bit // 8
        return bool(img[p] >> (bit % 8) & 1) if p < len(img) else None
    fmt = TYPE_FMT.get(typ)
    if not fmt or bit % 8 or bit // 8 + struct.calcsize(fmt) > len(img):
        return None
    v = struct.unpack_from(fmt, img, bit // 8)[0]
    return round(v, 6) if isinstance(v, float) else v


def scl_ref_path(el, lookup, depth=0):
    """Percorso testuale di un'espressione di accesso (eventualmente REF(...)) con gli indici valutati:
    es. REF("DBM_Campo".RegTemperatura[#NrRegTemp]) -> 'DBM_Campo.RegTemperatura[29]'."""
    if el is None or depth > 30:
        return None
    out, ch, i = [], list(el), 0
    while i < len(ch):
        c = ch[i]
        t = c.tag
        if t == 'SymVa':
            nm = (c.get('ODN') or '').replace('"', '').replace('#', '')
            if nm:
                out.append(nm)
        elif t == 'Dot':
            out.append('.')
        elif t == 'BoxO':
            j = i + 1
            idx = None
            while j < len(ch) and ch[j].tag != 'BoxC':
                if ch[j].tag == 'Expression':
                    idx = scl_eval(ch[j], lookup)
                j += 1
            if not isinstance(idx, int):
                return None
            out.append('[%d]' % idx)
            i = j
        elif t == 'Expression':
            sub = scl_ref_path(c, lookup, depth + 1)
            if sub is None:
                return None
            out.append(sub)
        elif t in ('OpRef', 'OpDeref', 'BracO', 'BracC', 'BL', 'NL'):
            pass
        else:
            return None
        i += 1
    return ''.join(out)


# --------------------------------------------------------------------------- CPU (software PLC)
def parse_plc_names(E, cont_ids):
    """Nome della CPU per ogni contenitore software (rif. `03 20 .. 1c 10 10 00 <id>` nelle istanze).
    Il nome compare nei record degli allarmi di sistema della CPU, ripetuto una volta per lingua
    (`<len>PLC_Main<len>PLC_Main<len>PLC_Main...`), vicino al riferimento al contenitore."""
    rep = re.compile(rb'([\x02-\x40])([A-Za-z][\x20-\x7e]{0,62}?)(?:\1\2){2,}', re.S)
    names = {}
    for cid in cont_ids:
        pat = re.escape(b'\x1c\x10\x10\x00' + U32.pack(cid) + b'\x00' * 4)
        cnt = {}
        for k, m in enumerate(re.finditer(pat, E)):
            if k > 20000:
                break
            seg = E[max(0, m.start() - 700):m.start() + 100]
            for x in rep.finditer(seg):
                if len(x.group(2)) == x.group(1)[0] - 1:
                    nm = x.group(2).decode()
                    cnt[nm] = cnt.get(nm, 0) + 1
        # costanti e versioni ripetute vicino al riferimento (es. 'W#16#4302' = Config di un PosEV, 'V0.3.0') non sono nomi
        # di CPU: si scartano; se restano nomi che iniziano con PLC/CPU, valgono solo quelli
        cnt = {k_: v_ for k_, v_ in cnt.items() if not re.search(r'#|^[A-Za-z]?\d+(\.\d+)+$|^V\d', k_) and len(k_) >= 3}
        if any(re.match(r'(?i)(plc|cpu)', k_) for k_ in cnt):
            cnt = {k_: v_ for k_, v_ in cnt.items() if re.match(r'(?i)(plc|cpu)', k_)}
        if cnt:
            names[cid] = max(cnt, key=lambda k_: cnt[k_])
        else:
            # riserva (progetti senza allarmi di sistema): nome 'PLC...'/'CPU...' seguito dal marcatore 'T 00'
            pat2 = re.escape(U32.pack(cid) + b'\x00' * 4)
            for k, m in enumerate(re.finditer(pat2, E)):
                if k > 4000:
                    break
                seg = E[max(0, m.start() - 400):m.start() + 400]
                for x in re.finditer(rb'([\x03-\x30])((?:PLC|CPU|Plc|Cpu)[A-Za-z0-9_ .\-]{0,40})T\x00', seg):
                    if len(x.group(2)) == x.group(1)[0] - 1:
                        nm = x.group(2).decode()
                        cnt[nm] = cnt.get(nm, 0) + 1
            if cnt:
                # il nome del PLC compare anche ripetuto (<len>PLC_Carro01<len>PLC_Carro01) nel record del dispositivo;
                # le cartelle (es. 'Subfolder.CPU Remota') no: si preferiscono i nomi ripetuti
                def _rip(nm):
                    b_ = nm.encode()
                    lp = bytes([len(b_) + 1]) + b_
                    return E.count(lp + lp)
                rip = {nm: _rip(nm) for nm in cnt}
                names[cid] = max(cnt, key=lambda k_: (rip[k_] > 0, cnt[k_]))
                if rip[names[cid]] > 0:
                    continue
            # nome del dispositivo ripetuto due volte subito dopo il riferimento al contenitore
            # ('1c 10 10 00 <id> ... <len>PLC_Carro01<len>PLC_Carro01', es. SLB2500 senza allarmi di sistema)
            rep2 = re.compile(rb'([\x02-\x40])([A-Za-z][\x20-\x7e]{0,62}?)\1\2', re.S)
            c2 = {}
            for k, m in enumerate(re.finditer(pat, E)):
                if k > 20000:
                    break
                for x in rep2.finditer(E[m.end():m.end() + 80]):
                    if len(x.group(2)) == x.group(1)[0] - 1:
                        nm = x.group(2).decode()
                        c2[nm] = c2.get(nm, 0) + 1
            if c2:
                names[cid] = max(c2, key=lambda k_: c2[k_])
    return names


# --------------------------------------------------------------------------- lingue del progetto
CULTURE_RE = re.compile(rb'\x0c([a-z]{2,3}-[A-Z]{2})\((\d+)\)', re.S)
CREF_RE = re.compile(rb'(.)\x20\x01\x00\x09\x10\x01\x00(....)\x00{4}', re.S)
PROJ_SIG = re.compile(rb'\x40\x20\x01\x00\x09\x10\x01\x00(....)\x00{4}\x60\x20\x10\x00\x24\x10\x10\x00', re.S)


def parse_project_languages(E):
    """Lingue attive del progetto (Impostazioni progetto > Lingue).
    Oggetti cultura: '...<id> ... 0c "it-IT(1040)"'. Nel record del progetto i riferimenti
    18 20 01 00 09 10 01 00 <id> sono le lingue del progetto, 40 20 .. la lingua di riferimento,
    3e 20 .. la lingua di editing. Se il record del progetto non ha l'elenco (formato diverso, es.
    progetto convertito), si usa il record della biblioteca di progetto (ProjectLib), che nei test
    riporta le stesse lingue. Ritorna dict(active=[lcid], reference=lcid, editing=lcid, source=str) o None."""
    cul = {}
    for m in CULTURE_RE.finditer(E):
        pre = E[max(0, m.start() - 300):m.start()]
        ids = [U32.unpack(x.group(1))[0] for x in re.finditer(rb'\x09\x10\x01\x00(....)\x00{4}', pre, re.S)]
        if ids:
            cul[ids[-1]] = int(m.group(2))
    if not cul:
        return None

    def refs(a, b):
        out = {}
        for x in CREF_RE.finditer(E, max(0, a), b):
            i = U32.unpack(x.group(2))[0]
            if i in cul:
                out.setdefault(x.group(1)[0], [])
                if cul[i] not in out[x.group(1)[0]]:
                    out[x.group(1)[0]].append(cul[i])
        return out
    res = None
    for m in PROJ_SIG.finditer(E):          # l'ultima versione del record vince
        r = refs(m.start() - 900, m.start() + 60)
        ref_l = cul.get(U32.unpack(m.group(1))[0])
        res = dict(active=r.get(0x18, []), reference=ref_l, editing=(r.get(0x3e) or [None])[0],
                   source='progetto')
    if res is None or not res['active']:
        for m in re.finditer(rb'\x0bProjectLib', E):
            r = refs(m.start(), m.start() + 700)
            if r.get(0x18):
                res = dict(active=r[0x18], reference=(res or {}).get('reference') or (r.get(0x40) or [None])[0],
                           editing=(res or {}).get('editing') or (r.get(0x3e) or [None])[0],
                           source='biblioteca di progetto')
    m_ext = re.search(r'\.zap(\d+)$', SRC_PATH[0].lower())
    # solo progetti convertiti da versioni vecchie (.zap17 o precedenti): in quelli piu' recenti la biblioteca di
    # progetto e' attendibile (Comipont: solo italiano attivo, ma restano riferimenti alle lingue disattivate)
    if (res and res['source'] == 'biblioteca di progetto' and len(res['active']) <= 1
            and (not m_ext or int(m_ext.group(1)) <= 17 or os.environ.get('ZLINGUEOLD'))):
        # progetti convertiti (.zap17): ne' il record del progetto ne' quello della biblioteca hanno l'elenco completo
        # (la biblioteca puo' avere solo la lingua base). Gli altri oggetti del progetto (dispositivi, testi) portano
        # l'elenco delle lingue attive: vale quello piu' ricorrente tra i gruppi di riferimenti che contengono la lingua
        # base (almeno 5 volte e con piu' lingue di quelle gia' trovate)
        grp, cur_, ult = [], [], None
        for x in CREF_RE.finditer(E):
            i = U32.unpack(x.group(2))[0]
            if i not in cul:
                continue
            if cur_ and x.start() - ult > 400:
                grp.append(cur_)
                cur_ = []
            cur_.append((x.group(1)[0], cul[i]))
            ult = x.start()
        if cur_:
            grp.append(cur_)
        freq = {}
        for g_ in grp:
            att = frozenset(l for t_, l in g_ if t_ == 0x18)
            # solo gruppi con la stessa lingua di riferimento e di editing del progetto (i gruppi delle librerie globali
            # hanno altre lingue di editing: i loro elenchi non sono quelli del progetto)
            if (res['reference'] in att and len(att) > len(res['active'])
                    and {l for t_, l in g_ if t_ == 0x40} <= {res['reference']}
                    and {l for t_, l in g_ if t_ == 0x3e} <= {res.get('editing') or res['reference']}):
                freq[att] = freq.get(att, 0) + 1
        if freq:
            cand = [k_ for k_ in freq if freq[k_] >= 5]
            best = max(cand, key=lambda k_: (len(k_), freq[k_])) if cand else None
            if best:
                res['active'] = sorted(best, key=lambda l: (l != res['reference'], l))
                res['source'] = 'oggetti del progetto (elenco piu\' ricorrente)'
    if res and res['reference'] and res['reference'] not in res['active']:
        res['active'].insert(0, res['reference'])
    return res if res and res['active'] else None


# --------------------------------------------------------------------------- risoluzione
def index_from_instance_name(db, parts):
    """Simula il trucco GetInstanceName(size=-6) + FIND '[' + MID + S_CONV usato nei progetti:
    ultimi 6 caratteri del nome istanza completo, numero tra '[' e ']'."""
    name = '%s.%s' % (db or '', '.'.join(parts))
    tail = name[-6:]
    i = tail.find('[')
    if i < 0:
        return None
    ini = i + 2
    end = len(tail) - ini
    try:
        return int(tail[ini - 1:ini - 1 + end])
    except ValueError:
        return None


def resolve_operand(op, chain, assigns=None, notes=None):
    """op: operando del blocco che contiene l'allarme.
    chain: [(fb, argomenti passati a fb, blocco chiamante)] dal piu' esterno al piu' interno.
    Risale la catena delle chiamate finche' trova una costante o un tag. Una variabile locale non passata
    come parametro si cerca tra le assegnazioni del blocco (MOVE in KOP): se ha una sola sorgente la si usa."""
    assigns = assigns or {}
    level = len(chain) - 1
    steps = 0
    while op and op['kind'] == 'local' and steps < 30:
        steps += 1
        name = op['text'].split('.')[0]
        if level >= 0:
            fb, args, caller = chain[level][:3]
        else:
            fb, args, caller = (chain[0][2] if chain else None), {}, None
        if name in args and args[name]['kind'] != 'none':
            op = args[name]
            level -= 1
            continue
        v = scl_value(chain, level, op['text'], notes)
        if v is not None:
            op = dict(kind='const', text=str(v), value=str(v))
            continue
        srcs = assigns.get((fb, op['text'])) or assigns.get((fb, name))
        tutte_calcolabili = False
        if srcs and len({(s_['kind'], s_['text']) for s_ in srcs}) > 1:
            # alternative: se una sola e' calcolabile (catena di chiamate / SCL), si usa quella
            # si sceglie solo se TUTTE le alternative sono calcolabili e danno lo stesso valore: un'alternativa
            # non calcolabile puo' essere proprio quella che vale (es. PosEV: PRI.NrIstanza ha priorita' se <> 0)
            res_, all_ok = {}, True
            for s_ in srcs:
                r_ = resolve_operand(s_, chain[:level + 1], assigns, None) if s_['kind'] == 'local' else s_
                if r_['kind'] == 'const':
                    res_[str(r_['value'])] = (s_, r_)
                else:
                    all_ok = False
            tutte_calcolabili = all_ok
            if all_ok and len(res_) == 1:
                s_, r_ = next(iter(res_.values()))
                if notes is not None:
                    notes.append('%s: le assegnazioni (%s) danno tutte %s = %s'
                                 % (name, ', '.join(sorted({x['text'] for x in srcs})), s_['text'], r_['value']))
                op = r_
                continue
        if srcs:
            uniq = {(s['kind'], s['text']) for s in srcs}
            if len(uniq) > 1:
                sc_ = scelta_assegnazione(fb, name)
                pick_ = [s_ for s_ in srcs if s_['text'] == sc_] if sc_ else []
                if pick_:
                    if notes is not None:
                        notes.append('%s: tra le assegnazioni (%s) vale %s (regola scelta)'
                                     % (name, ', '.join(sorted(t_ for _, t_ in uniq)), sc_))
                    op = pick_[0]
                    continue
                pil_ = rule_field(fb, 'variabili_pilota')
                if pil_ and not pick_:
                    import fnmatch
                    pats_ = [pil_] if isinstance(pil_, str) else list(pil_)
                    pk_ = [s_ for s_ in srcs if any(fnmatch.fnmatchcase(s_['text'].lower(), str(p_).lower()) for p_ in pats_)]
                    if pk_ and len({s_['text'] for s_ in pk_}) == 1:
                        if notes is not None:
                            notes.append('%s: tra le assegnazioni (%s) vale %s (variabile pilota)'
                                         % (name, ', '.join(sorted(t_ for _, t_ in uniq)), pk_[0]['text']))
                        op = pk_[0]
                        continue
            seq_ = rule_field(fb, 'assegnazioni_sequenziali')
            if seq_:
                import fnmatch
                pq_ = [seq_] if isinstance(seq_, str) else list(seq_)
                if any(fnmatch.fnmatchcase(name.lower(), str(p_).lower()) for p_ in pq_):
                    # variabile riassegnata in tempi diversi per scopi diversi (es. PosEV: LTipo_PA per XPos1 e per
                    # XPos2): le alternative sono le varianti del testo, non un uso ambiguo da chiedere
                    tutte_calcolabili = True
            if len(uniq) == 1:
                if notes is not None:
                    notes.append('%s assegnata nel codice di %s (MOVE %s)' % (name, fb, srcs[0]['text']))
                op = srcs[0]
                continue
            alts = []
            for s_ in srcs:
                if (s_['kind'], s_['text']) not in {(a_['kind'], a_['text']) for a_ in alts}:
                    alts.append(s_)
            # uso ambiguo solo se un'alternativa non e' calcolabile: se tutte danno un valore (es. PosEV: LTipo_PA vale
            # Tipo_Pos1 o Tipo_Pos2 secondo la condizione), sono le varianti del testo e non c'e' nulla da scegliere
            if not tutte_calcolabili:
                CURRENT.setdefault('ambigui', []).append((fb, name, sorted(t for _, t in uniq)))
            return dict(kind='alts', alts=alts, text='%s (assegnata in piu\' punti: %s)'
                        % (name, ', '.join(sorted(t for _, t in uniq))))
        if SCL_ASSIGNS.get((fb, name)) or SCL_ASSIGNS.get((fb, op['text'])):
            # assegnata nel codice SCL del blocco con un valore non determinabile staticamente: valore di runtime
            return dict(kind='runtime', text='%s (calcolata a runtime in %s)' % (name, fb))
        if level >= 0:
            if '.' in op['text'] and op['text'].split('.')[0] == name:
                return dict(kind='default', text="%s (valore non assegnato nel blocco: scritto altrove nel progetto)" % op['text'])
            return dict(kind='default', text='%s (parametro non collegato)' % name)
        return dict(kind='local', text='%s (variabile locale di %s)' % (name, fb))
    return op or dict(kind='none', text='(non collegato)')


STR_FN = {'MID', 'FIND', 'LEFT', 'RIGHT', 'DELETE', 'INSERT', 'STRG_VAL', 'S_CONV', 'LEN', 'CONCAT'}


def _expr_names(el):
    fns, vars_ = set(), set()
    for n in el.iter():
        if n.tag == 'FctCa':
            sub = n.find('Sub')
            if sub is not None:
                fns.add((sub.get('ODN') or '').upper())
        elif n.tag == 'SymVa':
            vars_.add((n.get('ODN') or '').replace('#', '').replace('"', ''))
    return fns, vars_


def name_derived(block, var, depth=0):
    """True se nel blocco la variabile e' ricavata dal nome dell'istanza (manipolazione di stringhe:
    MID/FIND/STRG_VAL/S_CONV/STRING_TO_*, variabili LAppStr/LIndx...). Se il blocco non ha assegnazioni SCL
    (blocco KOP, es. PA_Singolo_BOOL) si accetta la vecchia regola (True)."""
    if depth > 4:
        return False
    owned = [k for k in SCL_ASSIGNS if k[0] == block]
    if not owned:
        return True
    base = var.split('.')[0]
    recs = SCL_ASSIGNS.get((block, var)) or SCL_ASSIGNS.get((block, base)) or []
    for r in recs:
        fns, vars_ = _expr_names(r['rhs'])
        if fns & STR_FN or any(f.startswith('STRING_TO_') or f.startswith('WSTRING_TO_') for f in fns):
            return True
        if any(v.startswith(('LAppStr', 'LIndx', 'LStr')) for v in vars_):
            return True
        vs = {v for v in vars_ if v}
        if len(vs) == 1 and not (fns - {f for f in fns if '_TO_' in f}):
            v = vs.pop()
            if v != var and v in {k[1] for k in owned} and name_derived(block, v, depth + 1):
                return True
    return False


ALL_CALLS = []      # tutte le chiamate del progetto (per risalire ai parametri IN/OUT passati come riferimento)


def _pri_da_chiamata(chain, level, inst, member, depth):
    """Membro `member` della struttura PRI statica di un'istanza (es. PosEV EV_Hirth, PRI.NrIstanza): non e' scritta
    dal blocco ne' dal suo chiamante diretto, ma da un altro blocco (es. Tavola) al quale il chiamante passa
    `<istanza>.PRI` come parametro IN/OUT (equivale a un riferimento). Si cerca quella chiamata e si valuta
    l'assegnazione SCL `<parametro>.<membro>` nel blocco chiamato, con gli argomenti di quella chiamata (es. NrFL)."""
    caller = chain[level][2]
    key = _norm_name(inst) + '.PRI'
    for c in ALL_CALLS:
        if c['owner'] != caller or c['callee'] in ('Program_Alarm', 'MOVE'):
            continue
        for par, a in (c['args'] or {}).items():
            if not (isinstance(a, dict) and a.get('kind') == 'local' and _norm_name(a.get('text') or '') == key):
                continue
            recs = SCL_ASSIGNS.get((c['callee'], '%s.%s' % (par, member)))
            if not recs:
                continue
            recs = [r for r in recs if not r['cond']] or recs
            if len(recs) > 6:
                continue
            syn = list(chain[:level]) + [(c['callee'], c['args'], caller, c.get('inst'))]
            memo_old = CURRENT.get('memo')
            CURRENT['memo'] = {}
            try:
                vals = {scl_eval(r['rhs'], lambda v: scl_value(syn, level, v, None, depth + 1)) for r in recs}
            finally:
                CURRENT['memo'] = memo_old
            vals.discard(None)
            if len(vals) == 1:
                return vals.pop()
    return None


def _catena_verso(blocco, d=0):
    """catena di chiamate (dal blocco radice) fino a `blocco`, se il blocco e' richiamato in un solo punto"""
    if d > 8:
        return None
    cs = [c for c in ALL_CALLS if c['callee'] == blocco and c['callee'] not in ('Program_Alarm', 'MOVE')]
    if not cs:
        return []
    if len({id(c['args']) for c in cs}) > 1 and len({(c['owner'], c.get('inst')) for c in cs}) > 1:
        return None
    c = cs[0]
    su = _catena_verso(c['owner'], d + 1)
    if su is None:
        return None
    return su + [(blocco, c['args'], c['owner'], c.get('inst'))]


def _scl_da_globale(G, rest, depth):
    """Membro `rest` di un dato globale G (es. DB_Impianto.FL1.Tavola.Stato.NrFL) scritto da un altro blocco che riceve
    G come parametro IN/OUT (es. Tavola: Interfaccia.Stato.NrFL := NrFL): si valuta quell'assegnazione SCL con gli
    argomenti della chiamata che passa proprio G."""
    for c in ALL_CALLS:
        if c['callee'] in ('Program_Alarm', 'MOVE'):
            continue
        for par, a in (c['args'] or {}).items():
            if not (isinstance(a, dict) and a.get('kind') == 'global' and _norm_name(a.get('text') or '') == G):
                continue
            recs = SCL_ASSIGNS.get((c['callee'], par + rest))
            if not recs:
                continue
            recs = [r for r in recs if not r['cond']] or recs
            if len(recs) > 6:
                continue
            su = _catena_verso(c['owner'])
            if su is None:
                continue
            syn = su + [(c['callee'], c['args'], c['owner'], c.get('inst'))]
            lvl = len(syn) - 1
            memo_old = CURRENT.get('memo')
            CURRENT['memo'] = {}
            try:
                vals = {scl_eval(r['rhs'], lambda v: scl_value(syn, lvl, v, None, depth + 1)) for r in recs}
            finally:
                CURRENT['memo'] = memo_old
            vals.discard(None)
            if len(vals) == 1:
                return vals.pop()
    return None


def scl_value(chain, level, name, notes=None, depth=0):
    """Valore costante di una variabile `name` vista dal blocco chain[level], cercandola:
    1) tra gli argomenti della chiamata del blocco (e risalendo); 2) tra le assegnazioni SCL nel blocco;
    3) tra le assegnazioni SCL nel chiamante a `<istanza>.<name>` (es. #EV_X.NrIstanza := ...)."""
    if depth > 12:
        return None
    memo = CURRENT.setdefault('memo', {})
    key = (level, name)
    if key in memo:
        return memo[key]
    memo[key] = None            # protezione da cicli
    v = _scl_value(chain, level, name, notes, depth)
    memo[key] = v
    return v


def _scl_value(chain, level, name, notes=None, depth=0):
    if level >= 0:
        fb, args, caller, inst = (tuple(chain[level]) + (None,))[:4]
    else:
        fb, args, caller, inst = (chain[0][2] if chain else None), {}, None, None
    base = name.split('.')[0]
    a = args.get(name) or args.get(base)
    if a is not None and a['kind'] != 'none':
        if a['kind'] == 'const':
            return scl_const(str(a['value']))
        if a['kind'] == 'local':
            return scl_value(chain, level - 1, a['text'], notes, depth + 1)
        if a['kind'] == 'global' and name != base and is_runtime_db((a.get('text') or '').split('.')[0]) \
                and not os.environ.get('ZNOPRILINK'):
            return _scl_da_globale(_norm_name(a['text']), name[len(base):], depth)
        return None

    def ev(recs, lvl, label):
        recs = [r for r in recs if not r['cond']] or recs
        if len(recs) > 6:
            return None          # troppe assegnazioni diverse: valore non determinabile staticamente
        vals = {scl_eval(r['rhs'], lambda v: scl_value(chain, lvl, v, None, depth + 1)) for r in recs}
        vals.discard(None)
        if len(vals) == 1:
            v = vals.pop()
            if notes is not None:
                notes.append('%s calcolato dal codice SCL di %s = %s' % (label, recs[0]['owner'], v))
            return v
        return None
    recs = SCL_ASSIGNS.get((fb, name))
    if recs:
        v = ev(recs, level, name)
        if v is not None:
            return v
    # numero ricavato da GetSymbolName(#Param, -6) con Param = elemento d'array globale (St[n]): si usa l'indice
    if (fb in GSN_INPUTS and '.' not in name and not os.environ.get('ZNOSYMIDX') and SCL_ASSIGNS.get((fb, base))
            and name_derived(fb, base)):
        for pin_ in sorted(GSN_INPUTS.get(fb, ())):
            a_ = args.get(pin_)
            if a_ and a_.get('sym') and '[' in a_['sym']:
                n_ = index_from_instance_name('', [a_['sym']])
                if n_ is not None:
                    if notes is not None:
                        notes.append('%s = indice di %s (ricavato dal nome del simbolo)' % (name, a_['sym']))
                    return n_
    # variabile ricavata dal nome dell'istanza (GetSymbolName/GetInstanceName + stringhe) -> indice [n]
    if (fb in GETINST and CURRENT.get('index') is not None and SCL_ASSIGNS.get((fb, base))
            and not (depth == 0 and 'string' in (CURRENT.get('sd_fmt') or '').lower())
            and name_derived(fb, base) and '.' not in name):
        if notes is not None:
            notes.append('%s = indice dell\'istanza [%s] (ricavato dal nome)' % (name, CURRENT['index']))
        return CURRENT['index']
    # accesso a struttura via riferimento/copia: DM.NrVasca con DM := REF("DBM_Campo".X[i]) -> valore del DB
    if '.' in name:
        rest = name[len(base):]
        for r in [r for r in SCL_ASSIGNS.get((fb, base), []) if not r['cond']] or SCL_ASSIGNS.get((fb, base), []):
            pth = scl_ref_path(r['rhs'], lambda v: scl_value(chain, level, v, None, depth + 1))
            if pth and pth.split('.')[0] in DB_DBNAMES and not is_runtime_db(pth.split('.')[0]):
                v = db_value(pth + rest)
                if v is not None and DBVAL['off'] and DBVAL_VARIABLE(pth.split('.')[0], v):
                    DBVAL.setdefault('roots', set()).add(pth + rest)
                    return Rt('g:' + pth + rest)      # dato impostabile (HMI): controllo SIG senza il valore iniziale
                if v is not None:
                    if notes is not None:
                        notes.append('%s = %s%s = %s (valore iniziale di %s)' % (name, pth, rest, v, db_image(pth.split('.')[0])[0]))
                    return v
    if inst and level >= 0:
        tgt = '%s.%s' % (inst, name)
        recs = SCL_ASSIGNS.get((caller, tgt))
        if not recs:
            cand = SCL_ASSIGNS_BY_TARGET.get(tgt, [])
            if len({r['owner'] for r in cand}) == 1:
                recs = cand
        if recs:
            return ev(recs, level - 1, tgt)
    if inst and level >= 1 and name.startswith('PRI.') and not os.environ.get('ZNOPRILINK'):
        return _pri_da_chiamata(chain, level, inst, name[4:], depth)
    return None


SIG_NEVER = [False]
DBVAL = dict(off=False)               # valori iniziali dei DB come costanti: disattivabile (dati impostabili da HMI)
def DBVAL_VARIABLE(root, v):
    """Valore iniziale di un DB da non considerare fisso nel controllo della condizione SIG.
    Regola di Oscar: i dati (configurazione, abilitazioni dei controlli, valori impostati) non tolgono l'allarme;
    lo tolgono solo i collegamenti fisici mancanti (sensore, feedback, ingresso) e il FALSE sulla chiamata."""
    return True


# Regole dei blocchi (file regole.yaml dell'app; qui i valori predefiniti). Ruoli:
#   attuatore / gestione: un collegamento mancante (sensore, feedback, ingresso) rende l'allarme o la variante non
#     generabile; i dati dei DB invece non lo tolgono (salvo dati_config_escludono: PosEV, Config = presenza sensori)
#   generico: allarme sempre generabile (tranne FALSE sul segnale o sull'EN della chiamata)
DEFAULT_RULES = dict(
    blocchi=[
        dict(nome=['PosEV*'], ruolo='attuatore',
             allarmi={'AL_Contemp': dict(richiede=['XPos1', 'XPos2']),
                      'AL_CtrlMov': dict(uno_di=['XPos1', 'XPos2'])},
             assegnazioni_sequenziali=['LTipo_PA'],
             nota='sensori di posizione: contano i pin XPos1/XPos2 collegati (non i bit di Config); LTipo_PA e\' riassegnata in sequenza (Pos1 e Pos2): non e\' un uso ambiguo'),
        dict(nome=['CtrlK*'], ruolo='attuatore', richiede_uno_di=['V', 'K'],
             allarmi={'AL_V': dict(richiede=['V']), 'AL_KOff': dict(richiede=['K']), 'AL_KOn': dict(richiede=['K'])},
             nota='V = controllo del salvamotore, K = controllo del teleruttore: AL_V e AL_KOff/AL_KOn solo se collegati; W_Spento dipende da PowerON e condizioni di marcia, quindi resta sempre attivo'),
        dict(nome=['AccMot*', 'AccInverter*', 'EVM*', 'MC_*'], ruolo='attuatore'),
        dict(nome=['LivelliRabbocco*', 'LivelliRabbAna*'], ruolo='attuatore',
             allarmi={'W_RabbBloc': dict(richiede=['QRabbocco']), 'W_SvuotBloc': dict(richiede=['QSvuotamento'])},
             nota='tempo massimo di rabbocco/svuotamento solo se l\'uscita corrispondente e\' collegata'),
        dict(nome=['Rotobarile*'], ruolo='attuatore',
             allarmi={'AL_V': dict(richiede=['V']), 'AL_KVOff': dict(richiede=['K']), 'AL_KVOn': dict(richiede=['K'])},
             nota='rotobarile: salvamotore (V) e teleruttore (K) come CtrlK; ogni allarme solo se il suo ingresso e\' collegato'),
        dict(nome=['Dosatrice*'], ruolo='attuatore',
             allarmi={'AL_K': dict(uno_di=['V', 'K'], varianti={4: {0: ['V'], 1: ['K'], 2: ['K']}})},
             nota='dosatrici: salvamotore (V) e feedback (K) solo se collegati; serbatoio vuoto sempre attivo (dipende anche dal livello nei dati macchina)'),
        dict(nome=['Pompa', 'Pompa_*'], ruolo='attuatore',
             allarmi={'AL_K': dict(uno_di=['V', 'K'], varianti={4: {0: ['V'], 1: ['K'], 2: ['K']}}),
                      'AL_KVent': dict(uno_di=['V_Vent', 'K_Vent'], varianti={4: {0: ['V_Vent'], 1: ['K_Vent'], 2: ['K_Vent']}}),
                      'PO_AL_Flux': dict(richiede=['FlussostatoOK']),
                      'AG_Emerg': dict(richiede=['EmergenzaOK'])},
             nota='pompe: salvamotore (V), feedback (K), ventilazione, flussostato ed emergenza solo se collegati'),
        dict(nome=['RegTemp*'], ruolo='attuatore',
             allarmi={'AL_ErroreSonda': dict(richiede=['SondaTemp']),
                      'AL_ErroreSondaAux': dict(richiede=['SondaTempAux']),
                      'AL_LimDiffSonde': dict(richiede=['SondaTemp', 'SondaTempAux']),
                      'W_CtrlDiffSonde': dict(richiede=['SondaTemp', 'SondaTempAux']),
                      'AL_KRiscald': dict(uno_di=['V_Riscaldamento', 'K_Riscaldamento'], varianti={3: {0: ['V_Riscaldamento'], 1: ['K_Riscaldamento'], 2: ['K_Riscaldamento']}}),
                      'AL_KRiscaldAux': dict(uno_di=['V_RiscaldamentoAux', 'K_RiscaldamentoAux'], varianti={3: {0: ['V_RiscaldamentoAux'], 1: ['K_RiscaldamentoAux'], 2: ['K_RiscaldamentoAux']}}),
                      'AL_KRaffred': dict(uno_di=['V_Raffreddamento', 'K_Raffreddamento'], varianti={3: {0: ['V_Raffreddamento'], 1: ['K_Raffreddamento'], 2: ['K_Raffreddamento']}}),
                      'AL_KVent1': dict(uno_di=['V_Ventilazione1', 'K_Ventilazione1'], varianti={3: {0: ['V_Ventilazione1'], 1: ['K_Ventilazione1'], 2: ['K_Ventilazione1']}}),
                      'AL_KVent2': dict(uno_di=['V_Ventilazione2', 'K_Ventilazione2'], varianti={3: {0: ['V_Ventilazione2'], 1: ['K_Ventilazione2'], 2: ['K_Ventilazione2']}})},
             statiche_false_nomi=['Simboli.Pres_*', 'MSG.AL_K*', 'MSG.AL_V*', 'MSG.AL_ErroreSondaAux'],
             nota='regolatori di temperatura: i Pres_* (simboli collegati) partono da FALSE'),
        dict(nome=['Inverter*'], ruolo='attuatore', segnaposto_valori={'LErrorCode': 'Err_Code', '*Error Code': 'Err_Code'},
             nota='inverter: il codice errore (elenco di testi) e\' un valore runtime, nel testo compare come Err_Code'),
        dict(nome=['Carro*', 'Trasf*'], ruolo='attuatore', elenca_valori=['Galv_*_Core_FCErrors', 'Galv_*_Core_OperErrors'],
             nota='carri e trasferitori: il codice di errore restituito dalle funzioni (elenchi Galv_*_Core_*Errors) e\' deciso a runtime: una riga per ogni voce dell\'elenco (in alternativa segnaposto_valori)'),
        dict(nome=['Coperchi*'], ruolo='attuatore',
             allarmi={'AL_Aperto': dict(uno_di=['XApertura', 'XAperturaB']),
                      'AL_Chiuso': dict(richiede=['XChiusura']),
                      'AL_DiscrAp': dict(richiede=['XApertura', 'XAperturaB']),
                      'AL_K': dict(uno_di=['V', 'K'], varianti={5: {0: ['V'], 1: ['K'], 2: ['K']}})},
             nota='coperchi vasca: due sensori di apertura (XApertura, XAperturaB, come PosEV); V/K come CtrlK (se nessuno dei due e\' collegato il coperchio e\' una elettrovalvola); W_CondAp/W_CondCh sempre attivi'),
        dict(nome=['Scrubber*'], ruolo='attuatore',
             allarmi={'AG_Emergenza': dict(richiede=['EmergenzaOk']),
                      'AL_LivMin': dict(richiede=['LivMin_Serbatoio']),
                      'AL_TMaxRabb': dict(richiede=['LivRabb_Serbatoio']),
                      'AL_AvariaDrv': dict(richiede=['DriveOK']),
                      'AL_K_Aspir': dict(uno_di=['V_Aspirazione', 'K_Aspirazione'], varianti={2: {0: ['V_Aspirazione'], 1: ['K_Aspirazione'], 2: ['K_Aspirazione']}}),
                      'AL_K_Pompa': dict(uno_di=['V_Pompa', 'K_Pompa'], varianti={2: {0: ['V_Pompa'], 1: ['K_Pompa'], 2: ['K_Pompa']}}),
                      'AL_K_Pompa_Aux': dict(uno_di=['V_Pompa_Aux', 'K_Pompa_Aux'], varianti={2: {0: ['V_Pompa_Aux'], 1: ['K_Pompa_Aux'], 2: ['K_Pompa_Aux']}})},
             nota='scrubber: emergenza, livello minimo, rabbocco, drive e salvamotore (V)/teleruttore (K) delle tre utenze solo se il relativo ingresso e\' collegato'),
        dict(nome=['Chiller*'], ruolo='generico',
             nota='chiller: blocco di comunicazione (strutture IN/OUT con la macchina): allarmi di collegamento, mancata esecuzione comandi e avaria dipendono solo dai dati scambiati, quindi sempre generati'),
        dict(nome=['Raddr*', 'Dosatric*', 'Coperchi*', 'Moviment*', 'MovT_*', 'GalvMov*', 'Ultrasuon*',
                   'Livell*', 'Pomp*', 'Carro*', 'Trasf*', 'ModuloTrasf*', 'Rotobar*', 'Scrubber*', 'Chiller*',
                   'Analog*', 'Strument*', 'Inverter*', 'Pesatura*'], ruolo='attuatore',
             nota='blocchi campo della galvanica, carri e trasferitori'),
        dict(nome=['RotK*'], ruolo='attuatore', statiche_iniziali_false=True,
             nota='nastri: Config = presenza di EDM, sensore di arresto, controllo V (non conta il collegamento)',
             default_ingressi=dict(ManStop=True, V=True, ConInd=True, AbiAll=True)),
        dict(nome=['CicloJB*', 'Servizi*', 'GestioneCiclo*'], ruolo='gestione'),
        dict(nome=['ManutenzionePredittiva*', 'PA_Singolo*'], ruolo='generico'),
    ],
    generali=dict(false_su_segnale='promemoria', false_su_EN='blocco_bypassato', blocchi_sconosciuti='chiedi'))
RULES = dict(blocchi=list(DEFAULT_RULES['blocchi']), generali=dict(DEFAULT_RULES['generali']))
QUESTIONS = {}      # blocco senza regola il cui ruolo cambierebbe il risultato -> dati per la domanda


def _ask(fb, r, motivo):
    nm = (fb or '').split('.')[-1].strip()
    q = QUESTIONS.setdefault(nm, dict(blocco=nm, motivi=[], allarmi=[]))
    if motivo not in q['motivi']:
        q['motivi'].append(motivo)
    q['allarmi'].append(dict(cpu=CURRENT.get('cpu'), istanza=r.get('name'), numero=r.get('number')))


def set_rules(rules):
    """regole gia' unite (progetto prima di azienda prima dei predefiniti): dict(blocchi=[...], generali={...})"""
    RULES['blocchi'] = list(rules.get('blocchi') or []) + list(DEFAULT_RULES['blocchi'])
    g = dict(DEFAULT_RULES['generali'])
    g.update(rules.get('generali') or {})
    RULES['generali'] = g
    RULES['scelte'] = list(rules.get('scelte') or [])


def scelta_assegnazione(fb, name):
    """sorgente scelta dall'utente (regola 'scelte_assegnazioni') per una variabile del blocco assegnata in piu' punti"""
    import fnmatch
    nm = (fb or '').split('.')[-1].strip().lower()
    for sc in RULES.get('scelte') or []:
        if sc.get('variabile') == name and fnmatch.fnmatchcase(nm, str(sc.get('blocco', '')).lower()):
            return sc.get('sorgente')
    return None


AMBIGUI = {}        # (blocco, variabile) -> uso ambiguo: variabile assegnata in piu' punti che finisce nel testo


def rule_for(fb):
    import fnmatch
    nm = (fb or '').split('.')[-1].strip()
    for r in RULES['blocchi']:
        pats = r.get('nome') or []
        if isinstance(pats, str):
            pats = [pats]
        if any(fnmatch.fnmatchcase(nm.lower(), str(p_).lower()) for p_ in pats):
            return r
    return None


def rule_field(fb, key):
    """campo di una regola: dalla prima voce che corrisponde al blocco e lo definisce (un file aziendale creato da
    una versione precedente non conosce i campi nuovi: valgono quelli predefiniti)"""
    import fnmatch
    nm = (fb or '').split('.')[-1].strip().lower()
    for r in RULES['blocchi']:
        pats = r.get('nome') or []
        if isinstance(pats, str):
            pats = [pats]
        if key in r and any(fnmatch.fnmatchcase(nm, str(p_).lower()) for p_ in pats):
            return r[key]
    return None


def static_false(fb, name=None):
    """le statiche Bool non a ritenzione del blocco partono da FALSE: per tutto il blocco (statiche_iniziali_false)
    oppure solo per i nomi indicati (statiche_false_nomi, es. Simboli.Pres_* del RegTemperatura)"""
    if rule_field(fb, 'statiche_iniziali_false'):
        return True
    import fnmatch
    pats = rule_field(fb, 'statiche_false_nomi')
    if not pats:
        return False
    return name is None or any(fnmatch.fnmatchcase(name, p_) for p_ in pats)


def is_actuator(fb):
    if os.environ.get('ZALLACT'):
        return True
    r = rule_for(fb)
    return bool(r and r.get('ruolo') in ('attuatore', 'gestione'))


DEADSET = dict(off=False, hit=False)
LATCH = dict(on=False)     # autoritenute che senza il ciclo precedente non diventano mai vere: solo per SIG
   # regola del SET mai eseguibile: disattivabile per elencare le varianti escluse
VERIFIED = {}        # 'cpu|db|istanza' -> {testo avviso: nota}  (avvisi controllati dall'utente)


def load_verified(path):
    """File JSON: [{"cpu": .., "db": .., "istanza": .., "avviso": testo esatto, "nota": .., "chi": .., "data": ..}]"""
    VERIFIED.clear()
    for e in json.load(open(path, encoding='utf-8')):
        k = '%s|%s|%s' % (e.get('cpu'), e.get('db'), e.get('istanza'))
        VERIFIED.setdefault(k, {})[e.get('avviso')] = dict(nota=e.get('nota'), chi=e.get('chi'), data=e.get('data'))
CALLS_ALL = []
SRV_USED = {}
DOVE_OWNER = {}      # id(argomenti della chiamata) -> blocco da mostrare nella colonna Dove (chiamata trovata come riserva)
OWNER_CONTS = {}      # blocco -> software (CPU) che ne contengono una copia
OWNER_MULTI_CPU = set()   # (blocco, 'Arr[n]', software)
COPIE_DIVERSE = {}       # blocco -> descrizione delle copie (CPU) con contenuto diverso
OWNER_MULTI = set()   # (blocco, 'Arr[n]') richiami di elementi di array di multi-istanze riconosciuti nelle reti
COSTANTI = {}   # costanti utente incontrate nel codice (nome -> valore), es. NumVasche
CURRENT = {}   # contesto dell'allarme in corso di composizione (es. nome CPU per $$CpuName$$)


def _sd_score(blk, an):
    """quante variabili collegate agli SD dell'allarme sono scritte nel codice del blocco"""
    tg = {_norm_name(s_['target']['text']).split('.')[0] for s_ in BLOCK_STMTS.get(blk, [])}
    tg |= {t.split('.')[0] for (o, t) in SCL_ASSIGNS if o == blk}
    return sum(1 for pin, op in an['args'].items() if re.fullmatch(r'SD_\d+', pin) and op.get('kind') == 'local'
               and _norm_name(op['text']).split('.')[0] in tg)


def _pin_collegato(pins, p):
    return (pins.get(p) or {}).get('kind') not in (None, 'none', 'Address')


def _spec_allarme(fb, nome):
    """voce della tabella 'allarmi' delle regole per l'allarme (corrispondenza sul suffisso del nome)"""
    tab = rule_field(fb, 'allarmi') or {}
    for suf, spec in tab.items():
        if (nome or '').endswith('_' + suf):
            return spec
    return None


def _filtra_varianti_tabella(chain, fb, nome, sds, warn):
    """varianti per valore del discriminante (SD_n): tenute solo se i pin indicati sono collegati"""
    spec = _spec_allarme(fb, nome)
    pins = chain[-1][1] if chain and len(chain[-1]) > 1 and isinstance(chain[-1][1], dict) else None
    if not spec or not pins or not spec.get("varianti"):
        return
    for sd_n, mappa in spec['varianti'].items():
        op = sds.get(int(sd_n))
        if not op or op.get('kind') != 'alts':
            continue
        def ok(a):
            v = a.get('value')
            if a.get('kind') != 'const' or isinstance(v, bool):
                return True
            req = mappa.get(v, mappa.get(str(v)))
            return req is None or any(_pin_collegato(pins, p_) for p_ in req)
        keep = [a for a in op['alts'] if ok(a)]
        if len(keep) < len(op['alts']):
            if keep:
                op['alts'] = keep
                warn.append('varianti escluse dalla tabella degli allarmi: pin %s non collegati'
                            % '/'.join(sorted({p_ for q_ in mappa.values() for p_ in q_ if not _pin_collegato(pins, p_)})))
            else:
                warn.append('tabella degli allarmi: nessuna variante con pin collegati')
                CURRENT['not_activatable'] = True


def _drop_absent_positions(chain, site, sds, warn):
    """PosEV: una posizione senza sensore collegato (pin XPos<k> non collegato) non ha il relativo allarme.
    (Regola di Oscar: contano i collegamenti, non i bit di configurazione dei dati)"""
    if not chain or not str(chain[-1][0] or '').split('.')[-1].lower().startswith('posev'):
        return
    fr = frames_for_chain(chain)
    if fr is None:
        return
    pins = chain[-1][1] if chain and len(chain[-1]) > 1 and isinstance(chain[-1][1], dict) else {}
    bits = {k: _pin_collegato(pins, 'XPos%s' % k) for k in '12' if 'XPos%s' % k in pins}
    if not bits:
        return
    absent = [k for k, b in bits.items() if b is False]
    if not absent:
        return
    vals = set()
    for k in absent:
        try:
            for c, x in fr.read('LTipo_Pos%s' % k, site['key']):
                if not isinstance(x, Rt):
                    vals.add(x)
        except Exception:
            pass
    for sd, op in sds.items():
        if op.get('kind') == 'alts' and op.get('interp'):
            keep = [a for a in op['alts'] if a.get('value') not in vals]
            if len(keep) < len(op['alts']):
                if keep:
                    op['alts'] = keep
                    warn.append('posizione %s senza sensore collegato: relativo allarme escluso'
                                % '/'.join(absent))
                else:
                    warn.append('nessun sensore di posizione collegato: allarme non attivabile')
                    CURRENT['not_activatable'] = True
        elif op.get('kind') == 'const' and op.get('interp') and op.get('value') in vals and len(absent) == len(bits):
            warn.append('nessun sensore di posizione collegato: allarme non attivabile')
            CURRENT['not_activatable'] = True


def _sensor_symbols(chain, k):
    """nomi dei simboli collegati alla posizione k: ingresso XPos<k> diretto, oppure Sym di RifSym/SumRifSym il
    cui Ret_Val va in ...Stato.NomeXPos<k> della struttura HMI usata dall'istanza"""
    fb_, args_, caller_, inst_ = (tuple(chain[-1]) + (None,) * 4)[:4]
    out = []
    a = (args_ or {}).get('XPos%d' % k)
    if a and a.get('kind') in GLOBAL_KINDS:
        out.append(a['text'])
    ho = (args_ or {}).get('HMI_opz') or {}
    keys = [_norm_name(ho.get('text') or '')] if ho.get('kind') in GLOBAL_KINDS else []
    if inst_:
        keys.append('%s.HMI' % inst_)
    for c in CALLS_ALL:
        if c['owner'] != caller_ or (c['callee'] or '').split('.')[-1] not in ('RifSym', 'SumRifSym'):
            continue
        rv = _norm_name((c['args'].get('Ret_Val') or {}).get('text') or '')
        if rv.endswith('Stato.NomeXPos%d' % k) and any(kk and rv.startswith(kk + '.') for kk in keys):
            out += [v['text'] for p, v in c['args'].items() if p.startswith('Sym') and v.get('kind') in GLOBAL_KINDS]
    return out


def _check_position_names(chain, site, eff, tlists, warn):
    fr = frames_for_chain(chain)
    if fr is None or not BLOCK_IDENT.get(fr.fb, {}).get('LTipo_Pos1'):
        return
    tl = next((fi.get('textlist_id') for tp_, fl_ in eff.values() for fi in fl_.values()
               if fi.get('domain') == 'AlarmTextTextList' and 'Tipi' in (fi.get('textlist') or '')), None)
    ents = {e[0]: e[2] for e in tlists.get(tl, []) if e[0] == e[1]}
    if not ents:
        return
    for k in (1, 2):
        vals = [x for c, x in fr.read('LTipo_Pos%d' % k, site['key']) if isinstance(x, int) and not isinstance(x, bool)]
        if len(set(vals)) != 1:
            continue
        v = vals[0]
        own, opp = ents.get(v), ents.get(v ^ 1)
        if not own or not opp or own == opp:
            continue
        for sym in _sensor_symbols(chain, k):
            low = sym.lower()
            has = lambda w: re.search(r'(?<![a-z])%s(?![a-z])' % re.escape(w.lower()), low) is not None
            if has(opp) and not has(own):
                warn.append('nomi (informativo): il sensore della posizione %d "%s" contiene "%s", '
                            'ma la posizione dell\'elettrovalvola e\' "%s"' % (k, sym, opp, own))


def _tl_of_sd(eff, sd):
    for tp_, fl_ in eff.values():
        for fi in fl_.values():
            if fi.get('sd') == sd and fi.get('domain') == 'AlarmTextTextList' and fi.get('textlist_id') is not None:
                return fi['textlist_id']
    return None


def _strong(alts):
    st = [a for a in alts if not isinstance(a.get('value'), WeakStr)]
    return st or alts


def _uniq(xs):
    out = []
    for x in xs:
        if x not in out:
            out.append(x)
    return out


def _controlla_lista(info, op):
    """elenco di testi incoerente col dato: variabile LTipo<X> mostrata con l'elenco Tipi_<Y> con X e Y diversi
    (es. LTipoCoperchio con Galv_Tipi_Pompa: elenco sbagliato nel testo dell'allarme)"""
    try:
        tl = str(info.get('textlist') or '')
        m1 = re.search(r'Tipi_([A-Za-z]+)$', tl)
        m2 = re.match(r'^(?:L|Nr)?Tipo([A-Z][A-Za-z]+)$', str(op.get('text') or '').split(' ')[0])
        if not (m1 and m2 and op.get('kind') in ('const', 'alts')):
            return
        x, y = m1.group(1).lower(), m2.group(1).lower()
        if x != y and x not in y and y not in x:
            CURRENT.setdefault('liste_inc', set()).add("elenco di testi incoerente: %s con l'elenco %s (probabile errore nel testo dell'allarme)" % (op['text'].split(' ')[0], tl))
    except Exception:
        pass


def render_field(info, op, tlists, tl_id, lang=None):
    k = op['kind']
    dom = info.get('domain')
    if k == 'default':
        for nm_, lab_ in (CURRENT.get('segnaposto_valori') or {}).items():
            if str(op.get('text') or '').startswith(nm_):
                # l'etichetta (es. Err_Code) sta al posto della voce dell'elenco di testi; il valore numerico dello
                # stesso dato (es. "Errore Codice x") e' un valore runtime come gli altri
                return lab_ if dom == 'AlarmTextTextList' else runtime_placeholder(info)
    if (k != 'const' and 'string' in (info.get('format') or '').lower() and not os.environ.get('ZDOTSREF')
            and re.match(r'L?AppStr', str(op.get('text') or ''))):
        # riferimento allo schema non ricavabile: niente '...' (regola di Oscar), campo vuoto
        if k == 'alts' and any(a.get('kind') == 'const' for a in op.get('alts', [])):
            pass
        else:
            return ''
    if dom == 'AlarmTextKeyword':
        kw = info.get('keyword') or ''
        if kw.lower() == 'cpuname':
            return CURRENT.get('cpu') or '<nome CPU>'
        return '<%s>' % kw
    if dom == 'AlarmTextTextList':
        _controlla_lista(info, op)
        for nm_, lab_ in (CURRENT.get('segnaposto_valori') or {}).items():
            if k != 'const' and not op.get('elenca') and fnmatch.fnmatchcase(str(info.get('textlist') or ''), nm_):
                return lab_         # valore scelto a runtime (es. codice errore dell'inverter): segnaposto della regola
        if k == 'const':
            try:
                v = int(op['value']) if isinstance(op['value'], Unset) else int(str(op['value']).strip("'"))
            except ValueError:
                return '<%s>' % op['text']
            ents_ = sorted(tlists.get(tl_id, []), key=lambda e_: e_[1] - e_[0])   # voci a valore singolo prima
            for lo, hi, txt, tx in ents_:
                if lo <= v <= hi:
                    return tx.get(lang, txt) if lang is not None else txt
            if CURRENT.get('called') is False:
                # riserva: dati macchina non configurati, nessuna incoerenza
                return '[%s]' % info.get('textlist')
            return '[valore %d non in elenco %s]' % (v, info.get('textlist'))
        if k == 'alts' and all(a['kind'] in ('const', 'runtime') for a in op['alts']):
            return ' / '.join(_uniq(render_field(info, a, tlists, tl_id, lang) for a in _strong(op['alts'])))
        if k == 'runtime' and PLACEHOLDER_MODE == 'doc':
            return '[%s]' % info.get('textlist')          # voce dell'elenco scelta a runtime
        return '<%s -> elenco %s>' % (op['text'], info.get('textlist'))
    if k == 'const':
        return str(op['value']).strip("'")
    if k == 'none':
        if 'string' in (info.get('format') or '').lower():
            # campo stringa con parametro non collegato: a runtime resta vuoto
            CURRENT.setdefault('liste_inc', set()).add('campo stringa SD_%s non collegato nel richiamo del Program_Alarm: nel testo resta vuoto' % info.get('sd'))
            return ''
        return '<non collegato>'
    if k == 'default':
        return '<%s>' % op['text']          # parametro non collegato: e' un problema, resta visibile
    if k == 'runtime' and PLACEHOLDER_MODE == 'doc':
        return runtime_placeholder(info)
    if k == 'alts' and PLACEHOLDER_MODE == 'doc':
        if all(a['kind'] in ('const', 'runtime') for a in op['alts']):
            return ' / '.join(_uniq(render_field(info, a, tlists, tl_id, lang) for a in _strong(op['alts'])))
        return runtime_placeholder(info)
    if PLACEHOLDER_MODE == 'tag':
        return '<%s>' % op['text']
    return runtime_placeholder(info)


# Segnaposto per i valori generati a runtime (campo collegato a una variabile): la variabile resta in
# 'values'; nel testo per la documentazione si mostra la forma del valore. 'tag' = mostra la variabile.
PLACEHOLDER_MODE = 'doc'
LANG_OVERRIDE = None   # lingue scelte dall'utente (--lingue)
PROGRESS = None        # funzione (fatti, totale) chiamata durante la risoluzione degli allarmi (app)


def runtime_placeholder(info):
    fmt = (info.get('format') or '').lower()
    prec = info.get('precision', -1)
    if 'string' in fmt or 'char' in fmt:
        return '...'
    if 'hex' in fmt:
        return '16#x'
    if 'binary' in fmt or 'bin' == fmt:
        return '2#x'
    if 'float' in fmt or 'real' in fmt or 'exponent' in fmt:
        return 'x.' + 'x' * (prec if prec and prec > 0 else 2)
    if 'decimal' in fmt or 'int' in fmt:
        return 'x.' + 'x' * prec if prec and prec > 0 else 'x'
    return '...'


REF_IN_NAME = re.compile(r'\(([^()]*)\)\s*$')


def _inputs(chain):
    """ingressi del blocco da cui si ricava il riferimento allo schema (GetSymbolName): simbolo e riferimento"""
    out = []
    try:
        if not chain or len(chain[-1]) < 4 or not chain[-1][3]:
            return out
        fb_, args_, caller_, inst_ = chain[-1][:4]
        for pin in sorted(GSN_INPUTS.get(fb_, ())):
            a = (args_ or {}).get(pin)
            syms = None
            if a and a.get('kind') in ('SimpleAccess', 'global'):
                syms = [a.get('text') or '']
            elif (caller_, inst_, pin) in RIFSYM_SYMS:
                syms = RIFSYM_SYMS[(caller_, inst_, pin)]
            if not syms:
                continue
            for sy in syms:
                nm = _norm_name(sy)
                m = REF_IN_NAME.search(nm)
                out.append(dict(ingresso=pin, simbolo=nm, riferimento=(m.group(1).strip() if m else '')))
    except Exception:
        pass
    return out


def _collegati(chain):
    """pin della chiamata collegati a qualcosa (ingresso, uscita, costante): serve ai controlli di coerenza"""
    try:
        a_ = chain[-1][1] if chain and len(chain[-1]) > 1 else None
        return sorted(k for k, v in (a_ or {}).items() if isinstance(v, dict) and v.get('kind') not in (None, 'none'))
    except Exception:
        return []


def _config_posizioni(chain, site):
    """PosEV: sensori di posizione previsti dalla parola di configurazione (bit oXPos1Pr/oXPos2Pr): {'1': bool|None, ...}.
    Serve solo al controllo di coerenza con i pin XPos1/XPos2 collegati (None = bit non determinabile)"""
    try:
        if not chain or not site or not str(chain[-1][0] or '').split('.')[-1].lower().startswith('posev'):
            return None
        fr = frames_for_chain(chain)
        if fr is None:
            return None
        out = {}
        for k in '12':
            v = fr.read('Conf.oXPos%sPr' % k, site['key'])
            out[k] = v[0][1] if len(v) == 1 and isinstance(v[0][1], bool) else None
        return out
    except Exception:
        return None


def _vasche_livello(cur, instance):
    """vasche coperte da un controllo livelli (LivelliRabbocco/LivelliRabbAna): da NrVasca e NumVascheSucc dei dati"""
    try:
        if not str(cur).startswith(('LivelliRabbocco', 'LivelliRabbAna')):
            return None
        m_ = re.search(r'\[(\d+)\]', instance.split('\\')[-2] if '\\' in instance else instance)
        if not m_:
            return None
        arr = 'LivelliRabbAna' if str(cur).startswith('LivelliRabbAna') else 'LivelliRabbocco'
        base = 'DBM_Campo.%s[%s].' % (arr, m_.group(1))
        ini, succ = db_value(base + 'NrVasca'), db_value(base + 'NumVascheSucc')
        if not isinstance(ini, int) or ini < 1:
            return None
        return list(range(ini, ini + 1 + (succ if isinstance(succ, int) and succ > 0 else 0)))
    except Exception:
        return None


def _net_number(owner, pos):
    ps = sorted(NETWORKS.get(owner) or ())
    try:
        # piu' copie dello stesso blocco (una per CPU): le reti si contano nella copia di pos
        E_ = DB_CTX.get('E')
        if E_ is not None and pos in ps:
            cs = {q: block_cont(E_, q) for q in ps}
            known = [(q, c_) for q, c_ in cs.items() if c_ is not None]
            if known:
                near = lambda q: cs[q] if cs[q] is not None else min(known, key=lambda t_: abs(t_[0] - q))[1]
                cp = near(pos)
                same = [q for q in ps if near(q) == cp]
                if pos in same:
                    ps = same
    except Exception:
        pass
    return (ps.index(pos) + 1) if pos in ps else None, len(ps)


def _location(chain, cur, an, cpu_obj=None):
    """percorso nel programma per trovare l'istanza: [dict(blocco, rete, istanza)] dal livello piu' alto"""
    out = []
    senza_rete = not (an and an.get('pos') is not None and cur)
    try:
        for el in chain or []:
            # senza la rete del Program_Alarm (elemento di array richiamato in un ciclo FOR, es. Servizi) il percorso
            # si ferma al blocco chiamante: anche la chiamata senza parametri collegati (Servizi_DB) e' un livello
            if len(el) > 3 and el[2] and (el[1] or (senza_rete and el[3] and id(el[1]) in CALL_NET)):
                pos = CALL_NET.get(id(el[1]))
                ow_ = DOVE_OWNER.get(id(el[1]), el[2])
                n, tot = _net_number(ow_, pos) if pos is not None else (None, 0)
                u_, cart_ = (block_location_near(DB_CTX.get('E'), ow_, pos)
                         if pos is not None and DB_CTX.get('E') is not None and ow_ == el[2] else (None, []))
                out.append(dict(blocco=ow_, rete=n if tot > 1 else None, istanza=el[3] or el[0], tipo=el[0],
                                unita=u_, cartelle=cart_))
        if an and an.get('pos') is not None and cur:
            n, tot = _net_number(an.get('owner') or cur, an['pos'])
            pa_pos = an['pos']
            if cpu_obj is not None:
                # la stessa rete Program_Alarm esiste in ogni copia del blocco (una per CPU): si prende quella della CPU
                pa_pos = next((c_['pos'] for c_ in CALLS_ALL if c_['callee'] == 'Program_Alarm' and c_.get('pos') is not None
                               and c_['owner'] == an.get('owner') and c_['inst'] == an.get('inst')
                               and c_.get('cont') == cpu_obj), pa_pos)
            u_, cart_ = block_location(DB_CTX.get('E'), pa_pos) if DB_CTX.get('E') is not None else (None, [])
            out.append(dict(blocco=an.get('owner') or cur, rete=n if tot > 1 else None,
                            istanza=an.get('inst') or 'Program_Alarm', tipo='Program_Alarm',
                            unita=u_, cartelle=cart_))
        elif cur and not str(cur).startswith('blocco#') and chain and chain[-1][0] == cur:
            # rete del Program_Alarm non registrata (elemento di array richiamato in un ciclo FOR, es. Servizi):
            # l'istanza e' comunque dentro il blocco richiamato, di cui si mostra il percorso (senza numero di rete)
            E_ = DB_CTX.get('E')
            u_, cart_ = None, []
            ps_ = sorted(NETWORKS.get(cur) or ())
            if E_ is not None and ps_:
                q_ = next((q for q in ps_ if cpu_obj is not None and block_cont(E_, q) == cpu_obj), ps_[0])
                u_, cart_ = block_location(E_, q_)
            out.append(dict(blocco=cur, rete=None, istanza=(an or {}).get('inst') or 'Program_Alarm',
                            tipo='Program_Alarm', unita=u_, cartelle=cart_))
    except Exception:
        pass
    return out


def _sd_alts_without_deadset(an, chain, site, sd_fmt):
    """alternative degli SD_n calcolate senza la regola del SET mai eseguibile (senza condizioni)"""
    out = {}
    DEADSET['off'] = True
    FRAME_CACHE.clear()
    GLOBAL_FRAMES.clear()
    fmt0, memo0 = CURRENT.get('sd_fmt'), CURRENT.get('memo')
    try:
        for pin, op in an['args'].items():
            m = re.fullmatch(r'SD_(\d+)', pin)
            if not m or op['kind'] == 'none':
                continue
            CURRENT['sd_fmt'] = sd_fmt.get(int(m.group(1)), '')
            CURRENT['memo'] = {}
            ia = interp_operand(op, chain, site)
            if os.environ.get('ZDEADDBG'):
                sys.stderr.write('RECOMP %s %s %r\n' % (chain[-1][3:4], pin, ia and [v_ for c_, v_ in ia]))
            if ia and len(ia) > 1:
                out[int(m.group(1))] = dict(kind='alts', interp=True, text=op['text'], alts=_uniq(
                    [dict(kind='const', text=str(v_), value=v_) if not isinstance(v_, Rt)
                     else dict(kind='runtime', text='%s (runtime)' % op['text']) for c_, v_ in ia]))
    finally:
        DEADSET['off'] = False
        FRAME_CACHE.clear()
        GLOBAL_FRAMES.clear()
        CURRENT['sd_fmt'], CURRENT['memo'] = fmt0, memo0
    return out


def expand_variants(sds, limit=None):
    """Combinazioni dei valori alternativi costanti (un Program_Alarm che copre piu' messaggi, es. ON/OFF):
    lista di dizionari sd -> operando costante. Se non ci sono alternative: [sds]."""
    # le alternative calcolate dall'interprete portano la loro condizione: si tengono solo le combinazioni
    # possibili quando l'allarme scatta (condizione SIG), es. Pos1/ON ma non Pos1 con il sensore di Pos2
    limit = limit or CURRENT.get('limite_varianti') or 24
    combos = [(dict(sds), CURRENT.get('sig', True))]
    for sd, op in sds.items():
        if op.get('kind') == 'alts' and op.get('alts') and all(a['kind'] in ('const', 'runtime') for a in op['alts']):
            new = []
            strong = [a for a in op['alts'] if not isinstance(a.get('value'), WeakStr)]
            weak = [a for a in op['alts'] if isinstance(a.get('value'), WeakStr)]
            for c, f in combos:
                got = False
                for group in (strong, weak):
                    for a in group:
                        f2 = F_and(f, a['cond']) if 'cond' in a else f
                        if f2 is False or not F_sat(f2, 2000):
                            continue
                        d = dict(c)
                        d[sd] = a
                        new.append((d, f2))
                        got = True
                    if got:
                        break
            combos = new[:limit] or combos
    seen, out = set(), []
    for c, f in combos:
        k = tuple(sorted((sd, repr(op.get('value')) if op.get('kind') == 'const' else id(op)) for sd, op in c.items()))
        if k not in seen:
            seen.add(k)
            out.append(c)
    return out


def _elenca_valori(sds, fields, tlists):
    """regola elenca_valori: per gli elenchi di testi che non si risolvono con dati fissi (il valore e' deciso a
    runtime, es. codici di errore restituiti dalle funzioni) il campo diventa l'insieme di tutte le voci dell'elenco:
    una variante (riga) per ogni voce, stesso ID. Ritorna il numero di voci usate (0 = niente da fare)."""
    pats = CURRENT.get('elenca_valori') or []
    if not pats:
        return 0
    n_max = 0
    for info in fields.values():
        if info.get('domain') != 'AlarmTextTextList':
            continue
        op = sds.get(info.get('sd'))
        if op is None or op.get('kind') == 'const':
            continue
        if op.get('kind') == 'alts' and op.get('alts') and all(a.get('kind') == 'const' for a in op['alts']):
            continue            # valori gia' noti dal codice: si usano quelli
        tl = str(info.get('textlist') or '')
        var = str(op.get('text') or '')
        if not any(fnmatch.fnmatchcase(tl, p_) or fnmatch.fnmatchcase(var.split(' ')[0], p_) for p_ in pats):
            continue
        vals = []
        for lo, hi, txt, tx in sorted(tlists.get(info.get('textlist_id'), []), key=lambda e_: (e_[0], e_[1])):
            vals.extend(v_ for v_ in range(lo, min(hi, lo + 99) + 1) if v_ not in vals)
        if vals:
            sds[info['sd']] = dict(kind='alts', interp=True, text=var, elenca=True,
                                   alts=[dict(kind='const', text=str(v_), value=v_) for v_ in vals])
            n_max = max(n_max, len(vals))
    return n_max


def fill_template(tpl, fields, sds, tlists, lang=None):
    def sub(m):
        info = fields.get(m.group(1), {})
        sd = info.get('sd')
        op = sds.get(sd, dict(kind='none', text='(non collegato)'))
        tl_id = info.get('textlist_id')
        return render_field(info, op, tlists, tl_id, lang)
    return re.sub(r'\{(\d+)\}', sub, tpl or '')


# --------------------------------------------------------------------------- assemblaggio
def lang_name(lc):
    return LCID_NAMES.get(lc, '0x%04x' % lc)


SRC_PATH = ['']


def extract(path):
    SRC_PATH[0] = path or ''
    QUESTIONS.clear()
    AMBIGUI.clear()
    COSTANTI.clear()
    DOVE_OWNER.clear()
    _TREE.clear()
    _BLOCK_LOC_CACHE.clear()
    POS_BLOCK_ID.clear()
    NETWORKS.clear()
    CALL_NET.clear()
    d = load_plf(path)
    E = expand(d)
    inst = parse_instances(E)
    types = {}
    for t in parse_types(E):
        if t['type_obj'] not in types or (types[t['type_obj']].get('class_obj') is None and t.get('class_obj')):
            types[t['type_obj']] = t
    dbs = parse_dbs(E)
    classes = parse_classes(E)
    texts_old = parse_texts(E)
    texts_lang = parse_texts_lang(E)
    DB_CTX.clear()
    DB_CTX.update(raw=d, E=E)
    DB_IMAGES.clear()
    groups, heads, calls = build_model(E)
    DB_DBNAMES.clear()
    DB_DBNAMES.update(dbs.values())
    tlists = parse_textlists(E)
    tl_names = textlist_names(E, tlists)
    SRV_USED.clear()
    SRV_USED.update(servizi_used(groups))
    for by_ in texts_lang.values():
        for tp_, fl_ in by_.values():
            for fi_ in fl_.values():
                if fi_.get('textlist') and not tlists.get(fi_.get('textlist_id')) and tl_names.get(fi_['textlist']):
                    fi_['textlist_id'] = tl_names[fi_['textlist']]      # ID vecchio: elenco cercato per nome

    ALL_CALLS[:] = calls
    by_db, fb_of_db, multi, alarm_nets, assigns = {}, {}, {}, {}, {}
    multi_all = []
    for c in calls:
        if c['callee'] == 'Program_Alarm':
            alarm_nets[(c['owner'], c['inst'])] = c
        elif c['callee'] == 'MOVE':
            out_op = c['args']['out']
            if out_op['kind'] == 'local':
                assigns.setdefault((c['owner'], out_op['text']), []).append(c['args']['in'])
        elif c['inst_kind'] == 'MultInstAccess':
            multi[(c['owner'], c['inst'])] = c
            multi_all.append(c)
        elif c['inst_kind'] == 'AufDBBlock' and c['inst']:
            by_db[c['inst']] = c
            fb_of_db[c['inst']] = c['callee']

    for c_ in calls:
        c_['cont'] = block_cont(E, c_['pos']) if c_.get('pos') is not None and c_.get('owner') else None
    # reti del blocco con intestazione non leggibile: se il blocco (per nome) esiste in un solo software, e' quello
    conts_by_owner = {}
    for c_ in calls:
        if c_.get('cont') is not None:
            conts_by_owner.setdefault(c_['owner'], set()).add(c_['cont'])
    pos_cont = {}
    for c_ in calls:
        if c_.get('cont') is not None and c_.get('pos') is not None:
            pos_cont.setdefault(c_['owner'], []).append((c_['pos'], c_['cont']))
    for c_ in calls:
        if c_.get('cont') is None and len(conts_by_owner.get(c_.get('owner'), ())) == 1:
            c_['cont'] = next(iter(conts_by_owner[c_['owner']]))
        elif c_.get('cont') is None and c_.get('pos') is not None and pos_cont.get(c_.get('owner')):
            # rete isolata con intestazione non leggibile: stessa copia della rete risolta piu' vicina
            c_['cont'] = min(pos_cont[c_['owner']], key=lambda t_: abs(t_[0] - c_['pos']))[1]
    # DB con lo stesso nome in piu' CPU (Allarmi_BOOL_DB): la chiamata del DB vale per la CPU in cui si trova
    by_db_cpu = {}
    alarm_nets_cpu = {}                 # reti Program_Alarm per copia del blocco (CPU/software unit)
    for c_ in calls:
        if c_['callee'] == 'Program_Alarm' and c_.get('cont') is not None:
            alarm_nets_cpu[(c_['owner'], c_['inst'], c_['cont'])] = c_
    for c_ in calls:
        if c_['inst_kind'] == 'AufDBBlock' and c_['inst'] and c_.get('cont') is not None:
            by_db_cpu[(c_['cont'], c_['inst'])] = c_
    OWNER_CONTS.clear()
    for c_ in multi_all:
        if c_.get('cont') is not None:
            OWNER_CONTS.setdefault(c_['owner'], set()).add(c_['cont'])
    multi_cpu = {(c_['owner'], c_['inst'], c_.get('cont')): c_ for c_ in multi_all}
    for c_ in ALT_NETS:
        c_['cont'] = block_cont(E, c_['pos']) if c_.get('pos') is not None and c_.get('owner') else None
        if c_.get('cont') is None and c_.get('owner') in conts_by_owner and len(conts_by_owner[c_['owner']]) == 1:
            c_['cont'] = next(iter(conts_by_owner[c_['owner']]))
        if c_.get('cont') is None and c_.get('pos') is not None and pos_cont.get(c_.get('owner')):
            c_['cont'] = min(pos_cont[c_['owner']], key=lambda t_: abs(t_[0] - c_['pos']))[1]
    # nome dell'istanza ambiguo: la lettura alternativa vale solo se il nome cercato manca nelle reti lette per primo
    alarm_nets_alt_cpu, alarm_nets_alt = {}, {}
    LEAF_PRIMARI = {i_ for (o_, i_) in alarm_nets}
    for c_ in ALT_NETS:
        alarm_nets_alt_cpu.setdefault((c_['owner'], c_['inst'], c_.get('cont')), c_)
        alarm_nets_alt.setdefault((c_['owner'], c_['inst']), c_)
    OWNER_MULTI_CPU.clear()
    OWNER_MULTI_CPU.update((c_['owner'], c_['inst'], c_.get('cont')) for c_ in multi_all if c_.get('inst') and '[' in str(c_['inst']))
    # copie dello stesso blocco in CPU / software unit diverse con contenuto diverso (reti, richiami di allarmi)
    COPIE_DIVERSE.clear()
    try:
        per_ = {}
        for c_ in calls:
            if c_.get('cont') is None or not c_.get('owner'):
                continue
            d_ = per_.setdefault(c_['owner'], {}).setdefault(c_['cont'], dict(reti=set(), pa=set()))
            if c_.get('pos') is not None:
                d_['reti'].add(c_['pos'])
            if c_['callee'] == 'Program_Alarm' and c_.get('inst'):
                d_['pa'].add(str(c_['inst']))
                # reti senza nomi candidati (blocco proprietario incerto: es. allarmi InvTEL1_PA_* attribuiti
                # per vicinanza a CtrlK) non si confrontano tra le copie
                if c_.get('poss'):
                    d_.setdefault('poss', {})[c_['pos']] = c_['poss']
        for ow_, cs_ in per_.items():
            if len(cs_) < 2 or str(ow_).startswith('blocco#'):
                continue
            ks_ = [k_ for k_ in cs_ if cs_[k_].get('poss')]
            if len(ks_) < 2:
                continue
            # copie diverse = allarmi che una copia ha e l'altra no (il numero di reti non conta: una CPU puo' avere
            # piu' copie dello stesso blocco in software unit diverse); un nome ambiguo vale se una delle letture combacia
            noms_ = {k_: set().union(*cs_[k_].get('poss', {}).values()) if cs_[k_].get('poss') else set() for k_ in ks_}
            diverse_ = False
            for k1_ in ks_:
                for k2_ in ks_:
                    if k1_ != k2_ and any(not (p_ & noms_[k2_]) for p_ in cs_[k1_].get('poss', {}).values()):
                        diverse_ = True
            if diverse_:
                COPIE_DIVERSE[ow_] = {k_: sorted(cs_[k_]['pa']) for k_ in ks_}
    except Exception:
        pass
    CALLS_ALL[:] = calls
    UNNAMED_USED.clear()
    INST_INDEX.clear()
    INST_INDEX.update(by_db=by_db, multi=multi)
    # lingue: quelle attive nel progetto; in mancanza, quelle dei testi degli allarmi e degli elenchi
    text_lcids = {lc for v in tlists.values() for e in v for lc in e[3]}
    text_lcids |= {lc for v in texts_lang.values() for lc in v if lc is not None}
    plang = parse_project_languages(E)
    proj_lcids = set(plang['active']) if plang else set(text_lcids)
    if LANG_OVERRIDE:
        proj_lcids = set(LANG_OVERRIDE)
    # blocchi che ricavano dati dal nome della propria istanza (GetSymbolName legge il nome del tag collegato a
    # un ingresso, es. il riferimento di schema elettrico: non c'entra con l'indice dell'istanza)
    getinst = {c['owner'] for c in calls if c['callee'] in ('GetInstanceName', 'GetInstancePath')}
    GETINST.clear()
    GETINST.update(getinst)
    # multi-istanze usate come istanza di una chiamata in qualche rete (tabelle ident, AK="Multiinstance")
    OWNER_MULTI.clear()
    OWNER_MULTI.update((c['owner'], c['inst']) for c in multi_all if c.get('inst') and '[' in str(c['inst']))
    used_multi = {e['name'] for g_ in groups for e in g_.values()
                  if e['kind'] == 'MultInstAccess' and any(c[2] == 'Multiinstance' for c in e['cs'])}
    # lingua di riferimento del progetto: quella presente nel maggior numero di testi di allarme
    cnt = {}
    for t_ in types.values():
        for lc in texts_lang.get(t_['type_obj']) or {}:
            cnt[lc] = cnt.get(lc, 0) + 1
    proj_base = max(cnt, key=lambda k: cnt[k]) if cnt else None
    if plang and plang.get('reference'):
        proj_base = plang['reference']
    out = []
    # CPU: contenitore software dell'istanza; se manca, quello prevalente tra le istanze dello stesso DB
    by_grp = {}
    for r in inst:
        if r.get('cpu_obj'):
            by_grp.setdefault(r['group'], {}).setdefault(r['cpu_obj'], 0)
            by_grp[r['group']][r['cpu_obj']] += 1
    for r in inst:
        if not r.get('cpu_obj') and by_grp.get(r['group']):
            g_ = by_grp[r['group']]
            r['cpu_obj'] = max(g_, key=lambda k_: g_[k_])
    cpu_ids = sorted({r['cpu_obj'] for r in inst if r.get('cpu_obj')})
    cpu_names = parse_plc_names(E, cpu_ids)
    for n_, cid in enumerate(cpu_ids, 1):
        cpu_names.setdefault(cid, 'CPU %d' % n_ if len(cpu_ids) > 1 else 'PLC')
    excluded_to = [r for r in inst if r.get('techobj')]
    inst = [r for r in inst if not r.get('techobj')]
    # allarmi automatici di S7-GRAPH (interlock, supervisione, tempo di passo): fuori perimetro
    excluded_graph = [r for r in inst if r['name'].split('\\')[-1] in GRAPH_ALARMS]
    inst = [r for r in inst if r['name'].split('\\')[-1] not in GRAPH_ALARMS]
    _only = os.environ.get('ZONLY')
    for i_r, r in enumerate(inst):
        if PROGRESS is not None:
            try:
                PROGRESS(i_r, len(inst))
            except Exception:
                pass
        if _only and not re.search(_only, r['name']):
            continue
        t = types.get(r['type_obj'], {})
        abbr = classes.get(r.get('class_obj') or t.get('class_obj'))
        cname, ack, prio = STD_CLASSES.get(abbr, (None, None, None))
        if cname is None and abbr:
            for k, v in STD_CLASSES.items():
                if v[0].lower() == str(abbr).lower():
                    abbr, (cname, ack, prio) = k, (v[0], v[1], v[2])
                    break
            else:
                cname = abbr
        warn = []
        # testi: quelli del tipo, sostituiti lingua per lingua da quelli dell'istanza (override)
        type_txt = dict(texts_lang.get(r['type_obj']) or {})
        over = texts_lang.get(r['inst_obj']) or {}
        if not type_txt and r['type_obj'] in texts_old:
            type_txt = {None: texts_old[r['type_obj']]}
        base_lc = proj_base if proj_base in type_txt else next(iter(type_txt), None)
        eff = dict(type_txt)
        eff.update(over)
        # testo fatto solo di campi (es. '{0}' = elenco di testi): non ha parole da tradurre, le traduzioni stanno
        # nell'elenco; il modello vale quindi per tutte le lingue (TIA lo salva solo nella lingua di editing)
        if base_lc in eff and eff[base_lc][0] is not None and not re.search(
                r'[^\W\d_]', re.sub(r'\{[^{}]*\}', '', eff[base_lc][0])):
            for lc_ in proj_lcids:
                if lc_ is not None and lc_ not in eff:
                    eff[lc_] = eff[base_lc]
        if over:
            warn.append('testo modificato nell\'istanza (override) per: %s'
                        % ', '.join(lang_name(l) for l in over))
        db = dbs.get(r['group'])
        parts = r['name'].split('\\')
        _ix = [re.search(r'\[(\d+)\]$', p_) for p_ in parts[:-1]]
        _ix = [int(m_.group(1)) for m_ in _ix if m_]
        CURRENT['index'] = _ix[-1] if _ix else None
        CURRENT['cpu'] = cpu_names.get(r.get('cpu_obj'))
        CURRENT['liste_inc'] = set()
        CURRENT['ambigui'] = []
        CURRENT['memo'] = {}
        call_db = by_db_cpu.get((r.get('cpu_obj'), db)) or by_db.get(db)
        fb = call_db['callee'] if call_db is not None else fb_of_db.get(db)
        chain, cur = [], fb
        if call_db is not None:
            chain.append((fb, call_db['args'], call_db['owner'], db))
        else:
            warn.append('chiamata del DB %s non trovata' % db)
        if cur is None and len(parts) > 1:
            owners = {o for (o, i) in alarm_nets if i == parts[-1] and o}
            if len(owners) == 1:
                cur = owners.pop()
                warn[-1:] = []
                warn.append('FB dedotto dalla rete Program_Alarm (chiamata del DB non trovata)')
                parts_walk = []
            else:
                parts_walk = parts[:-1]
        else:
            parts_walk = parts[:-1]
        # 'Reg\\Reg[9]\\...': il primo e' il nome dell'array, non un'istanza
        parts_walk = [p for k_, p in enumerate(parts_walk)
                      if not (k_ + 1 < len(parts_walk) and parts_walk[k_ + 1].startswith(p + '['))]
        called = call_db is not None
        for k_p, p in enumerate(parts_walk):
            cpu_c = r.get('cpu_obj')
            has_copy_ = cpu_c is not None and cpu_c in OWNER_CONTS.get(cur, ())
            c = multi_cpu.get((cur, p, cpu_c)) if has_copy_ else multi.get((cur, p))
            _ok = lambda v: cpu_c is None or v.get('cont') is None or v['cont'] == cpu_c
            if c is not None and k_p == len(parts_walk) - 1 and (c['callee'], parts[-1]) not in alarm_nets:
                # ultima istanza: se un'altra chiamata con lo stesso nome richiama il blocco che dichiara l'allarme,
                # vale quella (nomi uguali in tabelle di identificatori vicine)
                alt_ = [v for v in multi_all if v['inst'] == p and (v['callee'], parts[-1]) in alarm_nets and _ok(v)]
                if len({v['callee'] for v in alt_}) == 1:
                    warn.append('chiamata %s: scelta quella di %s (tipo %s) invece di %s'
                                % (p, alt_[0]['owner'], alt_[0]['callee'], c['callee']))
                    c = alt_[0]
            own_calls = cur is not None and not str(cur).startswith('blocco#') and any(o_ == cur for (o_, i_) in multi)
            if not c and '[' in p and own_calls:
                # il blocco ha le sue chiamate riconosciute e non richiama questo elemento: riserva, salvo una rete
                # isolata attribuita a un blocco estraneo (Ga1900: Reg[4] in StazioneCS). Non valgono i blocchi
                # che richiamano a loro volta molti elementi dello stesso array (altra CPU, copia di biblioteca)
                base_ = p.split('[')[0]
                cands = [v for v in multi_all if v['inst'] == p and v['owner'] != cur and _ok(v)
                         and not str(v['owner']).startswith('blocco#')
                         and sum(1 for (o2, i2) in OWNER_MULTI if o2 == v['owner'] and i2.split('[')[0] == base_) < 3]
                if len({v['callee'] for v in cands}) == 1:
                    c = cands[0]
                    warn.append('chiamata %s attribuita a %s invece di %s (blocco della rete incerto)'
                                % (p, c['owner'], cur))
                    if k_p == 0:
                        DOVE_OWNER[id(c['args'])] = cur
            elif not c:
                # riserva: proprietario della rete non riconosciuto -> unica chiamata con questo nome di istanza
                cands = [v for v in multi_all if v['inst'] == p and _ok(v)]
                if len(cands) > 1 and db:
                    # piu' chiamate con lo stesso nome: si sceglie quella i cui argomenti citano il DB (FL2, St10, ...)
                    toks = [t for t in re.split(r'[_.]', db) if t and t.upper() != 'DB']
                    def sc_(v):
                        txt = ' '.join(x.get('text') or '' for x in v['args'].values()).replace(':', ' ').replace('.', ' ')
                        return sum(1 for t in toks if re.search(r'(?<![A-Za-z0-9])%s(?![A-Za-z0-9])' % re.escape(t), txt))
                    top = max(sc_(v) for v in cands)
                    best_ = [v for v in cands if sc_(v) == top]
                    if top > 0 and len(best_) == 1:
                        cands = best_
                if cands and (len(cands) == 1 or len({v['callee'] for v in cands}) == 1):
                    c = cands[0]
                    warn.append('chiamata %s attribuita a %s invece di %s (blocco della rete incerto)'
                                % (p, c['owner'], cur))
                    if cur and not str(cur).startswith('blocco#') and c['owner'] != cur and k_p == 0:
                        # il blocco del DB e' noto: la rete e' sua (l'attribuzione del parser a un blocco vicino
                        # e' sbagliata), la colonna Dove mostra il blocco vero
                        DOVE_OWNER[id(c['args'])] = cur
            if not c and '[' in p:
                # elemento di un array di multi-istanze: se nessuna rete lo richiama e' inutilizzato (riserva)
                base = p.split('[')[0]
                cb = multi.get((cur, base)) or next((v for (o, i), v in multi.items()
                                                     if o == cur and i.split('[')[0] == base), None)
                if cb:
                    called = False
                    warn.append('istanza %s non richiamata nel codice (elemento di array inutilizzato)' % p)
                    chain.append((cb['callee'], {}, cur, p))
                    cur = cb['callee']
                    continue
            if not c:
                called = False
                warn.append('chiamata %s non trovata in %s' % (p, cur))
                break
            # chiamante = blocco che contiene davvero la chiamata (anche quando e' stata trovata come riserva)
            chain.append((c['callee'], c['args'], c.get('owner') or cur, p))
            cur = c['callee']
        for el_ in chain:
            if el_[0] in COPIE_DIVERSE:
                m_ = "versioni diverse del blocco %s nelle CPU/software unit del progetto (%s): verificare quale vale" % (
                    el_[0], '; '.join('%s: %d allarmi (%s)' % (cpu_names.get(k_, k_), len(v_), ', '.join(v_)[:70])
                                      for k_, v_ in sorted(COPIE_DIVERSE[el_[0]].items(), key=lambda t_: str(t_[0]))))
                if m_ not in warn:
                    warn.append(m_)
        if not chain or chain[-1][0] != cur:
            chain.append((cur, {}, chain[-1][0] if chain else None, None))
        # elementi di array di multi-istanze (All[30]): richiamati se una rete li usa come istanza
        arr = [p for p in parts[:-1] if '[' in p]
        def _used(p):
            # richiamo dell'elemento nel blocco che contiene l'array (non in un blocco qualsiasi: con piu' CPU
            # o copie di biblioteca gli stessi nomi All[n] compaiono in blocchi diversi)
            caller = next((el[2] for el in chain if len(el) > 3 and el[3] == p), None)
            if caller and not str(caller).startswith('blocco#') and any(o_ == caller for (o_, i_) in OWNER_MULTI):
                cpu_u = r.get('cpu_obj')
                if cpu_u is not None and cpu_u in OWNER_CONTS.get(caller, ()):
                    # copia del blocco nella CPU dell'allarme: contano solo le sue reti
                    if (caller, p, cpu_u) in OWNER_MULTI_CPU:
                        return True
                    base_u = p.split('[')[0]
                    if sum(1 for (o3, i3, c3) in OWNER_MULTI_CPU if o3 == caller and c3 == cpu_u
                           and i3.split('[')[0] == base_u) >= 1:
                        return False
                if (caller, p) in OWNER_MULTI:
                    return True
                # rete non riconosciuta dal parser KOP: vale la tabella ident, se nessun altro blocco richiama
                # un elemento con questo nome (altrimenti il richiamo e' di quell'altro blocco)
                # un elemento con questo nome (altrimenti il richiamo e' di quell'altro blocco). Conta come altro
                # proprietario solo un blocco che richiama almeno 3 elementi dello stesso array: una rete isolata
                # in un blocco estraneo e' un errore di attribuzione (Ga1900: Reg[4] in StazioneCS)
                base_ = p.split('[')[0]
                others = {o_ for (o_, i_) in OWNER_MULTI if i_ == p and o_ != caller}
                others = {o_ for o_ in others
                          if sum(1 for (o2, i2) in OWNER_MULTI if o2 == o_ and i2.split('[')[0] == base_) >= 3}
                return p in used_multi and not others
            return p in used_multi
        if arr:
            for p in arr:
                if _used(p):
                    continue
                called = False
                msg = 'istanza %s non richiamata nel codice (elemento di array inutilizzato)' % p
                if msg not in warn:
                    warn.append(msg)
            if all(_used(p) for p in arr):
                called = True
        msrv = re.fullmatch(r'Servizi_PA_(\w+?)\[(\d+)\]', parts[-1]) or (
            len(parts) > 1 and re.fullmatch(r'Servizi_PA_(\w+?)\[(\d+)\]', parts[-2]))
        rule = None
        if msrv:
            rule = next((r_ for r_ in SERVIZI_RULES if msrv.group(1).startswith(r_[0])), None)
            if rule:
                idx_ = int(msrv.group(2))
                hit = any(arr == rule[1] and mem == rule[2] and idx_ in ix
                          for (db_, arr, mem), ix in SRV_USED.items() if db_ == db or db is None)
                called = hit
                warn[:] = [w for w in warn if 'Servizi_PA' not in w]
                warn.append('%s[%d].%s %s nel programma (regola dei servizi)'
                            % (rule[1], idx_, rule[2], 'scritto' if hit else 'mai scritto'))
        CURRENT['called'] = called
        CURRENT['srv'] = bool(msrv and rule) if msrv else False
        if cur and not BLOCK_STMTS.get(cur) and not any(o_ == cur for (o_, i_) in alarm_nets):
            # tipo senza codice leggibile: e' il blocco senza nome (blocco#...) che dichiara questo allarme
            bl_ = {o_ for (o_, i_) in alarm_nets if i_ == parts[-1] and str(o_).startswith('blocco#')
                   and o_ not in UNNAMED_USED}
            if len(bl_) == 1:
                b_ = bl_.pop()
                UNNAMED_USED.add(b_)
                BLOCK_STMTS[cur] = BLOCK_STMTS.get(b_, [])
                for (o_, i_), v_ in list(alarm_nets.items()):
                    if o_ == b_:
                        alarm_nets[(cur, i_)] = v_
                for d_ in (ALARM_SITES, SCL_CALL_SITES):
                    for v_ in d_.values():
                        if v_['owner'] == b_:
                            v_['owner'] = cur
                FRAME_CACHE.clear()
        an = alarm_nets.get((cur, parts[-1]))
        if an is None and cur and parts[-1] not in LEAF_PRIMARI:
            # tabella di identificatori ambigua: il nome dell'allarme e' quello di una lettura alternativa della rete
            an = alarm_nets_alt_cpu.get((cur, parts[-1], r.get('cpu_obj'))) or alarm_nets_alt.get((cur, parts[-1]))
        blocco_leggibile_ = (bool(cur) and not any(w_.startswith('chiamata') and 'non trovata in' in w_ for w_ in warn)
                             and (any(o_ == cur for (o_, i_) in alarm_nets)
                                  or any(v_['owner'] == cur for v_ in SCL_CALL_SITES.values())))
        if blocco_leggibile_ and an is None:
            # il blocco e' leggibile e non contiene la rete: se la rete trovata altrove e' di un blocco di nome
            # non imparentato (AccMot dichiarato in Pesatura) l'allarme e' dichiarato ma mai richiamato
            own_ = {str(o_).lower() for (o_, i_) in alarm_nets if i_ == parts[-1] and o_}
            blocco_leggibile_ = bool(own_) and not any(o_ in str(cur).lower() or str(cur).lower() in o_ for o_ in own_)
        if an is None and not blocco_leggibile_:
            cands = [v for (o, i), v in alarm_nets.items() if i == parts[-1]]
            sigs = {tuple(sorted((k, x['text']) for k, x in v['args'].items() if x['kind'] != 'none')) for v in cands}
            if cands and len(sigs) == 1:
                an = cands[0]
                warn.append('rete Program_Alarm %s attribuita a %s (blocco della rete incerto)' % (parts[-1], an['owner']))
                walk_failed = any('non trovata in' in w_ and w_.startswith('chiamata') for w_ in warn)
                if an['owner'] and chain and chain[-1][0] != an['owner'] and (walk_failed or cur is None):
                    # il blocco che contiene l'allarme e' quello della rete: livello aggiunto alla catena
                    chain.append((an['owner'], {}, chain[-1][0], parts[-2] if len(parts) > 1 else None))
                    cur = an['owner']
                elif (an['owner'] and chain and chain[-1][0] == cur and cur != an['owner']
                      and not str(an['owner']).startswith('blocco#') and len(parts) > 1
                      and chain[-1][3] == parts[-2] and any(o_ == cur for (o_, i_) in alarm_nets)
                      and not any(o_ == cur and i_ == parts[-1] for (o_, i_) in alarm_nets)
                      and _sd_score(an['owner'], an) >= _sd_score(cur, an)):
                    # il tipo letto dalla chiamata ha i suoi allarmi ma non questo: vale il blocco della rete
                    warn.append('tipo dell\'istanza %s corretto: %s invece di %s (blocco della rete Program_Alarm)'
                                % (parts[-2], an['owner'], cur))
                    chain[-1] = (an['owner'],) + tuple(chain[-1][1:])
                    cur = an['owner']
        sds = {}
        site = None
        if an:
            site = (ALARM_SITES.get((an.get('pos'), an.get('inst')))
                    or SCL_CALL_SITES.get((an.get('pos'), _norm_name(an.get('inst')))))
        if site and cur and str(site.get('owner')).startswith('blocco#') and not str(cur).startswith('blocco#'):
            # il sito arriva dalla compilazione del blocco senza nome (pos diverso): stessa numerazione delle
            # istruzioni, quindi si riporta la chiave sul pos del blocco vero (altrimenti tutte le scritture del
            # blocco risultano 'prima' della chiamata, comprese quelle dei rami successivi)
            poss_ = {s_['key'][0] for s_ in BLOCK_STMTS.get(cur, [])}
            if len(poss_) == 1 and site['key'][0] not in poss_:
                site = dict(site, key=(next(iter(poss_)), site['key'][1]))
        SAT_WORK[0] = 400000
        CURRENT['not_activatable'] = False
        SIG_NEVER[0] = False
        DEADSET['hit'] = False
        CURRENT['extra_warn'] = []
        CURRENT['sd_notes'] = []
        CURRENT['acc_dead'] = False
        # promemoria: un ingresso della chiamata del blocco collegato a una logica sempre FALSE
        CURRENT['constpin'] = bool(chain and len(chain[-1]) > 1 and isinstance(chain[-1][1], dict) and any(
            isinstance(v_, dict) and v_.get('constpin') for v_ in chain[-1][1].values()))
        # blocco bypassato: FALSE sull'abilitazione (EN) della chiamata, a qualunque livello (promemoria/ripensamenti)
        bypass_ = any(len(c_) > 1 and isinstance(c_[1], dict) and isinstance(c_[1].get('en'), dict)
                      and c_[1]['en'].get('constpin') for c_ in (chain or []))
        CURRENT['constpin'] = CURRENT['constpin'] or bypass_
        # i dati dei DB non tolgono l'allarme, salvo i bit di configurazione dei PosEV (= presenza dei sensori)
        rule_ = rule_for(cur)
        CURRENT['dbval_fallback'] = not rule_field(cur, 'dati_config_escludono')
        CURRENT['segnaposto_valori'] = rule_field(cur, 'segnaposto_valori') or {}
        CURRENT['elenca_valori'] = rule_field(cur, 'elenca_valori') or []
        CURRENT['limite_varianti'] = 24
        CURRENT['latch_check'] = is_actuator(cur)
        CURRENT['latch_used'] = False
        # blocco usato come segnaposto: nessuno degli ingressi richiesti collegato (es. CtrlK senza V ne' K)
        req_ = rule_field(cur, 'richiede_uno_di') or []
        segnaposto_ = bool(req_ and chain and len(chain[-1]) > 1 and isinstance(chain[-1][1], dict)
                           and not any((chain[-1][1].get(p_) or {}).get('kind') not in (None, 'none', 'Address')
                                       for p_ in req_))
        # tabella degli allarmi del blocco (regole): l'allarme esiste solo se i pin indicati sono collegati
        #   richiede = tutti i pin; uno_di = almeno uno. (varianti: vedi piu' sotto)
        pins_ = chain[-1][1] if chain and len(chain[-1]) > 1 and isinstance(chain[-1][1], dict) else None
        spec_ = _spec_allarme(cur, parts[-1]) if called and pins_ else None     # (istanze mai chiamate: nessun collegamento da leggere)
        if spec_ and pins_ is not None:
            ign_ = sorted({p_ for p_ in (spec_.get('richiede', []) + spec_.get('uno_di', [])
                                         + [x_ for m_ in (spec_.get('varianti') or {}).values() for q_ in m_.values() for x_ in q_])
                           if p_ not in pins_})
            if ign_:
                warn.append('tabella degli allarmi: pin %s inesistenti nel blocco (regola da aggiornare)' % ', '.join(ign_))
            miss_ = [p_ for p_ in spec_.get('richiede', []) if not _pin_collegato(pins_, p_)]
            if spec_.get('uno_di') and not any(_pin_collegato(pins_, p_) for p_ in spec_['uno_di']):
                miss_ += spec_['uno_di']
            if miss_:
                segnaposto_ = True
                req_ = miss_
        if RULES['generali'].get('false_su_EN') == 'ignora':
            bypass_ = False
        if RULES['generali'].get('false_su_segnale') == 'ignora' and not bypass_:
            CURRENT['constpin'] = False
        CURRENT['sig'] = interp_sig(chain, site) if site else True
        act_ = is_actuator(cur)
        if bypass_ and not os.environ.get('ZNOSIGNEVER'):
            SIG_NEVER[0] = True
            warn.append('blocco bypassato: chiamata abilitata da una costante FALSE (promemoria)')
        elif segnaposto_ and not os.environ.get('ZNOSIGNEVER'):
            SIG_NEVER[0] = True
            bypass_ = True       # (stesso trattamento: nessun altro motivo da aggiungere)
            warn.append('blocco segnaposto: nessuno dei collegamenti %s presente' % ', '.join(req_))
        warn.extend(CURRENT['extra_warn'])
        if SIG_NEVER[0]:
            # solo avviso finche' la regola non e' verificata (Ga1900: RegTemp NoCondRaff, ManutenzionePredittiva)
            # regola di Oscar: se mancano i collegamenti (ingresso, sensore, feedback) l'allarme non viene generato;
            # il codice lo esprime con condizioni che senza collegamento non possono diventare vere
            if not act_ and not CURRENT.get('constpin') and rule_ is None:
                _ask(cur, r, 'condizione di allarme mai vera con i collegamenti attuali')
            if act_ or CURRENT.get('constpin'):
                if not os.environ.get('ZNOSIGNEVER'):
                    CURRENT['not_activatable'] = True
                if bypass_:
                    pass
                else:
                    warn.append('non attivabile: segnale collegato a una costante FALSE (promemoria)'
                            if CURRENT.get('constpin') and not act_ else
                            'non attivabile: la condizione SIG non puo\' mai diventare vera (collegamenti mancanti)')
        if an:
            sd_fmt = {}
            for tp_, fl_ in eff.values():
                for fi_ in fl_.values():
                    if fi_.get('sd') is not None and fi_.get('format'):
                        sd_fmt.setdefault(fi_['sd'], fi_['format'])
            for pin, op in an['args'].items():
                m = re.fullmatch(r'SD_(\d+)', pin)
                if m and op['kind'] != 'none':
                    CURRENT['sd_fmt'] = sd_fmt.get(int(m.group(1)), '')
                    if 'string' in CURRENT['sd_fmt'].lower():
                        CURRENT['memo'] = {}
                    ia = interp_operand(op, chain, site) if site else None
                    ro_old = None
                    if ia and any(isinstance(v_, Rt) for _, v_ in ia):
                        # risultato parziale: si usa solo se la risoluzione classica non trova una costante
                        ro_old = resolve_operand(op, chain, assigns, [])
                        if ro_old['kind'] == 'const':
                            ia = None
                    if os.environ.get('ZDBG') and os.environ['ZDBG'] in r['name'] and not BUDGET.__setitem__(0, 10 ** 7):
                        _fr = frames_for_chain(chain)
                        sys.stderr.write('DBG %s %s site=%s chain=%s\n   read=%r\n' % (r['name'], op, bool(site),
                                         [(c_[0], c_[3] if len(c_) > 3 else None) for c_ in chain],
                                         _fr.read(op['text'], site['key']) if site and op['kind'] == 'local' else None))
                        if os.environ.get('ZARGS'):
                            sys.stderr.write('   ARGS %r\n' % ({k__: (v__.get('kind'), v__.get('text')) for k__, v__ in (chain[-1][1] or {}).items()},))
                        for _n in os.environ.get('ZSTMT', '').split(','):
                            for s__ in _fr.by_t.get(_n, []) if _n else []:
                                sys.stderr.write('   ZST %s %s\n      G=%r\n      E=%r\n      g=%r v=%r\n' % (
                                    _n, s__['key'], s__['guard'], s__['expr'], _fr.cond(s__['guard'], s__['key']),
                                    [v__ for c__, v__ in _fr.eval(s__['expr'], s__['key'])]))
                        for _n in os.environ.get('ZVARS', '').split(','):
                            if _n:
                                sys.stderr.write('   VAR %s = %r init=%r\n' % (_n, [v__ for c__, v__ in _fr.read(_n, site['key'])], [(v__, getattr(v__, 'init', None)) for c__, v__ in _fr.initial(_n)]))
                        _fr.memo.clear()
                        _v = _fr.initial(op['text'])
                        sys.stderr.write('   INIT %r\n' % _v)
                        for s__ in [x for x in _fr.by_t.get(op['text'], []) if x['key'] < site['key']]:
                            _g = _fr.cond(s__['guard'], s__['key'])
                            _nv = _fr.eval(s__['expr'], s__['key'])
                            _m = [(F_and(_g, c), x) for c, x in _nv] + [(F_and(F_not(_g), c), x) for c, x in _v]
                            sys.stderr.write('   STEP nv=%r sat=%r  natoms=%d G=%r\n' % (_nv, [F_sat(c) for c, x in _m], len(F_atoms(_g, set())), _g))
                            _v = A_norm(_m)
                            sys.stderr.write('   ->%d\n' % len(_v))
                        for s__ in []:
                            sys.stderr.write('   ST %s guard=%r\n      expr=%r\n      val=%r\n' % (s__['key'], _fr.cond(s__['guard'], s__['key']) if len(repr(s__['guard'])) < 300 else '...', s__['expr'], _fr.eval(s__['expr'], s__['key'])))
                    if ia and len(ia) > 1 and CURRENT.get('sig') is not True:
                        # solo i valori possibili quando l'allarme scatta
                        ia_ = [(c_, v_) for c_, v_ in ia if F_sat(F_and(CURRENT['sig'], c_), 2000)]
                        ia = ia_ or ia
                    if ia and len(ia) > 1 and any(isinstance(v_, Rt) for _, v_ in ia):
                        # campo numerico (Decimal/FloatingPoint...) con valore runtime tra le alternative: le costanti
                        # sono solo valori di default di Temp non assegnate (es. LTemperatura = 0 senza sonda valida);
                        # nessuna variante, resta il segnaposto
                        f_ = (CURRENT.get('sd_fmt') or '').lower()
                        if f_ and 'string' not in f_ and 'char' not in f_:
                            ia = [(c_, v_) for c_, v_ in ia if isinstance(v_, Rt)]
                            warn.append('SD_%s: valore numerico di default (costante) ignorato, resta il valore runtime' % m.group(1))
                    if ia:
                        tl_ = _tl_of_sd(eff, int(m.group(1)))
                        if tl_ is not None:
                            vals_ = [v_ for _, v_ in ia if not isinstance(v_, Rt)]
                            def _inlist(v_):
                                try:
                                    v_ = int(v_) if isinstance(v_, Unset) else int(str(v_).strip("'"))
                                except ValueError:
                                    return False
                                return any(lo <= v_ <= hi for lo, hi, _t, _x in tlists.get(tl_, []))
                            if vals_ and tlists.get(tl_) and any(_inlist(v_) for v_ in vals_) \
                                    and any(v_ == 0 and not isinstance(v_, bool) and not _inlist(v_) for v_ in vals_):
                                # 0 = operazione riuscita (valore di default): non e' un messaggio d'errore dell'elenco
                                ia = [(c_, v_) for c_, v_ in ia if not (v_ == 0 and not isinstance(v_, bool) and not _inlist(v_))]
                                vals_ = [v_ for _, v_ in ia if not isinstance(v_, Rt)]
                                warn.append('SD_%s: valore 0 (operazione riuscita) escluso: non e\' un errore dell\'elenco' % m.group(1))
                            if vals_ and tlists.get(tl_) and not any(_inlist(v_) for v_ in vals_):
                                # (elenco vuoto: nessun valore puo' esserci, l'incoerenza resta visibile)
                                # valore calcolato assente dall'elenco: probabile numero calcolato a runtime
                                # (es. PRI.NrIstanza); non lo si usa per non segnalare incoerenze false
                                warn.append('SD_%s: valore calcolato %s non presente nell\'elenco: ignorato'
                                            % (m.group(1), ', '.join(str(v_) for v_ in vals_)))
                                ia = None
                    if ia:
                        # ordine del codice (l'interprete accumula dall'ultima assegnazione); numeri crescenti
                        ia = list(reversed(ia))
                        if all(isinstance(v_, (int, float)) and not isinstance(v_, bool) for _, v_ in ia):
                            ia.sort(key=lambda cv: cv[1])
                        if len(ia) == 1 and isinstance(ia[0][1], Rt):
                            ro = dict(kind='runtime', text='%s (calcolata a runtime in %s)' % (op['text'], cur),
                                      interp=True)
                        elif len(ia) == 1:
                            v_ = ia[0][1]
                            ro = dict(kind='const', text='%s = %s' % (op['text'], v_), value=v_, interp=True)
                        else:
                            ro = dict(kind='alts', interp=True,
                                      alts=[dict(kind='const', text=str(v_), value=v_, cond=c_) if not isinstance(v_, Rt)
                                            else dict(kind='runtime', text='%s (runtime)' % op['text'], cond=c_)
                                            for c_, v_ in ia],
                                      text='%s (valori calcolati: %s)' % (op['text'], ', '.join(
                                          repr(v_) if not isinstance(v_, Rt) else 'runtime' for _, v_ in ia)))
                        warn.append('SD_%s = %s calcolato dal flusso dati di %s' % (
                            m.group(1), op['text'], cur))
                    else:
                        ro = resolve_operand(op, chain, assigns, warn)
                    blk_ = an.get('owner') if an.get('owner') in getinst else cur
                    if not ro.get('interp') and ro['kind'] in ('default', 'local', 'alts') and (cur in getinst or an.get('owner') in getinst) \
                            and 'string' not in CURRENT['sd_fmt'].lower() and name_derived(blk_, op['text']):
                        iv = index_from_instance_name(db, parts[:-1])
                        if iv is not None:
                            ro = dict(kind='const', text=str(iv), value=str(iv))
                            warn.append('SD_%s dedotto dall\'indice di istanza [%s]' % (m.group(1), iv))
                    sds[int(m.group(1))] = ro
        else:
            if not CURRENT.get('srv'):        # servizi: l'uso si decide dalla regola dei comandi .Inc/.Start
                if blocco_leggibile_:
                    warn.append('allarme dichiarato nel blocco %s ma mai richiamato nel suo codice (non puo\' scattare)' % cur)
                    CURRENT['not_activatable'] = True
                else:
                    warn.append('rete Program_Alarm %s non trovata in %s' % (parts[-1], cur))
        if CURRENT.get('acc_dead') and act_ and not os.environ.get('ZNOSIGNEVER'):
            CURRENT['not_activatable'] = True
            warn.append("non attivabile: nessuna delle condizioni che compongono il numero dell'allarme puo' "
                        "diventare vera (bit di configurazione o collegamenti mancanti)")
        for n_ in CURRENT.get('sd_notes', []):
            if n_ not in warn:
                warn.append(n_)
        # struttura HMI: se HMI_opz e' collegato il blocco usa quella esterna (LHMI ?= HMI_opz), altrimenti la
        # propria statica HMI. Un nome di simbolo scritto nella HMI interna (es. Ret_Val di SumRifSym) mentre
        # HMI_opz e' collegato non viene mai letto: errore di collegamento nel progetto (OMB BloccoGrandi)
        if chain and len(chain[-1]) > 3 and chain[-1][3]:
            fb_, args_, caller_, inst_ = chain[-1][:4]
            ho = (args_ or {}).get('HMI_opz')
            if ho and ho.get('kind') not in (None, 'none', 'Address'):    # NULL = non collegato
                pre = '%s.HMI.' % inst_
                wr = sorted({_norm_name(s_['target']['text']) for s_ in BLOCK_STMTS.get(caller_, [])
                             if _norm_name(s_['target']['text']).startswith(pre)})
                if wr:
                    warn.append('collegamento HMI: %s scrive %s nella struttura HMI interna di %s, ma HMI_opz e\' '
                                'collegato a %s e il blocco usa quella: il dato non viene letto'
                                % (caller_, ', '.join(w_[len(pre):] for w_ in wr), inst_, ho.get('text')))
        # nome del sensore incrociato: il blocco simbolo che porta il segnale a XPos<k> deve scrivere NomeXPos<k>
        if chain and len(chain[-1]) > 3 and chain[-1][3]:
            for (o_, i_, k_, b_, rv_) in RIFSYM_LINKS:
                if o_ == chain[-1][2] and i_ == chain[-1][3] and rv_:
                    m_ = re.search(r'NomeXPos(\d)$', _norm_name(rv_))
                    if m_ and int(m_.group(1)) != k_:
                        warn.append('nome sensore incrociato: il %s che porta il segnale a XPos%d scrive il nome in %s '
                                    '(posizione %s): il riferimento nell\'allarme e\' quello dell\'altra posizione'
                                    % (b_, k_, _norm_name(rv_), m_.group(1)))
        # ingresso da cui il blocco ricava il simbolo (GetSymbolName) collegato tramite logica senza blocco simbolo:
        # il riferimento allo schema non viene ricavato (regola di Oscar: ingressi diretti o RifSym/SumRifSym)
        if chain and len(chain[-1]) > 3 and chain[-1][3]:
            gi_ = GSN_INPUTS.get(chain[-1][0], set())
            for (o_, i_, t_, p_, via_) in LOGIC_PINS:
                if o_ == chain[-1][2] and i_ == chain[-1][3] and p_ in gi_ and not via_:
                    msg_ = ('ingresso %s collegato tramite logica (contatti/rami) senza RifSym/SumRifSym: '
                            'il riferimento allo schema non viene ricavato' % p_)
                    if msg_ not in warn:
                        warn.append(msg_)
        # nomi: parola della posizione (elenco dei tipi a coppie) vs nome del sensore collegato (solo informativo)
        if site and sds and not os.environ.get('ZNONAMECHK'):
            try:
                _check_position_names(chain, site, eff, tlists, warn)
            except Exception:
                pass
        # gestori di elettrovalvole tipo PosEV: i bit di configurazione oXPos1Pr/oXPos2Pr dicono se il
        # sensore di posizione esiste; senza sensore la posizione e' a tempo e il relativo allarme non c'e'
        if site and sds:
            sds_full = {k_: (dict(v_, alts=list(v_['alts'])) if v_.get('kind') == 'alts' else v_) for k_, v_ in sds.items()}
            _drop_absent_positions(chain, site, sds, warn)
            _filtra_varianti_tabella(chain, cur, parts[-1], sds, warn)
        CURRENT['cpu'] = cpu_names.get(r.get('cpu_obj'))
        tpl, fields = eff.get(base_lc, (None, {}))
        if tpl is not None and CURRENT.get('elenca_valori'):
            n_el_ = _elenca_valori(sds, fields, tlists)
            if n_el_:
                CURRENT['limite_varianti'] = max(24, n_el_)
                warn.append("elenco di testi con valore deciso a runtime: elencate tutte le voci (regola elenca_valori)")
                if site and sds_full is not sds:
                    _elenca_valori(sds_full, fields, tlists)
        text = fill_template(tpl, fields, sds, tlists, base_lc) if tpl is not None else None
        if not (site and sds):
            sds_full = sds
        if DEADSET['hit'] and an and site and sds:
            # valori tolti perche' il SET di un bistabile non puo' scattare: si ricalcolano senza la regola per
            # elencarli tra le varianti non generate
            try:
                for k_, op_ in _sd_alts_without_deadset(an, chain, site, sd_fmt).items():
                    old_ = sds_full.get(k_) or {}
                    olds_ = ([a_ for a_ in old_['alts']] if old_.get('kind') == 'alts' else [old_])
                    cv_old = {repr(a_.get('value')) for a_ in olds_ if a_.get('kind') == 'const'}
                    cv_new = {repr(a_.get('value')) for a_ in op_['alts'] if a_.get('kind') == 'const'}
                    if cv_new - cv_old:
                        sds_full = dict(sds_full)
                        sds_full[k_] = op_
                        if CURRENT.get('not_activatable') and tpl is not None:
                            # allarme non generato: testo descrittivo con i valori possibili
                            text = fill_template(tpl, fields, sds_full, tlists, base_lc)
            except Exception:
                if os.environ.get('ZDEADDBG'):
                    traceback.print_exc()
        combos = expand_variants(sds)
        # varianti escluse (posizione senza sensore, allarme non generabile): elencate a parte, in modo uniforme
        excluded = []
        if tpl is not None:
            kept_ = set()
            if not CURRENT.get('not_activatable'):
                kept_ = {fill_template(tpl, fields, cb, tlists, base_lc) for cb in combos}
            # riferimenti allo schema (LAppStr...): in un messaggio non generato l'ingresso non e' collegato, il
            # riferimento calcolato e' quello degli altri ingressi -> campo vuoto
            ref_sds_ = {int(m_.group(1)) for pin_, op_ in ((an or {}).get('args') or {}).items()
                        for m_ in [re.fullmatch(r'SD_(\d+)', pin_)]
                        if m_ and re.match(r'L?AppStr', _norm_name(str(op_.get('text') or '')))}
            blank_ = dict(kind='const', text="''", value='')
            for cb in expand_variants(sds_full):
                t_ = fill_template(tpl, fields, cb, tlists, base_lc)
                if t_ not in kept_:
                    tb_ = fill_template(tpl, fields, {k_: (blank_ if k_ in ref_sds_ else v_) for k_, v_ in cb.items()},
                                        tlists, base_lc).rstrip()
                    if tb_ not in excluded:
                        excluded.append(tb_)
            if CURRENT.get('not_activatable') and ref_sds_:
                text = fill_template(tpl, fields, {k_: (blank_ if k_ in ref_sds_ else v_) for k_, v_ in
                                                   (sds_full if sds_full else sds).items()}, tlists, base_lc).rstrip()
        if excluded and DEADSET['hit'] and not CURRENT.get('not_activatable') and not act_ \
                and not CURRENT.get('constpin') and rule_ is None:
            _ask(cur, r, 'varianti mai attivabili con i collegamenti attuali')
        if excluded and DEADSET['hit'] and not CURRENT.get('not_activatable') and not act_ \
                and not CURRENT.get('constpin'):
            # blocco non attuatore: le varianti restano tutte (allarme sempre generabile)
            combos = expand_variants(sds_full)
            excluded = []
        if excluded and DEADSET['hit'] and not CURRENT.get('not_activatable'):
            warn.append('varianti non generabili: la condizione che le attiva non puo\' mai diventare vera '
                        '(ingressi non collegati o collegati a costanti)')
        if CURRENT.get('not_activatable') and not os.environ.get('ZKEEPNAVAR'):
            combos = [sds]      # allarme non generato: nessuna variante (come le posizioni senza sensore)
        variants = []
        if tpl is not None and len(combos) > 1:
            for cb in combos:
                vt = {}
                for lc in sorted(l for l in proj_lcids if l is not None):
                    if lc in eff:
                        vt[lang_name(lc)] = fill_template(eff[lc][0], eff[lc][1], cb, tlists, lc)
                t_ = fill_template(tpl, fields, cb, tlists, base_lc)
                if any(v_['text'] == t_ and v_['texts_by_language'] == vt for v_ in variants):
                    continue
                variants.append(dict(text=t_, texts_by_language=vt))
            if len(variants) == 1:
                variants = []
        by_lang, missing = {}, []
        for lc in sorted(l for l in proj_lcids if l is not None):
            if lc in eff:
                tp, fl = eff[lc]
                by_lang[lang_name(lc)] = fill_template(tp, fl, sds, tlists, lc)
            else:
                by_lang[lang_name(lc)] = None
                missing.append(lang_name(lc))
        if missing and tpl is not None:
            warn.append('testo non tradotto in: %s' % ', '.join(missing))
        for q_ in sorted(CURRENT.get('liste_inc') or ()):
            warn.append(q_)
        _alltxt = ' '.join(v_ or '' for v_ in by_lang.values()) + ' ' + (text or '')
        for fb_a, nm_a, alt_a in CURRENT.get('ambigui') or ():
            if "%s (assegnata in piu' punti" % nm_a in _alltxt:
                k_a = ((fb_a or '').split('.')[-1].strip(), nm_a)
                q_a = AMBIGUI.setdefault(k_a, dict(blocco=k_a[0], variabile=nm_a, alternative=alt_a, allarmi=[]))
                q_a['allarmi'].append(dict(cpu=CURRENT.get('cpu'), istanza=r.get('name'), numero=r.get('number')))
                m_a = "uso ambiguo: %s assegnata in piu' punti (%s) nel blocco %s: scegli quale vale (scheda Domande)" % (
                    nm_a, ', '.join(alt_a), k_a[0])
                if m_a not in warn:
                    warn.append(m_a)
        # avvisi gia' verificati dall'utente (file --verificati): restano visibili ma marcati, e solo se identici
        vkey = '%s|%s|%s' % (cpu_names.get(r.get('cpu_obj')), db, r['name'])
        verified = [w_ for w_ in warn if w_ in VERIFIED.get(vkey, {})]
        out.append(dict(
            variants_excluded=excluded,
            warnings_verified=verified,
            warnings_verified_notes={w_: VERIFIED[vkey][w_] for w_ in verified},
            cpu=cpu_names.get(r.get('cpu_obj')), instance=r['name'], number=r['number'], db=db, fb=fb,
            fb_alarm=cur, called=called, activatable=not CURRENT.get('not_activatable'),
            alarm_type=t.get('name') or r['name'].split('\\')[-1], class_abbr=abbr, class_name=cname or abbr,
            ack=ack, priority=prio, base_language=lang_name(base_lc) if base_lc else None,
            text_template=tpl, text=text, variants=variants, override=bool(over),
            values={str(k): v['text'] for k, v in sorted(sds.items())},
            texts_by_language=by_lang, warnings=warn, location=_location(chain, cur, an, r.get('cpu_obj')),
            ingressi=_inputs(chain), collegati=_collegati(chain), vasche_livello=_vasche_livello(cur, r['name']),
            config_posizioni=_config_posizioni(chain, site)))
    out.sort(key=lambda x: (x['cpu'] or '', x['number'] is None, x['number']))
    domande = sorted(QUESTIONS.values(), key=lambda q: q['blocco'].lower())
    scelte = sorted(AMBIGUI.values(), key=lambda q: (q['blocco'].lower(), q['variabile']))
    return dict(domande=domande, scelte=scelte, perimetro='allarmi di programma; esclusi allarmi di sistema, degli oggetti tecnologici e automatici S7-GRAPH',
                cpus=[cpu_names[c] for c in cpu_ids],
                excluded_technology_object_alarms=len(excluded_to),
                excluded_graph_alarms=len(excluded_graph),
                base_language=lang_name(proj_base) if proj_base else None,
                languages=[lang_name(l) for l in sorted(l for l in proj_lcids if l is not None)],
                languages_source=('scelte dall\'utente' if LANG_OVERRIDE else
                                  plang['source'] if plang else 'testi (lingue del progetto non trovate)'),
                editing_language=lang_name(plang['editing']) if plang and plang.get('editing') else None,
                inactive_text_languages=[lang_name(l) for l in sorted(text_lcids - proj_lcids)],
                costanti=dict(COSTANTI), named_check=check_named_values(E, tlists, tl_names, proj_base),
                alarms=out)


# =========================================================================== modello di chiamate
# Tabelle di identificatori (IdentXmlPart), reti KOP (FlgNet), sorgenti SCL (SCLSource)
IDENT_RE = re.compile(rb'<IdentXmlPart [^>]*>(.*?)</IdentXmlPart>', re.S)
FLG_RE = re.compile(rb'<FlgNet [^>]*>.*?</FlgNet>', re.S)
SCL_RE = re.compile(rb'<SCLSource .*?</SCLSource>', re.S)
BASE64_NOTE = None


def _noxmlns(b):
    return re.sub(rb' xmlns(:\w+)?="[^"]*"', b'', b.replace(b'\xef\xbb\xbf', b''))


def _unesc(s):
    return re.sub(r'_x([0-9A-Fa-f]{4})_', lambda m: chr(int(m.group(1), 16)), s)


def parse_ident_docs(E):
    """Ritorna lista di gruppi; ogni gruppo = {rid: entry}. Un nuovo gruppo inizia quando un RID si ripete."""
    groups, cur, curset = [], {}, set()
    GROUP_POS[:] = []
    curpos = None
    for m in IDENT_RE.finditer(E):
        try:
            root = ET.fromstring(b'<r>' + _noxmlns(m.group(0)) + b'</r>')
        except ET.ParseError:
            continue
        doc = root[0]
        entries = []
        for el in doc:
            idel = el.find('ID')
            if idel is None:
                continue
            rid = int(idel.get('RID', '-1'))
            e = dict(kind=el.tag.split('}')[-1], rid=rid, name=idel.get('N', ''), S=idel.get('S'),
                     cs=[(int(c.get('NID')), int(c.get('UID')), c.get('AK')) for c in idel.iter('C')])
            aos = [a.get('N') for a in el.iter('AO')]
            if e['kind'] in ('GlobalAccess', 'InterfaceAccess'):
                aol = []
                for a in el.iter('AO'):
                    td = a.find('TD')
                    try:
                        aol.append((a.get('N'), int(a.get('BO', '-1')), int(a.get('BS', '-1')),
                                    td.get('T') if td is not None else None))
                    except ValueError:
                        pass
                e['aol'] = aol
            if e['kind'] in ('GlobalAccess', 'InterfaceAccess', 'MultInstAccess'):
                e['path'] = [a for a in aos if a]
                tds = [t.get('T') for t in el.iter('TD')]
                e['type'] = tds[0] if tds else None
            if e['kind'] in ('GlobalAccess', 'InterfaceAccess'):
                ssd = el.find('.//SSD')
                e['sect'] = ssd.get('S') if ssd is not None else None
                try:
                    e['ssd_ao'] = int(ssd.get('AO')) if ssd is not None and ssd.get('AO') else None
                except ValueError:
                    e['ssd_ao'] = None
                e['ridi'] = [a.get('RIDI') or None for a in el.iter('AO')]   # RID dell'indice di ogni livello
                e['pathfull'] = [(a_.get('N'), a_.get('RIDI') or None) for a_ in el.iter('AO') if a_.get('N')]
            if e['kind'] in ('LiteralConstant', 'NamedValue', 'GlobalConstant', 'UserConstant'):
                cb = el.find('.//CB')
                if cb is not None:
                    e['ctype'] = cb.get('T')
                    e['value'] = _unesc(cb.get('SV')) if cb.get('SV') else cb.get('V')
            if e['kind'] in ('FBBlock', 'FCBlock', 'AufDBBlock', 'DepDBBlock', 'Instruction'):
                pass
            entries.append(e)
        if not entries:
            continue
        rids = {e['rid'] for e in entries}
        if rids & curset:
            _risolvi_indici(cur)
            groups.append(cur)
            GROUP_POS.append(curpos)
            cur, curset, curpos = {}, set(), None
        if curpos is None:
            curpos = m.start()
        for e in entries:
            cur[e['rid']] = e
        curset |= rids
    if cur:
        _risolvi_indici(cur)
        groups.append(cur)
        GROUP_POS.append(curpos)
    return groups


GROUP_POS = []      # posizione nel file del primo documento identificatori di ogni gruppo


def _risolvi_indici(grp):
    """valore dell'indice costante di ogni livello array (RIDI) nella tabella identificatori della voce stessa"""
    for e in grp.values():
        pf = e.get('pathfull')
        if pf and any(r for _, r in pf):
            e['idxvals'] = [str(grp[int(r)]['value']).strip("'") if r and r.isdigit() and int(r) in grp
                            and grp[int(r)].get('kind') in ('LiteralConstant', 'NamedValue', 'GlobalConstant', 'UserConstant')
                            and grp[int(r)].get('value') is not None else None for _, r in pf]


def block_heads(E, limit=None):
    """[(pos, nome, tipo)] dei record di blocco (FB/FC/OB/DB). Le stringhe sono prefissate da lunghezza+1.
    Il nome segue il tipo (DB di istanza), oppure sta dopo il commento del blocco (blocchi di Software Unit),
    oppure precede il tipo (OB Main)."""
    heads = []
    ident = re.compile(rb'[A-Za-z_][A-Za-z0-9_\.]*$')
    typ = re.compile(rb'(?:OB|FB|FC|DB)(?:\.[A-Za-z]+)?$')
    name_re = re.compile(rb'([\x04-\x60])([A-Za-z_][A-Za-z0-9_\.]*)')

    def pstr_at(p):
        n = E[p]
        if n < 2 or p + n > len(E):
            return None, p
        return E[p + 1:p + n], p + n

    # A: <tipo> ... <nome>
    for m in re.finditer(rb'[\x03-\x10](?=(?:OB|FB|FC|DB))', E):
        t, p2 = pstr_at(m.start())
        if t is None or not typ.match(t):
            continue
        seg = E[p2:p2 + 200]
        for k in name_re.finditer(seg):
            if len(k.group(2)) == k.group(1)[0] - 1 and len(k.group(2)) >= 3:
                if not k.group(2).endswith(b'Folder'):
                    heads.append((m.start(), k.group(2).decode(), t.decode()))
                break
    # B: 01 01 <nome><tipo>  (OB.ProgramCycle ...)
    for m in re.finditer(rb'\x01\x01(?=[\x02-\x40][A-Za-z_])', E):
        nm, p2 = pstr_at(m.start() + 2)
        if nm is None or not ident.match(nm):
            continue
        t, p3 = pstr_at(p2)
        if t and typ.match(t):
            heads.append((m.start(), nm.decode(), t.decode()))
    heads.sort()
    return heads


def network_owner_map(E, heads):
    """{id oggetto rete: nome blocco} - le reti sono elencate nel record del blocco che le contiene"""
    owners = {}
    pat = re.compile(rb'[\x10\x16]\x22\x00(....)\x00{4}', re.S)
    for i, (pos, name, typ) in enumerate(heads):
        if typ[:2] not in ('OB', 'FB', 'FC'):
            continue
        end = heads[i + 1][0] if i + 1 < len(heads) else len(E)
        end = min(end, pos + 20000)
        for m in pat.finditer(E, pos, end):
            owners.setdefault(U32.unpack(m.group(1))[0], name)
    return owners


BLOCK_OWN = {}   # id proprio del blocco -> nome (riempito da build_model)
OWN_ANY_RE = re.compile(rb'\xff.{32}.{2,4}.\x10.\x00(....)\x00{4}', re.S)


def block_own_ids(E, heads_list):
    """{id proprio dell'oggetto blocco: nome}: intestazione oggetto (ff + 32 byte + .. <id>) prima del nome."""
    res = {}
    for pos, name, typ in heads_list:
        if typ[:2] not in ('OB', 'FB', 'FC'):
            continue
        ms = list(OWN_ANY_RE.finditer(E, max(0, pos - 700), pos))
        if ms:
            res.setdefault(U32.unpack(ms[-1].group(1))[0], name)
    return res


_BLOCK_NAME_CACHE = {}


def block_name_by_id(E, oid):
    """Nome di un blocco dal suo record: intestazione oggetto con l'id, poi tipo '<len>FB'/'FC'/'OB',
    poi '<len>Nome' seguito da '"'. None se non e' un blocco o il nome non e' leggibile (blocchi di libreria)."""
    if oid in _BLOCK_NAME_CACHE:
        return _BLOCK_NAME_CACHE[oid]
    nm = None
    pat = re.compile(rb'\xff.{32}.{2,4}.\x10.\x00' + re.escape(U32.pack(oid)) + rb'\x00{4}', re.S)
    m = pat.search(E)
    if m:
        seg = E[m.end():m.end() + 1500]
        t = re.search(rb'\x03(?:FB|FC|OB)', seg)
        if t:
            x = re.search(rb'([\x02-\x60])([A-Za-z_][A-Za-z0-9_\.]*)"', seg[t.end():t.end() + 300])
            if x and len(x.group(2)) == x.group(1)[0] - 1:
                nm = x.group(2).decode()
            else:
                # V20 (SLB2500): il nome non e' seguito da '"' (es. 03 'FB' 0d 'Allarmi_BOOL' 'IH'...):
                # stringa con prefisso di lunghezza subito dopo il tipo
                x = re.match(rb'([\x04-\x60])([A-Za-z_][A-Za-z0-9_\.]{2,})', seg[t.end():t.end() + 100])
                if x and len(x.group(2)) >= x.group(1)[0] - 1:
                    nm = x.group(2)[:x.group(1)[0] - 1].decode()
    _BLOCK_NAME_CACHE[oid] = nm
    return nm


_TREE = {}
POS_BLOCK_ID = {}     # posizione del documento -> ID del blocco proprietario (da doc_owner)


def project_tree(E):
    """Struttura dei blocchi: cartelle (ProgramBlocksFolder.Subfolder) con madre e figli, software unit (ProgramUnit)
    con i blocchi che contengono. {'folders': {id: (nome, madre)}, 'block_folder': {id blocco: id cartella},
    'unit_of': {id blocco: nome unita}}"""
    if _TREE.get('E') is E:
        return _TREE
    hdr = re.compile(rb'\xff.{32}.{2,4}.\x10.\x00(....)\x00{4}', re.S)
    folders, block_folder = {}, {}
    try:
        for m in re.finditer(rb'ProgramBlocksFolder\.Subfolder([\x02-\x40])', E):
            ln = m.group(1)[0]
            nm = E[m.end():m.end() + ln - 1]
            if not re.fullmatch(rb'[ -~]{1,60}', nm):
                continue
            hs = list(hdr.finditer(E, max(0, m.start() - 400), m.start()))
            if not hs:
                continue
            own = U32.unpack(hs[-1].group(1))[0]
            a = m.end() + ln - 1
            nx = hdr.search(E, a)
            blk = E[a:min(nx.start() if nx else a + 4000, a + 6000)]
            pm = re.search(rb'\x0e\x10\x02\x00(....)\x00{4}', blk[:260], re.S)
            folders[own] = (nm.decode(), U32.unpack(pm.group(1))[0] if pm else None)
            for x in re.findall(rb'\x13 \x02\x00.\x10[\"\x02]\x00(....)\x00{4}', blk, re.S):
                block_folder[U32.unpack(x)[0]] = own
        # software unit: ogni record 'ProgramUnit' elenca gli ID dei blocchi che contiene (versioni successive: unione)
        unit_of = {}
        ms = []
        for m in re.finditer(rb'\x0cProgramUnit', E):
            # dopo il marcatore ci sono il nome e l'autore (OZ, oscar...) in ordine variabile: nome = la stringa tipo 'c01_Carro01'
            # (prefisso numerico); in mancanza la prima stringa che non e' l'autore
            fine = E.find(b'PLUSBLOCK', m.end(), m.end() + 200)
            win = E[m.end():fine if fine > 0 else m.end() + 160]
            toks = []
            for t in re.finditer(rb'([\x03-\x30])([A-Za-z0-9_][A-Za-z0-9_ ]*)', win):
                ln_, st_ = t.group(1)[0] - 1, t.group(2)
                if len(st_) >= ln_ >= 2:
                    toks.append(st_[:ln_])
            nome = next((t_ for t_ in toks if re.fullmatch(rb'[A-Za-z]?\d{2}_[A-Za-z0-9_]+', t_)), None)
            if nome is None and toks:
                nome = toks[0]
            if nome:
                ms.append((m.start(), nome))
        for i, (o, n) in enumerate(ms):
            end = min(ms[i + 1][0] if i + 1 < len(ms) else o + 8000, o + 8000)
            for x in re.findall(rb'.\x10[\"\x02]\x00(....)\x00{4}', E[o:end], re.S):
                unit_of.setdefault(U32.unpack(x)[0], n.decode())
    except Exception:
        pass
    _TREE.clear()
    _TREE.update(E=E, folders=folders, block_folder=block_folder, unit_of=unit_of)
    return _TREE


_BLOCK_LOC_CACHE = {}


def block_location(E, pos):
    """(software unit, [cartelle dalla radice]) del blocco a cui appartiene il documento in pos; (None, [])"""
    try:
        bid = POS_BLOCK_ID.get(pos)
        if bid is None:
            ids = [i for i in doc_parent_ids(E, pos) if block_name_by_id(E, i)]
            if not ids:
                return None, []
            bid = ids[-1]
        if bid in _BLOCK_LOC_CACHE:
            return _BLOCK_LOC_CACHE[bid]
        t = project_tree(E)
        path, f, seen = [], t['block_folder'].get(bid), set()
        while f in t['folders'] and f not in seen:
            seen.add(f)
            path.append(t['folders'][f][0])
            f = t['folders'][f][1]
        res = (t['unit_of'].get(bid), list(reversed(path)))
        _BLOCK_LOC_CACHE[bid] = res
        return res
    except Exception:
        return None, []


def block_location_near(E, owner, pos):
    """come block_location, ma se il documento non ha l'intestazione leggibile usa la rete piu' vicina dello stesso blocco"""
    u, cart = block_location(E, pos)
    if u or cart:
        return u, cart
    try:
        best = min((c_['pos'] for c_ in CALLS_ALL if c_.get('owner') == owner and c_.get('pos') is not None
                    and c_['pos'] in POS_BLOCK_ID), key=lambda q: abs(q - pos), default=None)
        if best is not None:
            return block_location(E, best)
    except Exception:
        pass
    return None, []


_BLOCK_CONT_CACHE = {}
_OBJ_HDR_RE = re.compile(rb'\xff.{32}.{2,4}.\x10.\x00(....)\x00{4}', re.S)


def block_cont(E, pos):
    """software (CPU) che contiene il blocco a cui appartiene il documento in pos; None se non ricavabile.
    Lo stesso blocco (stesso nome) puo' esistere in piu' CPU con codice diverso (Allarmi_BOOL in Ga1900)."""
    try:
        bid = POS_BLOCK_ID.get(pos)
        if bid is None:
            ids = [i for i in doc_parent_ids(E, pos) if block_name_by_id(E, i)]
            if not ids:
                return None
            bid = ids[-1]
        if bid in _BLOCK_CONT_CACHE:
            return _BLOCK_CONT_CACHE[bid]
        res = None
        m = re.search(rb'\xff.{32}.{2,4}.\x10.\x00' + re.escape(U32.pack(bid)) + rb'\x00{4}', E, re.S)
        if m:
            nx = _OBJ_HDR_RE.search(E, m.end())
            end = min(nx.start() if nx else m.end() + 20000, m.start() + 20000)
            res = next((x[2] for x in refs_in(E, m.start(), end) if x[0] == 3 and x[1] == 0x1c), None)
        _BLOCK_CONT_CACHE[bid] = res
        return res
    except Exception:
        return None


def doc_owner(E, pos, heads):
    """Blocco a cui appartiene il documento (rete KOP o sorgente SCL) che inizia in pos.
    1) l'intestazione del documento cita l'ID proprio del blocco; 2) riserva: mappa rete -> blocco."""
    hdr = E[max(0, pos - 900):pos]
    if not os.environ.get('ZNOSELF'):
        # 0) ID proprio del documento (intestazione oggetto ff + 32 byte + .. <id>): i documenti di un blocco hanno
        #    ID subito successivi a quello del blocco (es. Raddr_Powerell_PN_Pulse 0xebc10 -> rete 0xebc14).
        #    Il riferimento 4a 20 puo' invece citare il blocco precedente nel file (SLB2500, V20).
        ms = list(OWN_ANY_RE.finditer(hdr))
        if ms:
            sid = U32.unpack(ms[-1].group(1))[0]
            for k in range(1, 9):
                if sid - k in BLOCK_OWN:
                    POS_BLOCK_ID[pos] = sid - k
                    return BLOCK_OWN[sid - k]
    ids = [U32.unpack(x)[0] for x in re.findall(rb'\x10\x22\x00(....)\x00{4}', hdr, re.S)]
    for i in reversed(ids):
        if i in BLOCK_OWN:
            POS_BLOCK_ID[pos] = i
            return BLOCK_OWN[i]
    for i in reversed(ids):
        nm = block_name_by_id(E, i)
        if nm:
            BLOCK_OWN[i] = nm
            POS_BLOCK_ID[pos] = i
            return nm
    # riferimento al blocco proprietario (4a 20 .. 01 10 22 00 <id>) senza nome leggibile: proprietario ignoto
    own = re.findall(rb'\x4a\x20..\x01\x10\x22\x00(....)\x00{4}', hdr, re.S)
    if own:
        return 'blocco#%x' % U32.unpack(own[-1])[0]
    pars = doc_parent_ids(E, pos)
    pk = next((p for p in reversed(pars) if p in heads), None)
    if pk is not None:
        POS_BLOCK_ID[pos] = pk
    return heads[pk] if pk is not None else None


def doc_parent_ids(E, pos):
    hdr = E[max(0, pos - 700):pos]
    return [v for v in (U32.unpack(x)[0] for x in re.findall(rb'\x10\x22\x00(....)', hdr, re.S)) if v]


def operand_text(e, g=None):
    if e is None:
        return dict(kind='none', text='(non collegato)')
    k = e['kind']
    if k == 'LiteralConstant':
        return dict(kind='const', text=str(e.get('value')), value=e.get('value'), ctype=e.get('ctype'))
    if k in ('NamedValue', 'GlobalConstant', 'UserConstant') and e.get('value') is not None:
        # costante utente (es. CarManip_DisSal = 2001)
        try:
            if e.get('name'):
                COSTANTI[e['name']] = int(str(e['value']).strip("'"))
        except ValueError:
            pass
        return dict(kind='const', text=e.get('name') or str(e.get('value')), value=e.get('value'),
                    ctype=e.get('ctype'), constname=e.get('name'))
    if k == 'GlobalAccess':
        d_ = dict(kind='global', text='.'.join(e['path']))
        if g is not None and any(r_ for _, r_ in e.get('pathfull') or ()):
            # simbolo con gli indici costanti degli array (DBr_Impianto.FL1.Stazione.St[3])
            parts_ = []
            ivs_ = e.get('idxvals') or [None] * len(e['pathfull'])
            for (n_, r_), v_ in zip(e['pathfull'], ivs_):
                parts_.append(n_ + ('[%s]' % v_ if v_ is not None else ''))
            d_['sym'] = '.'.join(parts_)
        return d_
    if k == 'InterfaceAccess':
        return dict(kind='local', text='.'.join(e['path']))
    if k == 'MultInstAccess':
        return dict(kind='multiinst', text='.'.join(e['path']) or e['name'])
    return dict(kind=k, text=e.get('name') or '')


WIN = 6


def _view(groups, gi, w=WIN):
    """vista fusa dei gruppi vicini a gi (i piu' vicini hanno priorita')"""
    v = {}
    order = sorted(range(max(0, gi - w), min(len(groups), gi + w + 1)), key=lambda j: (abs(j - gi), j))
    for j in reversed(order):
        v.update(groups[j])
    v.update(groups[gi])
    return v


def find_group(groups, pairs):
    """pairs = [(rid, uid)] -> lista di (vista, nid) coerenti. I depositi possono essere spezzati
    (documenti riscritti): ogni coppia puo' stare in un gruppo vicino a quello ancora."""
    res = []
    del FIND_GI[:]
    if not pairs:
        return res
    r0, u0 = pairs[0]
    for gi, g in enumerate(groups):
        e = g.get(r0)
        if e is None:
            continue
        for nid in {c[0] for c in e['cs'] if c[1] == u0}:
            ok = True
            exact = {r0: e}
            own = 1
            for rid, uid in pairs[1:]:
                found = False
                for j in sorted(range(max(0, gi - WIN), min(len(groups), gi + WIN + 1)), key=lambda j: abs(j - gi)):
                    e2 = groups[j].get(rid)
                    if e2 is not None and any(c[0] == nid and c[1] == uid for c in e2['cs']):
                        found = True
                        exact[rid] = e2
                        if j == gi:
                            own += 1
                        break
                if not found:
                    ok = False
                    break
            if ok:
                # le voci che citano proprio questa rete (NID, UID) valgono piu' di quelle dei gruppi vicini
                # con lo stesso RID (es. Comipont, zona Lavoro: RID 36/43 presi dal blocco F M_SEND)
                v_ = _view(groups, gi)
                v_.update(exact)
                res.append((own, gi, v_, nid))
    # piu' gruppi compatibili (stessa rete copiata in blocchi diversi con gli stessi RID/UId): prima quello che
    # trova tutte le voci nel proprio gruppo (le altre arrivano da gruppi vicini = voci di un altro blocco)
    if not os.environ.get('ZNOOWN'):
        res.sort(key=lambda t: -t[0])
    FIND_GI[:] = [t[1] for t in res]
    FIND_FULL[0] = sum(1 for t in res if t[0] == len(pairs))
    return [(t[2], t[3]) for t in res]


FIND_GI = []
FIND_FULL = [0]      # quanti candidati trovano tutte le voci nel proprio gruppo


_ORD_ROW = re.compile(rb'\x4d\x20\x02\x00\x16\x10\x22\x00(....)\x00\x00\x00\x00', re.S)
_ORD_REF = re.compile(rb'\x16\x10\x22\x00(....)', re.S)


def net_order(E):
    """{posizione file della rete: posizione efficace}. Le reti di un blocco sono memorizzate in ordine di creazione,
    non di visualizzazione (un segmento spostato resta dov'e'). L'ordine reale e' un elenco di riferimenti
    (`4d 20 02 00 16 10 22 00 <ref> 00 00 00 00`, passo 16 byte) e ogni rete cita il proprio riferimento prima del
    suo XML. Le posizioni del gruppo vengono riassegnate in ordine di visualizzazione: i confronti per posizione
    (assegnazione prima del richiamo) restano validi."""
    if os.environ.get('ZNOORD'):
        return {}
    runs, run_of = [], {}
    cur, last = [], None
    for m in _ORD_ROW.finditer(E):
        if last is not None and m.start() == last + 16 and cur:
            cur.append(m.group(1))
        else:
            if len(cur) >= 2:
                runs.append(cur)
            cur = [m.group(1)]
        last = m.start()
    if len(cur) >= 2:
        runs.append(cur)
    for ri, r in enumerate(runs):
        for ix, ref in enumerate(r):
            run_of.setdefault(ref, (ri, ix))
    if not run_of:
        return {}
    spans = sorted([(m.start(), m.end()) for m in FLG_RE.finditer(E)] + [(m.start(), m.end()) for m in SCL_RE.finditer(E)])
    groups = {}
    prev_end = 0
    for a, b in spans:
        gap = E[max(prev_end, a - 1500):a]
        refs = [r for r in (m.group(1) for m in _ORD_REF.finditer(gap)) if r in run_of]
        if refs:
            ri, ix = run_of[refs[-1]]
            groups.setdefault(ri, []).append((a, ix))
        prev_end = b
    out = {}
    for ri, lst in groups.items():
        idxs = [ix for _, ix in lst]
        if len(set(idxs)) != len(idxs):
            continue                       # riferimenti non univoci: ordine non affidabile, resta quello del file
        seq = [a for a, _ in sorted(lst, key=lambda t: t[1])]      # posizioni nell'ordine di visualizzazione
        # reti che mantengono la posizione: sottosequenza crescente piu' lunga; le altre sono state spostate e
        # prendono una posizione subito dopo la rete che le precede nell'ordine di visualizzazione
        n = len(seq)
        best, prv = [1] * n, [-1] * n
        for i in range(n):
            for j in range(i):
                if seq[j] < seq[i] and best[j] + 1 > best[i]:
                    best[i], prv[i] = best[j] + 1, j
        i = max(range(n), key=lambda k: best[k])
        keep = set()
        while i >= 0:
            keep.add(i)
            i = prv[i]
        eff, last, extra = {}, None, 0
        for i, a in enumerate(seq):
            if i in keep:
                eff[a], last, extra = a, a, 0
            else:
                extra += 1
                if last is None:
                    nxt = next((seq[k] for k in range(i, n) if k in keep), a)
                    eff[a] = nxt - 1000 + extra
                else:
                    eff[a] = last + extra
                    if eff[a] >= next((seq[k] for k in range(i, n) if k in keep), 10 ** 12):
                        eff[a] = a
        for a, e in eff.items():
            if e != a:
                out[a] = e
    return out


def parse_flgnets(E, groups, heads):
    """calls: lista di dict(owner, callee, inst, args{pin: operando})"""
    calls, items, alts_, full_ = [], [], [], []
    ordn = net_order(E)
    for m in FLG_RE.finditer(E):
        x = _noxmlns(m.group(0))
        try:
            root = ET.fromstring(x)
        except ET.ParseError:
            continue
        pos = m.start()
        owner = doc_owner(E, pos, heads)
        pos = ordn.get(pos, pos)
        parts = root.find('Parts')
        wires = root.find('Wires')
        if parts is None:
            continue
        pairs, byuid = [], {}
        for p in parts:
            tag = p.tag.split('}')[-1]
            uid = int(p.get('UId'))
            rid = p.get('RefId')
            byuid[uid] = (tag, rid, p)
            if rid is not None and tag in ('ORef', 'CRef', 'LRef'):
                pass
            if rid is not None and tag == 'ORef':
                pairs.append((int(rid), uid))
            if rid is not None and tag == 'LRef' and not os.environ.get('ZNOLREF'):
                pairs.append((int(rid), uid))       # istruzione (TON, GetSymbolName...): voce esatta della rete
            for ch in p:
                ct = ch.tag.split('}')[-1]
                if ct in ('CodeBlock', 'Instance') and ch.get('RefId') is not None:
                    pairs.append((int(ch.get('RefId')), int(ch.get('UId'))))
                    byuid[int(ch.get('UId'))] = (ct, ch.get('RefId'), ch)
        cand = find_group(groups, pairs)
        if not cand:
            continue
        k0 = 0
        g, nid = cand[k0]
        items.append((pos, owner, FIND_GI[k0] if FIND_GI else None, parts, wires, byuid, g, nid))
        alts_.append(list(zip(list(FIND_GI), cand)))
        full_.append(FIND_FULL[0])
    # tabella ambigua (piu' gruppi compatibili): si sceglie quella delle reti vicine non ambigue
    for k_ in range(len(items)):
        if len(alts_[k_]) < 2 or (full_[k_] == 1 and not os.environ.get('ZNOFULL')):
            continue        # una sola tabella ha tutte le voci: e' quella giusta
        gis = [gi for gi, _ in alts_[k_]]
        near = None
        for d_ in range(1, 40):
            for j in (k_ - d_, k_ + d_):
                if 0 <= j < len(items) and len(alts_[j]) == 1 and alts_[j][0][0] in gis:
                    near = alts_[j][0][0]
                    break
            if near is not None:
                break
        if near is not None and near != items[k_][2]:
            gi_, (g_, nid_) = next(x for x in alts_[k_] if x[0] == near)
            it = items[k_]
            items[k_] = (it[0], it[1], gi_, it[3], it[4], it[5], g_, nid_)
    # reti senza proprietario riconoscibile dall'intestazione (documenti spezzati): il blocco delle altre reti
    # che usano la stessa tabella di identificatori
    og = {}
    for it in items:
        if it[1] and not str(it[1]).startswith('blocco#') and it[2] is not None:
            og.setdefault(it[2], {})
            og[it[2]][it[1]] = og[it[2]].get(it[1], 0) + 1
    for k_, it in enumerate(items):
        # proprietario isolato in una tabella usata quasi solo da un altro blocco (prima rete di un blocco
        # attribuita al blocco precedente): vale il blocco dominante
        if it[1] and it[2] in og and og[it[2]].get(it[1], 0) == 1 and len(og[it[2]]) > 1:
            dom = max(og[it[2]], key=lambda o_: og[it[2]][o_])
            if dom != it[1] and og[it[2]][dom] >= 5:
                items[k_] = (it[0], dom,) + it[2:]
                continue
            # soglia ridotta: la rete precede subito la prima rete del blocco dominante nella stessa tabella
            nx_ = items[k_ + 1] if k_ + 1 < len(items) else None
            if (dom != it[1] and og[it[2]][dom] >= 2 and nx_ is not None and nx_[1] == dom and nx_[2] == it[2]
                    and not os.environ.get('ZNOOWN2')):
                items[k_] = (it[0], dom,) + it[2:]
                continue
        if it[1] is not None and str(it[1]).startswith('blocco#') and it[2] in og and len(og[it[2]]) == 1:
            # blocco senza nome leggibile che usa la tabella di un blocco con nome: e' quello
            items[k_] = (it[0], next(iter(og[it[2]])),) + it[2:]
            continue
        if it[1] is None and it[2] in og:
            if len(og[it[2]]) == 1:
                items[k_] = (it[0], next(iter(og[it[2]])),) + it[2:]
                continue
            # piu' blocchi nella stessa tabella: quello delle reti adiacenti (prima e dopo) se coincidono
            prv = next((x[1] for x in reversed(items[:k_]) if x[2] == it[2] and x[1]), None)
            nxt = next((x[1] for x in items[k_ + 1:] if x[2] == it[2] and x[1]), None)
            if prv and (nxt is None or nxt == prv):
                items[k_] = (it[0], prv,) + it[2:]
    def _build(pos, owner, parts, wires, byuid, g, nid, out):
        # pin -> operando
        con = {}
        logic_in = {}
        if wires is not None:
            for w in wires:
                ocon = [int(c.get('UId')) for c in w if c.tag.endswith('OCon')]
                pcon = [(int(c.get('UId')), c.get('PinName')) for c in w if c.tag.endswith('PCon')]
                for ou in ocon:
                    for (pu, pin) in pcon:
                        con.setdefault(pu, {})[pin] = ou
                # ingresso alimentato da una logica (contatti, comparatori, uscita di un altro blocco): e' collegato
                ch_ = list(w)
                if ch_ and ch_[0].tag == 'PCon':
                    for k_ in ch_[1:]:
                        if k_.tag == 'PCon' and k_.get('PinName') not in ('en', 'eno'):
                            logic_in.setdefault(int(k_.get('UId')), set()).add(k_.get('PinName'))
        for p in parts:
            tag = p.tag.split('}')[-1]
            if tag == 'Part' and p.get('Gate') in ('Move', 'S_Move'):
                # MOVE: in -> out/out1..outN (assegnazione di una variabile, es. Temp usata come SD_n)
                uid = int(p.get('UId'))
                args = {}
                for pin, ou in con.get(uid, {}).items():
                    t = byuid.get(ou)
                    if t is not None and t[0] == 'ORef':
                        args[pin] = operand_text(g.get(int(t[1])) if t[1] is not None else None)
                src = args.get('in')
                for pin, op in args.items():
                    if pin != 'in' and src is not None:
                        out.append(dict(owner=owner, lang='KOP', callee='MOVE', inst_kind=None, inst=None,
                                          args={'in': src, 'out': op}, nid=nid, pos=pos))
                continue
            if tag not in ('CRef', 'LRef', 'Call'):
                continue
            uid = int(p.get('UId'))
            code = p.find('CodeBlock')
            inst = p.find('Instance')
            callee = None
            if code is not None and code.get('RefId') is not None:
                callee = g.get(int(code.get('RefId')))
            elif tag == 'LRef' and p.get('RefId') is not None:
                callee = g.get(int(p.get('RefId')))
            instent = g.get(int(inst.get('RefId'))) if inst is not None and inst.get('RefId') else None
            args = {}
            for pin, ou in con.get(uid, {}).items():
                t = byuid.get(ou)
                if t is None or t[0] != 'ORef':
                    continue
                ent = g.get(int(t[1])) if t[1] is not None else None
                args[pin] = operand_text(ent, g)
            for (o_, p_, u_, pin_), v_ in KOP_CONST_PINS.items():
                if o_ == owner and p_ == pos and u_ == uid and pin_ not in args:
                    args[pin_] = dict(kind='const', text='FALSE', value='FALSE', lit='FALSE', constpin=True)
            for pin_ in logic_in.get(uid, ()):
                if pin_ not in args and not os.environ.get('ZNOLOGICIN'):
                    args[pin_] = dict(kind='logic', text='(logica)')
            CALL_POS[id(args)] = (pos, 10 ** 6)     # posizione della chiamata (fine della rete)
            CALL_NET[id(args)] = pos
            out.append(dict(owner=owner, lang='KOP', callee=callee['name'] if callee else None,
                              inst_kind=instent['kind'] if instent else None,
                              inst=(instent['name'] if instent and instent['kind'] != 'MultInstAccess'
                                    else ((instent['name'] if '[' in (instent['name'] or '') else instent['path'][0]) if instent else None)),
                              args=args, pos=pos))

    for (pos, owner, gi_, parts, wires, byuid, g, nid) in items:
        if owner:
            NETWORKS.setdefault(owner, set()).add(pos)
        try:
            kop_compile(owner, pos, parts, wires, g)
        except Exception as ex_:          # una rete non interpretabile non deve fermare l'estrazione
            pass
        try:
            _rifsym_wiring(owner, parts, wires, g)
        except Exception:
            pass
        _build(pos, owner, parts, wires, byuid, g, nid, calls)
    # reti Program_Alarm con piu' tabelle di identificatori compatibili: il nome dell'istanza dipende dalla tabella
    # scelta (copie del blocco con allarmi diversi); si registrano anche le letture alternative
    ALT_NETS.clear()
    for k_, it in enumerate(items):
        if len(alts_[k_]) < 2:
            continue
        (pos, owner, gi_, parts, wires, byuid, g, nid) = it
        mine = [c for c in calls if c.get('pos') == pos and c['callee'] == 'Program_Alarm']
        if not mine:
            continue
        poss = set()
        alt_calls = []
        for gi2, (g2, nid2) in alts_[k_]:
            if gi2 == gi_:
                continue
            sv_stmts = len(BLOCK_STMTS.get(owner, []))
            sv_ident = dict(BLOCK_IDENT.get(owner, {}))
            sv_sites, sv_kcp = dict(ALARM_SITES), dict(KOP_CONST_PINS)
            try:
                kop_compile(owner, pos, parts, wires, g2)
            except Exception:
                pass
            if owner in BLOCK_STMTS:
                del BLOCK_STMTS[owner][sv_stmts:]
            BLOCK_IDENT[owner] = sv_ident
            for k2_ in list(ALARM_SITES):
                if k2_ in sv_sites:
                    ALARM_SITES[k2_] = sv_sites[k2_]        # il nome gia' letto non cambia
            KOP_CONST_PINS.clear()
            KOP_CONST_PINS.update(sv_kcp)
            tmp = []
            _build(pos, owner, parts, wires, byuid, g2, nid2, tmp)
            for c in tmp:
                if c['callee'] == 'Program_Alarm' and c['inst'] and c['inst'] not in {m_['inst'] for m_ in mine}:
                    c['alt'] = True
                    alt_calls.append(c)
                    poss.add(c['inst'])
        for c in mine:
            poss.add(c['inst'])
        fs = frozenset(poss)
        for c in mine + alt_calls:
            c['poss'] = fs
        ALT_NETS.extend(alt_calls)
    return calls


ALT_NETS = []     # letture alternative delle reti Program_Alarm (tabella di identificatori ambigua)


LOGIC_PINS = []      # (blocco, istanza, tipo chiamato, ingresso, blocco simbolo o None): ingresso collegato a logica
GSN_INPUTS = {}      # tipo di blocco -> ingressi letti con GetSymbolName (per il riferimento allo schema)
RIFSYM_SYMS = {}     # (blocco, istanza, ingresso) -> simboli collegati al Sym dei RifSym/SumRifSym che portano il segnale


def build_gsn_inputs():
    GSN_INPUTS.clear()

    def walk(a, acc, depth=0):
        if not isinstance(a, tuple) or depth > 60:
            return
        if a and a[0] == 'sym' and isinstance(a[1], dict) and a[1].get('kind') == 'local':
            acc.add(_norm_name(a[1]['text']).split('.')[0])
        for x in a:         # (anche a[0]: l'elenco dei parametri di una funzione e' una tupla di coppie)
            if isinstance(x, tuple):
                walk(x, acc, depth + 1)
    for blk, sts in BLOCK_STMTS.items():
        acc = set()
        for s_ in sts:
            walk(s_['expr'], acc)
        ins = {k for k, v in BLOCK_IDENT.get(blk, {}).items() if v[1] in ('I', None)}
        acc = {a for a in acc if a in ins or not ins}
        if acc:
            GSN_INPUTS[blk] = acc


RIFSYM_LINKS = []    # (blocco, istanza, k, nome blocco simbolo, Ret_Val) : il segnale del blocco simbolo arriva a XPos<k>


def _rifsym_wiring(owner, parts, wires, g):
    """In una rete KOP: per ogni ingresso XPos<k> di una chiamata, risale il filo (NOT, contatti) fino all'ENO di un
    RifSym/SumRifSym e registra dove quel blocco scrive il nome (Ret_Val)."""
    if wires is None:
        return
    info, src = {}, {}
    for p in parts:
        if p.get('UId') is None:
            continue
        nm = None
        if p.tag in ('CRef', 'Call'):
            cb = p.find('CodeBlock')
            e = g.get(int(cb.get('RefId'))) if cb is not None and cb.get('RefId') else None
            nm = e['name'] if e else None
        inst = p.find('Instance')
        ie = g.get(int(inst.get('RefId'))) if inst is not None and inst.get('RefId') else None
        info[int(p.get('UId'))] = (p.tag, p.get('Gate'), nm, ie)
    outs, ocon_in = {}, {}
    for w in wires:
        ch = list(w)
        if not ch:
            continue
        s0 = ch[0]
        for k in ch[1:]:
            if k.tag == 'PCon' and s0.tag == 'OCon':
                ocon_in[(int(k.get('UId')), k.get('PinName'))] = int(s0.get('UId'))
            if k.tag == 'PCon' and s0.tag == 'PCon':
                src[(int(k.get('UId')), k.get('PinName'))] = (int(s0.get('UId')), s0.get('PinName'))
            if k.tag == 'OCon' and s0.tag == 'PCon':
                outs[(int(s0.get('UId')), s0.get('PinName'))] = int(k.get('UId'))
    # ingressi delle chiamate collegati a una logica (filo da un altro elemento della rete)
    for (uid, pin), (su, sp) in list(src.items()):
        t = info.get(uid)
        if not t or not t[3] or not t[2] or pin in ('en',):
            continue
        def trace(cur, cpin, depth=0):
            # risale NOT/contatti; per un O tutti i rami devono partire da un blocco simbolo
            if depth > 12:
                return None
            ti = info.get(cur)
            if ti is None:
                return None
            if ti[2] and ti[2].split('.')[-1] in ('RifSym', 'SumRifSym') and cpin == 'eno':
                return ti[2].split('.')[-1]
            if ti[1] in ('Not', 'Contact') and (cur, 'in') in src:
                return trace(*src[(cur, 'in')], depth=depth + 1)
            if ti[1] == 'O':
                ins = [v for (u_, p_), v in src.items() if u_ == cur and (p_ or '').startswith('in')]
                res = [trace(*v, depth=depth + 1) for v in ins]
                return res[0] if ins and all(res) else None
            return None
        via = trace(su, sp)
        ie = t[3]
        iname = ie['name'] if ie['kind'] != 'MultInstAccess' else (ie.get('path') or [ie['name']])[0]
        LOGIC_PINS.append((owner, iname or '.'.join(ie.get('path') or []), t[2], pin, via))
        if via:
            # simboli collegati ai Sym dei blocchi simbolo da cui arriva il segnale
            syms, stack, seen = [], [(su, sp)], set()
            while stack and len(seen) < 40:
                cu, cp = stack.pop()
                if (cu, cp) in seen:
                    continue
                seen.add((cu, cp))
                ti = info.get(cu)
                if ti is None:
                    continue
                if ti[2] and ti[2].split('.')[-1] in ('RifSym', 'SumRifSym'):
                    for (u_, p_), ou in ocon_in.items():
                        if u_ == cu and (p_ or '').lower().startswith('sym'):
                            for p in parts:
                                if p.get('UId') == str(ou) and p.get('RefId'):
                                    syms.append(operand_text(g.get(int(p.get('RefId'))))['text'])
                    continue
                for (u_, p_), v in src.items():
                    if u_ == cu and (p_ == 'in' or (p_ or '').startswith('in')):
                        stack.append(v)
            RIFSYM_SYMS[(owner, iname or '.'.join(ie.get('path') or []), pin)] = syms
    for (uid, pin), (su, sp) in list(src.items()):
        t = info.get(uid)
        m = re.fullmatch(r'XPos(\d)', pin or '')
        if not t or not m or not t[3]:
            continue
        cur, cpin, steps = su, sp, 0
        while steps < 10:
            steps += 1
            ti = info.get(cur)
            if ti is None:
                break
            if ti[2] and ti[2].split('.')[-1] in ('RifSym', 'SumRifSym') and cpin == 'eno':
                ou = outs.get((cur, 'Ret_Val'))
                op = info.get(ou)
                rv = None
                if ou is not None:
                    for p in parts:
                        if p.get('UId') == str(ou) and p.get('RefId'):
                            rv = operand_text(g.get(int(p.get('RefId'))))['text']
                ie = t[3]
                iname = ie['name'] if ie['kind'] != 'MultInstAccess' else (ie.get('path') or [ie['name']])[0]
                RIFSYM_LINKS.append((owner, iname or '.'.join(ie.get('path') or []), int(m.group(1)),
                                     ti[2].split('.')[-1], rv))
                break
            if ti[1] in ('Not', 'Contact') and (cur, 'in') in src:
                cur, cpin = src[(cur, 'in')]
                continue
            break


def _scl_expr(el):
    toks = []
    for n in el.iter():
        t = n.tag
        if t == 'SymVa':
            toks.append(n.get('ODN') or '')
        elif t == 'Dot':
            toks.append('.')
        elif t == 'Const':
            toks.append(n.get('TE') or '')
    return ''.join(toks)


# --------------------------------------------------------------------------- assegnazioni SCL e valutazione
SCL_ASSIGNS = {}        # (blocco, destinazione) -> [dict(rhs=Element, cond=bool)]
GETINST = set()         # blocchi che usano GetInstanceName/GetSymbolName
DB_DBNAMES = set()      # nomi dei DB del progetto
SCL_ASSIGNS_BY_TARGET = {}
CONTROL_SI = ('If', 'Case', 'For', 'While', 'Rep', 'Elsif', 'Else')
CONTROL_SI_LOW = tuple(k.lower() for k in CONTROL_SI)     # nei .zap17 i nomi sono maiuscoli (IF, IFE, IFEI, STFOR...)


def collect_scl_assigns(rs, owner):
    """Assegnazioni `dest := espressione;` (Statement SI="STAss") di un sorgente SCL.
    cond=True se l'assegnazione sta dentro IF/CASE/FOR/WHILE/REPEAT."""
    parent = {c: p for p in rs.iter() for c in p}
    for st in rs.iter('Statement'):
        if st.get('SI') != 'STAss':
            continue
        exprs = [c for c in st if c.tag == 'Expression']
        if len(exprs) < 2:
            continue
        target = _scl_expr(exprs[0]).replace('"', '').replace('#', '')
        cond, a = False, parent.get(st)
        while a is not None:
            if a.tag == 'Statement' and any(k in (a.get('SI') or '').lower() for k in CONTROL_SI_LOW):
                cond = True
                break
            if a.tag in ('IfSt', 'CaseSt', 'ForSt', 'WhileSt', 'RepSt', 'Then', 'Else', 'Elsif'):
                cond = True
                break
            a = parent.get(a)
        rec = dict(rhs=exprs[1], cond=cond, owner=owner, target=target)
        SCL_ASSIGNS.setdefault((owner, target), []).append(rec)
        SCL_ASSIGNS_BY_TARGET.setdefault(target, []).append(rec)


SCL_OPS = {'OpPl': '+', 'OpMi': '-', 'OpMu': '*', 'OpDi': '/', 'OpMod': 'MOD'}


def scl_const(te):
    te = (te or '').strip()
    m = re.fullmatch(r'(?:[A-Za-z_]+#)?(16|8|2)#([0-9A-Fa-f_]+)', te)
    if m:
        return int(m.group(2).replace('_', ''), int(m.group(1)))
    te = re.sub(r'^[A-Za-z_]+#', '', te).replace('_', '')
    try:
        return int(te)
    except ValueError:
        try:
            return float(te)
        except ValueError:
            return te.strip("'") if te.startswith("'") else None


def scl_eval(el, lookup, depth=0):
    """Valuta un'espressione SCL (albero XML) con aritmetica intera/reale e conversioni *_TO_*.
    lookup(nome) -> valore o None. Ritorna None se non valutabile."""
    if el is None or depth > 40:
        return None
    if el.get('SI') in ('ExprDot', 'ExprInd') or any(c.tag in ('Dot', 'BoxO') for c in el
                                                      if c.tag != 'SymVa') and el.find('Dot') is not None and el.find('Expression') is not None:
        pth = scl_ref_path(el, lookup)
        if pth:
            return lookup(pth)
    items, ch, i = [], list(el), 0
    while i < len(ch):
        c, t = ch[i], ch[i].tag
        if t == 'Expression':
            items.append(scl_eval(c, lookup, depth + 1))
        elif t == 'SymVa':
            parts, j = [c.get('ODN') or ''], i + 1
            while j + 1 < len(ch) and ch[j].tag == 'Dot' and ch[j + 1].tag == 'SymVa':
                parts.append(ch[j + 1].get('ODN') or '')
                j += 2
            items.append(lookup('.'.join(p.replace('#', '').replace('"', '') for p in parts)))
            i = j
            continue
        elif t == 'Const':
            items.append(scl_const(c.get('TE')))
        elif t == 'FctCa':
            sub = c.find('Sub')
            nm = (sub.get('ODN') or '') if sub is not None else ''
            ex = c.find('.//Param/Expression')
            v = scl_eval(ex, lookup, depth + 1) if ex is not None else None
            if re.fullmatch(r'[A-Z]+_TO_[A-Z]+', nm) and isinstance(v, (int, float)):
                v = int(v) if re.search(r'_TO_(U?S?D?L?INT|BYTE|WORD|DWORD)$', nm) else v
            elif nm.upper() in ('TRUNC', 'ROUND') and isinstance(v, (int, float)):
                v = int(v) if nm.upper() == 'TRUNC' else int(round(v))
            elif not re.fullmatch(r'[A-Z]+_TO_[A-Z]+', nm):
                v = None
            items.append(v)
        elif t in SCL_OPS:
            items.append(SCL_OPS[t])
        i += 1
    if not items:
        return None
    v = items[0]
    k = 1
    while k + 1 < len(items):
        op, r = items[k], items[k + 1]
        if not isinstance(v, (int, float)) or not isinstance(r, (int, float)):
            return None
        if op == '+':
            v = v + r
        elif op == '-':
            v = v - r
        elif op == '*':
            v = v * r
        elif op == '/':
            if r == 0:
                return None
            v = v // r if isinstance(v, int) and isinstance(r, int) else v / r
        elif op == 'MOD':
            v = v % r if r else None
        else:
            return None
        k += 2
    if len(items) % 2 == 0:
        return None
    return v


# DB di stato dell'impianto (scritti dal programma): il valore iniziale non e' un dato, resta runtime.
# Dati macchina (DBM, DBM_Campo, cDBM...) e costanti restano valori iniziali.
DB_RUNTIME = ('DB_Impianto', 'DBr_Impianto')


def is_runtime_db(root):
    root = (root or '').split('[')[0]
    return root in DB_RUNTIME


def parse_scl(E, groups, heads):
    calls = []
    ordn = net_order(E)
    for m in SCL_RE.finditer(E):
        x = _noxmlns(m.group(0))
        try:
            root = ET.fromstring(x)
        except ET.ParseError:
            continue
        pos = m.start()
        owner = doc_owner(E, pos, heads)
        pos = ordn.get(pos, pos)
        if owner:
            NETWORKS.setdefault(owner, set()).add(pos)
        syms = {}
        for s in (root.find('Symbols') if root.find('Symbols') is not None else []):
            syms[s.get('SymID')] = s
        # gruppo: RefId delle istanze/blocchi
        okkinds = dict(FBBlock=('FBBlock', 'FCBlock'), BlockInterface=('BlockInterfaceInfo',),
                       Instance=('MultInstAccess', 'AufDBBlock'), DBBlock=('DepDBBlock', 'AufDBBlock'),
                       GlobalStructuredTag=('GlobalAccess',))
        need = [(int(s.get('RefId')), s.tag) for s in syms.values() if s.get('RefId')]
        if not need:
            continue

        def score(g):
            return sum(1 for r, t in need if r in g and (t not in okkinds or g[r]['kind'] in okkinds[t]))
        best = max(range(len(groups)), key=lambda gi: score(groups[gi])) if groups else None
        if best is None:
            continue
        g = _view(groups, best)
        if score(g) < 0.9 * len(need):
            # il gruppo con piu' riferimenti propri puo' non essere quello giusto: la vista fusa dei gruppi vicini
            # (come in uso) di un altro gruppo puo' contenerli tutti (es. PA_V_Rotobarili in Ga1900)
            for gi_ in sorted(range(len(groups)), key=lambda gi: -score(groups[gi]))[:80]:
                g_ = _view(groups, gi_)
                if score(g_) > score(g):
                    best, g = gi_, g_
                    if score(g) >= len(need):
                        break
        # funzioni (FC) con valore di ritorno: le tabelle di identificatori possono essere incomplete, ma le
        # assegnazioni del valore di ritorno e le condizioni usano i nomi nel codice
        if score(g) < (0.5 if owner in FC_NAMES else 0.9) * len(need):
            continue
        rs = root.find('RootStatements')
        if rs is not None and FC_NAMES:
            # una funzione assegna il valore di ritorno al proprio nome: il sorgente e' suo
            for st in rs.iter('Statement'):
                if st.get('SI') == 'STAss':
                    ex = [c for c in st if c.tag == 'Expression']
                    if ex:
                        o_ = _scl_operand(ex[0])
                        t_ = _norm_name(o_['text']) if o_ else None
                        if t_ in FC_NAMES and t_ != owner:
                            owner = t_
                            break
        if owner and not str(owner).startswith('blocco#') and static_false(owner):
            # sezione (I/O/S/D) e tipo delle variabili locali del blocco SCL: servono per i valori iniziali (statiche
            # Bool = FALSE), per il primo ciclo e per le sovrapposizioni, come per i blocchi KOP
            for s_ in syms.values():
                if s_.tag in ('LocalTag', 'LocalStructuredTag') and s_.get('RefId'):
                    e_ = g.get(int(s_.get('RefId')))
                    if e_ and e_.get('kind') == 'InterfaceAccess' and e_.get('aol') and e_.get('path'):
                        nm_ = '.'.join(e_['path'])
                        if nm_ in ('LAppStr', 'LStrLen', 'LIndxIniNr', 'LIndxEndNr', 'FirstScan') or static_false(owner, nm_):
                            BLOCK_IDENT.setdefault(owner, {}).setdefault(nm_, (e_['aol'], e_.get('sect')))
        if rs is not None:
            collect_scl_assigns(rs, owner)
            try:
                scl_compile(rs, owner, pos)
            except Exception:
                pass
            # funzioni/istruzioni usate nelle espressioni (es. GetSymbolName, GetInstanceName)
            for fn in {(f.find('Sub').get('ODN') or '') for f in rs.iter('FctCa') if f.find('Sub') is not None}:
                calls.append(dict(owner=owner, lang='SCL', callee=fn, inst_kind=None, inst=None, args={}, pos=pos))
        parent_ = {c: pp for pp in rs.iter() for c in pp} if rs is not None else {}
        for ca in rs.iter('InstCa') if rs is not None else []:
            sub = ca.find('Sub')
            if sub is None:
                # istanza di un array con indice variabile in un ciclo FOR: #Carro[#I](NrCarro := #I)
                for c_ in _scl_indexed_calls(ca, syms, g, parent_):
                    c_.update(owner=owner, pos=pos)
                    calls.append(c_)
                continue
            isym = syms.get(sub.get('SyId'))
            ient = g.get(int(isym.get('RefId'))) if isym is not None and isym.get('RefId') else None
            callee = None
            if isym is not None and isym.get('TypeSymID'):
                ts = syms.get(isym.get('TypeSymID'))
                if ts is not None and ts.get('RefId'):
                    ce = g.get(int(ts.get('RefId')))
                    callee = ce['name'] if ce else None
            args = {}
            for p in ca.iter('Param'):
                sp = p.find('SymPa')
                if sp is None:
                    continue
                pin = sp.get('FormalName') or sp.get('ODN')
                ex = p.find('Expression')
                if ex is None:
                    continue
                txt = _scl_expr(ex)
                if ex.find('.//Const') is not None and ex.find('.//SymVa') is None:
                    kind = 'const'
                elif txt.startswith('#'):
                    kind, txt = 'local', txt[1:]
                else:
                    kind = 'global'
                args[pin] = dict(kind=kind, text=txt.replace('"', ''), value=txt if kind == 'const' else None)
            odn = (sub.get('ODN') or '').lstrip('#')
            calls.append(dict(owner=owner, lang='SCL', callee=callee,
                              inst_kind=ient['kind'] if ient else None,
                              inst=(ient['name'] if ient and ient['kind'] != 'MultInstAccess' else odn),
                              args=args, pos=pos))
            CALL_NET[id(args)] = pos
    return calls


def _scl_indexed_calls(ca, syms, g, parent_):
    """Chiamate di elementi di un array di multi-istanze dentro un ciclo FOR (SLB2500 Oggetti_Impianto:
    FOR #I := 1 TO "NumCarri" DO #Carro[#I](NrCarro := #I)): una chiamata per ogni elemento lo..hi,
    con i parametri uguali alla variabile del ciclo sostituiti dall'indice."""
    ex = next((c for c in ca if c.tag == 'Expression' and c.get('SI') == 'ExprInd'), None)
    if ex is None:
        return []
    arr = next((sv for sv in ex.iter('SymVa') if sv.get('SI') == 'VarArray'), None)
    sub = ex.find('Sub')
    idx_ex = [c for c in ex if c.tag == 'Expression'][1:2]
    if arr is None or sub is None or not idx_ex:
        return []
    iv = [sv.get('ODN') for sv in idx_ex[0].iter('SymVa')]
    if len(iv) != 1 or idx_ex[0].find('.//Const') is not None:
        return []
    var = iv[0]
    # ciclo FOR che definisce la variabile
    a = parent_.get(ca)
    lo = hi = None
    while a is not None:
        if a.tag == 'Statement' and a.get('SI') == 'STFOR':
            fold = a.find('Fold')
            exs = [c for c in fold if c.tag == 'Expression'] if fold is not None else []
            if len(exs) >= 3 and [sv.get('ODN') for sv in exs[0].iter('SymVa')] == [var]:
                def val_(e_):
                    c_ = e_.find('.//Const')
                    if c_ is not None and e_.find('.//SymVa') is None:
                        return scl_const(c_.get('TE'))
                    svs = list(e_.iter('SymVa'))
                    if len(svs) == 1:
                        sy = syms.get(svs[0].get('SyId'))
                        ent = g.get(int(sy.get('RefId'))) if sy is not None and sy.get('RefId') else None
                        if ent is not None and ent.get('value') is not None:
                            return scl_const(str(ent['value']))
                    return None
                lo, hi = val_(exs[1]), val_(exs[2])
            break
        a = parent_.get(a)
    if not isinstance(lo, int) or not isinstance(hi, int) or not 0 <= hi - lo < 1000:
        return []
    isym = syms.get(sub.get('SyId'))
    callee = None
    if isym is not None and isym.get('TypeSymID'):
        ts = syms.get(isym.get('TypeSymID'))
        ce = g.get(int(ts.get('RefId'))) if ts is not None and ts.get('RefId') else None
        callee = ce['name'] if ce else None
    if callee in (None, 'Program_Alarm'):
        return []
    base = (arr.get('ODN') or '').lstrip('#')
    out = []
    for n in range(lo, hi + 1):
        args = {}
        for p in ca.iter('Param'):
            sp = p.find('SymPa')
            pex = p.find('Expression')
            if sp is None or pex is None:
                continue
            pin = sp.get('FormalName') or sp.get('ODN')
            txt = _scl_expr(pex)
            if txt == var:
                args[pin] = dict(kind='const', text=str(n), value=str(n), lit=str(n))
            elif pex.find('.//Const') is not None and pex.find('.//SymVa') is None:
                args[pin] = dict(kind='const', text=txt, value=txt)
            elif txt.startswith('#'):
                args[pin] = dict(kind='local', text=txt[1:].replace('"', ''))
            else:
                args[pin] = dict(kind='global', text=txt.replace('"', ''))
        out.append(dict(lang='SCL', callee=callee, inst_kind='MultInstAccess', inst='%s[%d]' % (base, n),
                        args=args, loop=True))
    return out


def build_model(E):
    SCL_ASSIGNS.clear()
    SCL_ASSIGNS_BY_TARGET.clear()
    RIFSYM_LINKS[:] = []
    LOGIC_PINS[:] = []
    for t_ in (BLOCK_STMTS, BLOCK_IDENT, ALARM_SITES, SCL_CALL_SITES, FRAME_CACHE, _SAT, GLOBAL_FRAMES, _GW, CALL_POS):
        t_.clear()
    groups = parse_ident_docs(E)
    hl = block_heads(E)
    FC_NAMES.clear()
    FC_NAMES.update(h[1] for h in hl if h[2] and str(h[2]).startswith('FC'))
    # funzioni richiamate in SCL (Sub SI="FC"): l'intestazione del blocco non sempre e' leggibile (Software Unit)
    for m_ in re.finditer(rb'<Sub UId="\d+" SI="FC" SyId="\d+" ODN="([^"]*)"', E):
        n_ = m_.group(1).decode('utf-8', 'replace').replace('&quot;', '').replace('"', '').replace('#', '').strip()
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', n_):
            FC_NAMES.add(n_)
    BLOCK_OWN.clear()
    _BLOCK_NAME_CACHE.clear()
    BLOCK_OWN.update(block_own_ids(E, hl))
    heads = network_owner_map(E, hl)
    calls = parse_flgnets(E, groups, heads) + parse_scl(E, groups, heads)
    # copie di blocchi senza nome leggibile (blocco#id) con le stesse assegnazioni SCL di un blocco con nome
    sig = {}
    for (o, t), v in SCL_ASSIGNS.items():
        sig.setdefault(o, {})[t] = len(v)
    named = {o: frozenset(v.items()) for o, v in sig.items() if o and not str(o).startswith('blocco#')}
    alias = {}
    for o, v in sig.items():
        if o and str(o).startswith('blocco#'):
            fs = frozenset(v.items())
            cand = [n for n, f in named.items() if f == fs]
            if len(cand) == 1:
                alias[o] = cand[0]
    if alias:
        for c in calls:
            if c['owner'] in alias:
                c['owner'] = alias[c['owner']]
        for o in list(BLOCK_STMTS):
            if o in alias:
                recs = BLOCK_STMTS.pop(o)
                if not BLOCK_STMTS.get(alias[o]):
                    BLOCK_STMTS[alias[o]] = recs
        for (o, t) in list(SCL_ASSIGNS):
            if o in alias:
                recs = SCL_ASSIGNS.pop((o, t))
                SCL_ASSIGNS.setdefault((alias[o], t), [])
                if not SCL_ASSIGNS[(alias[o], t)]:
                    SCL_ASSIGNS[(alias[o], t)] = recs
    build_db_layout(groups)
    build_assigned_tails()
    build_gsn_inputs()
    return groups, heads, calls


# =========================================================================== interprete del flusso dati
# Ogni blocco diventa una lista ordinata di assegnazioni con la loro condizione di abilitazione, ricavate dalle
# reti KOP (flusso di potenza: contatti, comparatori, EN/ENO dei box) e dal codice SCL (IF/ELSIF/ELSE).
# I valori sono liste di alternative (condizione, valore). Le condizioni che dipendono dal processo
# (sensori, stati) restano atomi booleani: servono a capire quali combinazioni di valori sono possibili
# quando l'allarme scatta (es. Pos1 ON / Pos1 OFF / Pos2 ON / Pos2 OFF) e quali no.

BLOCK_STMTS = {}       # blocco -> [dict(key, target, expr, guard)]
BLOCK_IDENT = {}       # blocco -> {percorso locale: aol}  (offset di bit, per le sovrapposizioni AT)
ALARM_SITES = {}       # (pos documento, nome istanza Program_Alarm) -> dict(key, sig)
INF = (1 << 62, 0)
GLOBAL_KINDS = ('global', 'SimpleAccess', 'GlobalAccess')


BUDGET = [0]
MAX_ASSIGN = 40          # oltre: variabile considerata di runtime (troppi punti di scrittura)


class _Budget(Exception):
    pass


class Rt(object):
    """valore non determinabile staticamente (runtime); init=True: variabile mai assegnata (valore iniziale)"""
    __slots__ = ('label', 'init')

    def __init__(self, label, init=False):
        self.label = label
        self.init = init

    def __repr__(self):
        return '<rt %s>' % self.label

    def __eq__(self, o):
        return isinstance(o, Rt) and o.label == self.label and o.init == self.init

    def __hash__(self):
        return hash((self.label, self.init))


class Unset(int):
    """valore iniziale di un ingresso non collegato di tipo ignoto: 0 nei confronti, '' nei testi"""
    def __str__(self):
        return ''

    __repr__ = int.__repr__


class WeakStr(str):
    """stringa vuota di ripiego (valore iniziale): conta solo se non c'e' alternativa calcolata"""
    pass


class Ref(object):
    """riferimento (REF_TO / ?=) a una variabile vista da un frame"""
    __slots__ = ('frame', 'op')

    def __init__(self, frame, op):
        self.frame, self.op = frame, op

    def __eq__(self, o):
        return isinstance(o, Ref) and o.frame is self.frame and o.op.get('text') == self.op.get('text')

    def __hash__(self):
        return hash((id(self.frame), self.op.get('text')))


# ---- formule booleane: True/False, ('a', nome), ('&', x, y), ('|', x, y), ('!', x)
_FSIZE = {}       # id(formula) -> (formula, dimensione dell'albero)
FMAX = 200000
_FCNT = [0]


def F_size(f):
    if f is True or f is False:
        return 0
    if f[0] == 'a':
        return 1
    e = _FSIZE.get(id(f))
    if e is not None and e[0] is f:
        return e[1]
    n = 1 + sum(F_size(x) for x in f[1:])
    _FSIZE[id(f)] = (f, n)
    return n


def _mk(op, a, b):
    n = F_size(a) + F_size(b) + 1
    if n > FMAX:
        # formula troppo grande: si sostituisce con una condizione indipendente (si perde solo precisione)
        _FCNT[0] += 1
        return ('a', 'complessa#%d' % _FCNT[0])
    r = (op, a, b)
    if len(_FSIZE) > 500000:
        _FSIZE.clear()
    _FSIZE[id(r)] = (r, n)
    return r


def F_and(a, b):
    if a is False or b is False:
        return False
    if a is True:
        return b
    if b is True:
        return a
    if a is b or (a[0] == 'a' and b[0] == 'a' and a[1] == b[1]):
        return a
    if (a[0] == '!' and (a[1] is b or (b[0] == 'a' and a[1][0] == 'a' and a[1][1] == b[1]))) or \
            (b[0] == '!' and (b[1] is a or (a[0] == 'a' and b[1][0] == 'a' and b[1][1] == a[1]))):
        return False
    return _mk('&', a, b)


def F_or(a, b):
    if a is True or b is True:
        return True
    if a is False:
        return b
    if b is False:
        return a
    if a is b or (a[0] == 'a' and b[0] == 'a' and a[1] == b[1]):
        return a
    if (a[0] == '!' and (a[1] is b or (b[0] == 'a' and a[1][0] == 'a' and a[1][1] == b[1]))) or \
            (b[0] == '!' and (b[1] is a or (a[0] == 'a' and b[1][0] == 'a' and b[1][1] == a[1]))):
        return True
    return _mk('|', a, b)


def F_not(a):
    if a is True:
        return False
    if a is False:
        return True
    if a[0] == '!':
        return a[1]
    r = ('!', a)
    _FSIZE[id(r)] = (r, F_size(a) + 1)
    return r


def F_atoms(f, acc, seen=None):
    if seen is None:
        seen = set()
    if f is True or f is False or id(f) in seen:
        return acc
    seen.add(id(f))
    if f[0] == 'a':
        acc.add(f[1])
        return acc
    for x in f[1:]:
        F_atoms(x, acc, seen)
    return acc


def F_ev(f, asg):
    if f is True or f is False:
        return f
    t = f[0]
    if t == 'a':
        return asg[f[1]]
    if t == '!':
        return not F_ev(f[1], asg)
    if t == '&':
        return F_ev(f[1], asg) and F_ev(f[2], asg)
    return F_ev(f[1], asg) or F_ev(f[2], asg)


_SAT = {}


SAT_WORK = [0]         # (non piu' usato: la verifica e' lineare)
_PAT = {}


def _patterns(n):
    """vettori di bit per la tabella di verita' completa di n variabili"""
    if n in _PAT:
        return _PAT[n]
    N = 1 << n
    pats = []
    for i in range(n):
        blk = 1 << i
        unit = ((1 << blk) - 1) << blk          # blk zeri poi blk uni
        rep = unit
        width = 2 * blk
        while width < N:
            rep |= rep << width
            width *= 2
        pats.append(rep & ((1 << N) - 1))
    _PAT[n] = pats
    return pats


def _bitev(f, vec, full, memo):
    if f is True:
        return full
    if f is False:
        return 0
    k = id(f)
    r = memo.get(k)
    if r is not None:
        return r
    t = f[0]
    if t == 'a':
        r = vec[f[1]]
    elif t == '!':
        r = ~_bitev(f[1], vec, full, memo) & full
    elif t == '&':
        r = _bitev(f[1], vec, full, memo)
        if r:
            r &= _bitev(f[2], vec, full, memo)
    else:
        r = _bitev(f[1], vec, full, memo)
        if r != full:
            r |= _bitev(f[2], vec, full, memo)
    memo[k] = r
    return r


def _sat_bits(f, budget, depth=0):
    """esatta: tabella di verita' sui bit fino a 16 variabili; oltre, cofattori di Shannon (max 10 livelli)"""
    if f is True:
        return True
    if f is False:
        return False
    at = sorted(F_atoms(f, set()))
    n = len(at)
    if n <= 16:
        full = (1 << (1 << n)) - 1
        return _bitev(f, dict(zip(at, _patterns(n))), full, {}) != 0
    if depth >= 10:
        # campionamento casuale: se trova una soluzione e' certa, altrimenti non si sa
        import random
        rnd = random.Random(12345)
        N = 4096
        full = (1 << N) - 1
        return True if _bitev(f, {a: rnd.getrandbits(N) for a in at}, full, {}) else None
    # variabile piu' frequente: i cofattori si semplificano di piu'
    a = _first_atom(f)
    unknown = False
    for val in (True, False):
        try:
            g_ = F_subst(f, a, val, {}, budget)
        except _SatBudget:
            return None
        r = _sat_bits(g_, budget, depth + 1)
        if r:
            return True
        if r is None:
            unknown = True
    return None if unknown else False


def F_sat_quick(f):
    """verifica economica: esatta se ci sono al massimo 16 variabili, altrimenti 'possibile'"""
    if f is True:
        return True
    if f is False:
        return False
    e = _SAT.get(id(f))
    if e is not None and e[0] is f:
        return e[1]
    at = F_atoms(f, set())
    if len(at) > 16:
        return True
    at = sorted(at)
    n = len(at)
    r = _bitev(f, dict(zip(at, _patterns(n))), (1 << (1 << n)) - 1, {}) != 0
    _SAT[id(f)] = (f, r)
    return r


def F_sat(f, limit=60000):
    """soddisfacibilita': tabella di verita' completa in parallelo sui bit (esatta fino a 16 variabili),
    oltre campionamento casuale e, se non basta, espansione di Shannon con budget"""
    if f is True:
        return True
    if f is False:
        return False
    e = _SAT.get(id(f))
    if e is not None and e[0] is f:
        return e[1]
    r = _sat_bits(f, [limit * 20])
    if r is None:
        r = True
    if len(_SAT) > 200000:
        _SAT.clear()
    _SAT[id(f)] = (f, r)
    return r


class _SatBudget(Exception):
    pass


def F_subst(f, atom, val, memo, budget=None):
    if f is True or f is False:
        return f
    k = id(f)
    if k in memo:
        return memo[k][1]
    if budget is not None:
        budget[0] -= 1
        if budget[0] < 0:
            raise _SatBudget()
    t = f[0]
    if t == 'a':
        r = val if f[1] == atom else f
    elif t == '!':
        r = F_not(F_subst(f[1], atom, val, memo, budget))
    elif t == '&':
        a = F_subst(f[1], atom, val, memo, budget)
        r = False if a is False else F_and(a, F_subst(f[2], atom, val, memo, budget))
    else:
        a = F_subst(f[1], atom, val, memo, budget)
        r = True if a is True else F_or(a, F_subst(f[2], atom, val, memo, budget))
    memo[k] = (f, r)
    return r


def _first_atom(f):
    while True:
        if f is True or f is False:
            return None
        if f[0] == 'a':
            return f[1]
        f = f[1]


def _sat_split(f, budget):
    """soddisfacibilita' per espansione di Shannon con semplificazione; None se il budget si esaurisce"""
    if f is True:
        return True
    if f is False:
        return False
    budget[0] -= 1
    if budget[0] < 0:
        return None
    a = _first_atom(f)
    unknown = False
    for val in (True, False):
        try:
            g_ = F_subst(f, a, val, {}, budget)
        except _SatBudget:
            return None
        r = _sat_split(g_, budget)
        if r:
            return True
        if r is None:
            unknown = True
    return None if unknown else False


# ---- alternative di valore
MAXALT = 24


def _vkey(v):
    if isinstance(v, float):
        return ('float', round(v, 9))
    return (type(v).__name__, v)


def A_norm(alts):
    out, order = {}, []
    for c, v in alts:
        if c is False or not F_sat_quick(c):
            continue
        k = _vkey(v)
        if k in out:
            out[k] = (F_or(out[k][0], c), v)
        else:
            out[k] = (c, v)
            order.append(k)
    res = [out[k] for k in order]
    if len(res) > MAXALT:
        return [(True, Rt('troppe alternative'))]
    return res


def A_formula(alts, label='?'):
    """valore booleano -> formula"""
    f = False
    for c, v in alts:
        if isinstance(v, Rt):
            lit = ('a', v.label)
        elif isinstance(v, str):
            lit = ('a', 'str:' + v)
        else:
            lit = bool(v)
        f = F_or(f, F_and(c, lit))
    return f


def A_from_formula(f):
    if f is True or f is False:
        return [(True, f)]
    return [(f, True), (F_not(f), False)]


def _num(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return v
    s_ = str(v).strip()
    try:
        return int(s_)
    except ValueError:
        return float(s_)


def _str(v):
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return 'TRUE' if v else 'FALSE'
    return str(v)


def _int_div(a, b):
    if isinstance(a, int) and isinstance(b, int):
        q = abs(a) // abs(b)
        return q if (a >= 0) == (b >= 0) else -q
    return a / b


def _mid(s_, l_, p_):
    s_, l_, p_ = _str(s_), int(_num(l_)), int(_num(p_))
    if p_ < 1 or l_ <= 0:
        return ''
    return s_[p_ - 1:p_ - 1 + l_]


def _right(s_, l_):
    l_ = int(_num(l_))
    return _str(s_)[-l_:] if l_ > 0 else ''


def _conv(name, v):
    m = re.search(r'_TO_(\w+)$', name)
    dst = m.group(1) if m else ''
    if dst in ('STRING', 'WSTRING', 'CHAR', 'WCHAR'):
        return _str(v)
    if dst in ('REAL', 'LREAL'):
        return float(_num(v))
    if dst and dst != 'BOOL':
        n = _num(v)
        return int(n) if not isinstance(n, float) else int(n)
    if dst == 'BOOL':
        return bool(_num(v))
    return v


STR_FUNCS = {
    'LEN': lambda p: len(_str(p['IN'])),
    'FIND': lambda p: _str(p['IN1']).find(_str(p['IN2'])) + 1,
    'MID': lambda p: _mid(p['IN'], p['L'], p['P']),
    'LEFT': lambda p: _str(p['IN'])[:max(0, int(_num(p['L'])))],
    'RIGHT': lambda p: _right(p['IN'], p['L']),
    'DELETE': lambda p: _str(p['IN'])[:int(_num(p['P'])) - 1] + _str(p['IN'])[int(_num(p['P'])) - 1 + int(_num(p['L'])):],
    'INSERT': lambda p: _str(p['IN1'])[:int(_num(p['P']))] + _str(p['IN2']) + _str(p['IN1'])[int(_num(p['P'])):],
    'REPLACE': lambda p: (_str(p['IN1'])[:int(_num(p['P'])) - 1] + _str(p['IN2'])
                          + _str(p['IN1'])[int(_num(p['P'])) - 1 + int(_num(p['L'])):]),
    'STRG_VAL': lambda p: _num(p['IN']),
    'VAL_STRG': lambda p: _str(p['IN']),
    'S_CONV': lambda p: p['IN'],
    'CONVERT': lambda p: p['IN'],
    'MOVE': lambda p: p['IN'],
    'NEG': lambda p: -_num(p['IN']),
    'ABS': lambda p: abs(_num(p['IN'])),
    'TRUNC': lambda p: int(_num(p['IN'])),
    'ROUND': lambda p: int(round(_num(p['IN']))),
    'MOD': lambda p: _num(p['IN1']) % _num(p['IN2']),
    'SUB': lambda p: _num(p['IN1']) - _num(p['IN2']),
    'DIV': lambda p: _int_div(_num(p['IN1']), _num(p['IN2'])),
    'SEL': lambda p: p['IN1'] if _num(p['G']) else p['IN0'],
    'LIMIT': lambda p: min(max(_num(p['IN']), _num(p['MN'])), _num(p['MX'])),
}
NARY = {'ADD': lambda a, b: _num(a) + _num(b), 'MUL': lambda a, b: _num(a) * _num(b),
        'CONCAT': lambda a, b: _str(a) + _str(b),
        'CONCAT_STRING': lambda a, b: _str(a) + _str(b), 'CONCAT_WSTRING': lambda a, b: _str(a) + _str(b),
        'MIN': lambda a, b: min(_num(a), _num(b)), 'MAX': lambda a, b: max(_num(a), _num(b))}
CMP = {'EQ': lambda a, b: a == b, 'NE': lambda a, b: a != b, 'GT': lambda a, b: a > b,
       'LT': lambda a, b: a < b, 'GE': lambda a, b: a >= b, 'LE': lambda a, b: a <= b}
BUILTIN = set(STR_FUNCS) | set(NARY) | {'GETSYMBOLNAME'}


def _cmp_vals(op, a, b):
    if isinstance(a, str) and isinstance(b, str):
        return CMP[op](a, b)
    if isinstance(a, str) or isinstance(b, str):
        try:
            return CMP[op](_num(a), _num(b))
        except ValueError:
            return CMP[op](_str(a), _str(b))
    return CMP[op](_num(a), _num(b))


def parse_literal(t):
    """costante come scritta in KOP/SCL: 'OFF', WSTRING#' (', 16#305, TRUE, 2001, T#5s"""
    t = (t if t is not None else '').strip()
    m = re.fullmatch(r"(?:W?STRING#|W?CHAR#)?'(.*)'", t, re.S)
    if m:
        return m.group(1).replace("''", "'").replace('$$', '$')
    if t.upper() in ('TRUE', 'BOOL#TRUE'):
        return True
    if t.upper() in ('FALSE', 'BOOL#FALSE'):
        return False
    v = scl_const(t)
    return v if v is not None else Rt('const ' + t)


def _norm_name(t):
    return (t or '').replace('"', '').replace('#', '').strip()


def _op_local(name):
    return dict(kind='local', text=name)


# ---- compilazione KOP
_BOOL_GATES = {'Contact', 'NContact', 'PContact', 'O', 'Not', 'Eq', 'Ne', 'Gt', 'Lt', 'Ge', 'Le',
               'InRange', 'OutRange', 'Coil', 'SCoil', 'RCoil', 'Sr', 'Rs', 'PBox', 'NBox', 'PCoil', 'NCoil'}
_CMP_GATE = {'Eq': 'EQ', 'Ne': 'NE', 'Gt': 'GT', 'Lt': 'LT', 'Ge': 'GE', 'Le': 'LE'}
_ARITH_GATE = {'Add': 'ADD', 'Sub': 'SUB', 'Mul': 'MUL', 'Div': 'DIV', 'Mod': 'MOD', 'Neg': 'NEG', 'Abs': 'ABS',
               'Move': 'MOVE', 'S_Move': 'MOVE', 'Convert': 'CONVERT', 'Min': 'MIN', 'Max': 'MAX'}


KOP_CONST_PINS = {}   # (blocco, rete, uid, ingresso) -> valore costante della logica collegata


def _static_bool(f):
    """valore di una formula KOP che dipende solo da costanti (None se dipende da variabili)"""
    t = f[0]
    if t == 'c':
        return f[1] if isinstance(f[1], bool) else None
    if t == 'lit':
        o = f[1]
        if isinstance(o, tuple) and o and o[0] in ('c', 'lit', 'not', 'and', 'or'):
            return _static_bool(o)
        if isinstance(o, tuple) and o[0] == 'op' and isinstance(o[1], dict) and o[1].get('kind') == 'const':
            v = parse_literal(str(o[1].get('lit', o[1].get('value', o[1].get('text')))))
            return v if isinstance(v, bool) else None
        return None
    if t == 'not':
        v = _static_bool(f[1])
        return None if v is None else not v
    if t in ('and', 'or'):
        vs = [_static_bool(x) for x in f[1:]]
        if t == 'and':
            return False if False in vs else (True if all(v is True for v in vs) else None)
        return True if True in vs else (False if all(v is False for v in vs) else None)
    return None


def kop_compile(owner, pos, parts, wires, g):
    """istruzioni di una rete KOP/FUP (FlgNet) -> BLOCK_STMTS[owner]"""
    if owner is None or parts is None:
        return
    info = {}
    for i, p in enumerate(parts):
        if p.get('UId') is None:
            continue
        uid = int(p.get('UId'))
        tag = p.tag
        name, gate = None, p.get('Gate')
        if tag in ('CRef', 'LRef', 'Call'):
            cb = p.find('CodeBlock')
            rid = cb.get('RefId') if cb is not None else p.get('RefId')
            ent = g.get(int(rid)) if rid else None
            name = ent['name'] if ent else None
            gate = 'Call'
        neg = {n.get('PinName') or n.get('Name') for n in p if n.tag == 'Negated'}
        inst = p.find('Instance')
        ient = g.get(int(inst.get('RefId'))) if inst is not None and inst.get('RefId') else None
        iname = None
        if ient:
            iname = (ient['name'] if ient['kind'] != 'MultInstAccess'
                     else (ient['name'] if '[' in (ient['name'] or '') else (ient.get('path') or [ient['name']])[0]))
            if not iname and ient.get('path'):
                iname = '.'.join(ient['path'])       # istanza di istruzione in statica (TON_CtrlFeBk)
        info[uid] = dict(tag=tag, gate=gate, name=name, el=p, order=i, neg=neg, inst=iname)
        for ch in p:
            if ch.get('UId') is not None and ch.tag in ('Instance',):
                pass
    inputs, outs = {}, []
    for w in (wires if wires is not None else []):
        ch = [c for c in w]
        if not ch:
            continue
        src = ch[0]
        if src.tag == 'Powerrail':
            s_ = ('pwr',)
        elif src.tag in ('OCon', 'IdentCon') and src.get('UId'):
            s_ = ('oref', int(src.get('UId')))
        elif src.tag in ('PCon', 'NameCon') and src.get('UId'):
            s_ = ('pin', int(src.get('UId')), src.get('PinName') or src.get('Name'))
        else:
            continue
        for k in ch[1:]:
            if k.tag in ('PCon', 'NameCon') and k.get('UId'):
                inputs[(int(k.get('UId')), k.get('PinName') or k.get('Name'))] = s_
            elif k.tag in ('OCon', 'IdentCon') and k.get('UId') and s_[0] == 'pin':
                outs.append((s_, int(k.get('UId'))))

    def od(uid):
        it = info.get(uid)
        if it is None or it['tag'] != 'ORef':
            return dict(kind='none', text='(non collegato)')
        rid = it['el'].get('RefId')
        e = g.get(int(rid)) if rid else None
        o = operand_text(e)
        if o['kind'] == 'const' and o.get('value') is not None:
            o = dict(o, lit=o['value'])
        if o['kind'] == 'local' and e is not None and e.get('aol'):
            BLOCK_IDENT.setdefault(owner, {})[o['text']] = (e.get('aol'), e.get('sect'))
        return o

    memo = {}

    def power(uid, pin):
        r_ = _power(uid, pin)
        it_ = info.get(uid)
        if it_ is not None and pin in it_['neg'] and it_['gate'] != 'Contact':
            return ('not', r_)
        return r_

    def _power(uid, pin):
        s_ = inputs.get((uid, pin))
        if s_ is None:
            return ('c', True)
        if s_[0] == 'pwr':
            return ('c', True)
        if s_[0] == 'oref':
            return ('lit', ('op', od(s_[1])))
        return ('lit', out(s_[1], s_[2]))

    def val(uid, pin):
        s_ = inputs.get((uid, pin))
        if s_ is None:
            return ('none',)
        if s_[0] == 'pwr':
            return ('c', True)
        if s_[0] == 'oref':
            return ('op', od(s_[1]))
        return out(s_[1], s_[2])

    def pins_of(uid):
        return sorted({p for (u, p) in inputs if u == uid and p not in ('en', 'pre')})

    def out(uid, pin):
        k = (uid, pin)
        if k in memo:
            return memo[k]
        memo[k] = ('atom', 'ciclo%d_%d' % (pos, uid))
        it = info.get(uid)
        r = ('atom', 'kop%d_%d_%s' % (pos, uid, pin))
        if it is None:
            memo[k] = r
            return r
        gt = it['gate']
        if pin == 'eno' and gt == 'AssignmentAttempt':
            # ?= riesce solo se IN e' un riferimento vero; con NULL (costante indirizzo "Address_0") fallisce
            # e il blocco usa la propria struttura (PosEV: MOVE REF(#HMI) -> LHMI)
            iv = val(uid, 'IN')
            o_ = iv[1] if iv[0] == 'op' else None
            if o_ is not None and (o_.get('kind') == 'Address' or str(o_.get('text')).upper() in ('NULL', '"ADDRESS_0')):
                r = ('c', False)
            elif o_ is not None and (o_.get('kind') in GLOBAL_KINDS or o_.get('kind') == 'local'):
                r = power(uid, 'en')
            else:
                r = ('and', power(uid, 'en'), ('atom', 'aa%d_%d' % (pos, uid)))
        elif pin == 'eno' and gt == 'Call' and it['name'] and not os.environ.get('ZENOEN') and \
                it['name'].upper() not in BUILTIN and it['name'].upper() not in ('MOVE', 'CONVERT'):
            # ENO di un blocco utente: lo decide il blocco (es. RifSym: ENO = ingresso Sym), non e' uguale a EN
            r = ('and', power(uid, 'en'), ('atom', 'eno%d_%d' % (pos, uid)))
        elif pin == 'eno':
            r = power(uid, 'en')
        elif gt in ('Contact',):
            lit = ('lit', val(uid, 'operand'))
            if 'operand' in it['neg']:
                lit = ('not', lit)
            r = ('and', power(uid, 'in'), lit)
        elif gt in ('PContact', 'NContact', 'PBox', 'NBox'):
            r = ('and', power(uid, 'in'), ('atom', 'fronte%d_%d' % (pos, uid)))
        elif gt == 'O':
            ins = [p for p in pins_of(uid) if p.startswith('in')]
            r = ('c', False)
            for p in ins:
                r = ('or', r, power(uid, p))
        elif gt == 'Not':
            r = ('not', power(uid, 'in'))
        elif gt in _CMP_GATE:
            r = ('and', power(uid, 'pre'), ('cmp', _CMP_GATE[gt], val(uid, 'in1'), val(uid, 'in2')))
        elif gt in ('Coil', 'SCoil', 'RCoil', 'PCoil', 'NCoil'):
            r = power(uid, 'in')
        elif gt in ('Sr', 'Rs'):
            r = ('lit', val(uid, 'operand'))
        elif gt == 'AssignmentAttempt' and pin in ('OUT', 'out'):
            r = ('ref', val(uid, 'IN'))
        elif gt in _ARITH_GATE:
            fn = _ARITH_GATE[gt]
            if fn in NARY:
                r = ('fn', fn, tuple(('in%d' % i, val(uid, p)) for i, p in enumerate(
                    sorted([p for p in pins_of(uid) if re.fullmatch(r'in\d+', p)], key=lambda x: int(x[2:])), 1)))
            elif fn in ('MOVE', 'CONVERT', 'NEG', 'ABS'):
                r = ('fn', fn, (('IN', val(uid, 'in')),))
            else:
                r = ('fn', fn, (('IN1', val(uid, 'in1')), ('IN2', val(uid, 'in2'))))
        elif gt == 'Call' and it['name']:
            nm = it['name']
            up = nm.upper()
            pins = tuple((p, val(uid, p)) for p in pins_of(uid))
            if up in ('GETINSTANCENAME', 'GETINSTANCEPATH'):
                r = ('instname', up)
            elif up == 'GETSYMBOLNAME':
                vs = inputs.get((uid, 'variable'))
                r = ('sym', od(vs[1]) if vs and vs[0] == 'oref' else dict(kind='none', text=''), val(uid, 'size'))
            elif up in BUILTIN or re.fullmatch(r'[A-Z]+_TO_[A-Z]+', up):
                r = ('fn', up, tuple((p.upper(), a) for p, a in pins))
            elif up == 'TON' and pin == 'Q' and not os.environ.get('ZNOTON'):
                # ritardo all'eccitazione: Q puo' essere TRUE solo se IN e' TRUE (CtrlK: TON_CtrlFeBk con SsPresK)
                r = ('and', power(uid, 'IN'), ('atom', 'kop%d_%d_%s' % (pos, uid, pin)))
            elif up in ('TON', 'TOF', 'TP', 'CTU', 'CTD', 'CTUD', 'R_TRIG', 'F_TRIG'):
                r = ('atom', 'kop%d_%d_%s' % (pos, uid, pin))
            else:
                r = ('callout', nm, it['inst'], pins, pin)
        memo[k] = r
        return r

    stmts = BLOCK_STMTS.setdefault(owner, [])
    by_src = {}
    for s_, ou in outs:
        by_src.setdefault(s_[1], []).append((s_[2], ou))
    for uid, it in sorted(info.items(), key=lambda x: x[1]['order']):
        gt = it['gate']
        key = (pos, it['order'])
        if it['tag'] == 'ORef':
            continue
        if gt in ('Coil', 'SCoil', 'RCoil'):
            s_ = inputs.get((uid, 'operand'))
            if s_ and s_[0] == 'oref':
                tgt = od(s_[1])
                pw = power(uid, 'in')
                if gt == 'Coil':
                    stmts.append(dict(key=key, target=tgt, expr=pw, guard=('c', True)))
                else:
                    stmts.append(dict(key=key, target=tgt, expr=('c', gt == 'SCoil'), guard=pw))
            continue
        if gt in ('Sr', 'Rs') and not os.environ.get('ZNOSR'):
            # bistabili: SR = reset prioritario (prima set, poi reset), RS = set prioritario (prima reset, poi set)
            s_ = inputs.get((uid, 'operand'))
            if s_ and s_[0] == 'oref':
                tgt = od(s_[1])
                ps = next((p for p in ('s', 's1') if (uid, p) in inputs), None)
                pr = next((p for p in ('r', 'r1') if (uid, p) in inputs), None)
                st_s = dict(target=tgt, expr=('c', True), guard=power(uid, ps)) if ps else None
                st_r = dict(target=tgt, expr=('c', False), guard=power(uid, pr)) if pr else None
                seq = [st_s, st_r] if gt == 'Sr' else [st_r, st_s]
                for j_, st_ in enumerate(x for x in seq if x):
                    stmts.append(dict(st_, key=(pos, it['order'] + 0.1 * j_)))
            continue
        if gt in ('Inc', 'Dec'):
            s_ = inputs.get((uid, 'operand'))
            if s_ and s_[0] == 'oref':
                tgt = od(s_[1])
                stmts.append(dict(key=key, target=tgt, guard=power(uid, 'en'),
                                  expr=('fn', 'ADD' if gt == 'Inc' else 'SUB',
                                        (('IN1', ('op', tgt)), ('IN2', ('c', 1))) if gt == 'Dec' else
                                        (('in1', ('op', tgt)), ('in2', ('c', 1))))))
            continue
        if gt == 'Call' and it['name'] == 'Program_Alarm':
            ALARM_SITES[(pos, it['inst'])] = dict(key=key, sig=val(uid, 'SIG'), owner=owner)
        if gt == 'Call' and it['name'] and not os.environ.get('ZNOCONSTPIN'):
            # ingresso collegato a una logica sempre falsa (contatto su costante FALSE, allarme lasciato come
            # promemoria): l'ingresso vale FALSE come una costante
            for (u_, p_), s_ in list(inputs.items()):
                if u_ == uid and s_[0] in ('pin', 'pwr'):
                    try:
                        sv_ = _static_bool(power(uid, p_))
                    except RecursionError:
                        sv_ = None
                    if sv_ is False:
                        KOP_CONST_PINS[(owner, pos, uid, p_)] = False
        if gt == 'Call' and (it['name'] or '').upper() == 'TON' and it['inst'] and not os.environ.get('ZNOTON'):
            # uscita del temporizzatore letta altrove come variabile (TON_CtrlFeBk.Q): Q solo se IN
            stmts.append(dict(key=key, target=_op_local(it['inst'] + '.Q'), guard=('c', True),
                              expr=('and', power(uid, 'IN'), ('atom', 'ton%d_%d' % (pos, uid)))))
        for pin, ou in by_src.get(uid, []):
            if pin == 'eno':
                continue
            tgt = od(ou)
            if tgt['kind'] != 'local' and tgt['kind'] not in GLOBAL_KINDS:
                continue
            guard = power(uid, 'en') if gt not in _BOOL_GATES else ('c', True)
            stmts.append(dict(key=key, target=tgt, expr=out(uid, pin), guard=guard))


# ---- compilazione SCL
_SCL_BIN = {'OpPl': 'ADD', 'OpMi': 'SUB', 'OpMu': 'MUL', 'OpDi': 'DIV', 'OpMOD': 'MOD',
            'OpG': 'GT', 'OpL': 'LT', 'OpGE': 'GE', 'OpLE': 'LE', 'OpE': 'EQ', 'OpU': 'NE',
            'OpAND': 'and', 'OpOR': 'or', 'OpXOR': 'xor'}
_SCL_PAR1 = {'LEN': 'IN', 'S_CONV': 'IN', 'CONVERT': 'IN', 'STRG_VAL': 'IN', 'VAL_STRG': 'IN',
             'TRUNC': 'IN', 'ROUND': 'IN', 'ABS': 'IN', 'NEG': 'IN'}


def _scl_operand(e):
    """operando semplice (variabile o percorso senza indici) -> dict(kind, text); altrimenti None"""
    names, dots = [], 0
    for n in e.iter():
        if n.tag in ('BoxO', 'FctCa', 'OpDeref', 'OpRef', 'Const'):
            return None
        if n.tag == 'SymVa':
            names.append(n.get('ODN') or '')
    if not names:
        return None
    first = names[0]
    txt = '.'.join(_norm_name(x) for x in names)
    if first.startswith('#'):
        return dict(kind='local', text=txt)
    return dict(kind='global', text=txt)


def scl_ast(e):
    if e is None:
        return ('none',)
    si = e.get('SI') or ''
    if si == 'ExprRef' or any(c.tag == 'OpRef' for c in e):
        return ('refpath', e)
    kids = [c for c in e if c.tag not in ('BL', 'NL', 'BracO', 'BracC')]
    if si == 'ExprPrimC':
        c = e.find('Const')
        if c is not None:
            return ('c', parse_literal(c.get('TE')))
        return ('legacy', e)
    if si == 'ExprPrimE':
        sub = [c for c in kids if c.tag == 'Expression']
        return scl_ast(sub[0]) if len(sub) == 1 else ('legacy', e)
    if si in ('ExprPrimD', 'ExprDot'):
        f = e.find('FctCa') if si == 'ExprPrimD' else None
        if f is not None and [c for c in kids if c.tag == 'FctCa']:
            return scl_fct(f)
        o = _scl_operand(e)
        if o is not None:
            return ('op', o)
        sub = [c for c in kids if c.tag == 'Expression']
        if si == 'ExprPrimD' and len(sub) == 1:
            return scl_ast(sub[0])
        return ('legacy', e)
    if si == 'ExprUnaryN':
        sub = [c for c in kids if c.tag == 'Expression']
        return ('not', scl_ast(sub[0])) if sub else ('legacy', e)
    if si == 'ExprUnaryM':
        sub = [c for c in kids if c.tag == 'Expression']
        return ('fn', 'NEG', (('IN', scl_ast(sub[0])),)) if sub else ('legacy', e)
    ops = [c for c in kids if c.tag in _SCL_BIN]
    subs = [c for c in kids if c.tag == 'Expression']
    if ops and len(subs) == len(ops) + 1:
        acc = scl_ast(subs[0])
        for o_, x in zip(ops, subs[1:]):
            op = _SCL_BIN[o_.tag]
            b = scl_ast(x)
            if op in ('and', 'or'):
                acc = (op, acc, b)
            elif op == 'xor':
                acc = ('or', ('and', acc, ('not', b)), ('and', ('not', acc), b))
            elif op in CMP:
                acc = ('cmp', op, acc, b)
            elif op in NARY:
                acc = ('fn', op, (('in1', acc), ('in2', b)))
            else:
                acc = ('fn', op, (('IN1', acc), ('IN2', b)))
        return acc
    return ('legacy', e)


def scl_fct(f):
    sub = f.find('Sub')
    nm = _norm_name(sub.get('ODN') if sub is not None else '')
    up = nm.upper()
    params = []
    fold = f.find('Fold')
    for i, p in enumerate(fold.findall('Param') if fold is not None else []):
        sp = p.find('SymPa')
        ex = p.find('Expression')
        pn = (sp.get('FormalName') or sp.get('ODN') or '') if sp is not None else ''
        params.append((pn, ex, p.get('SI')))
    if up == 'GETSYMBOLNAME':
        d_ = {pn: ex for pn, ex, _ in params}
        v = d_.get('variable')
        o = _scl_operand(v) if v is not None else None
        return ('sym', o or dict(kind='none', text=''), scl_ast(d_.get('size')) if d_.get('size') is not None else ('c', 0))
    pins = []
    for i, (pn, ex, si) in enumerate(params):
        if si == 'ParaOut':
            continue
        if not pn:
            pn = _SCL_PAR1.get(up, 'IN') if len([x for x in params if x[2] != 'ParaOut']) == 1 else 'IN%d' % (i + 1)
        pins.append((pn.upper() if (up in BUILTIN or '_TO_' in up) else pn, scl_ast(ex)))
    if re.fullmatch(r'[A-Z]+_TO_[A-Z]+', up):
        return ('fn', up, tuple(pins))
    if up in BUILTIN:
        if up in NARY:
            pins = [('in%d' % (i + 1), a) for i, (_, a) in enumerate(pins)]
        return ('fn', up, tuple(pins))
    if up in ('GETINSTANCENAME', 'GETINSTANCEPATH'):
        return ('instname', up)
    if sub is not None and sub.get('SI') == 'Instruction':
        return ('rt', 'istruzione ' + up)
    return ('callout', nm, None, tuple(pins), 'Ret_Val')


def _child_blocks(node):
    """elementi Statements raggiungibili da node senza attraversare un altro Statement"""
    for c in node:
        if c.tag == 'Statements':
            yield c
        elif c.tag != 'Statement':
            for x in _child_blocks(c):
                yield x


def scl_compile(rs, owner, pos):
    if owner is None or rs is None:
        return
    stmts = BLOCK_STMTS.setdefault(owner, [])
    cnt = [0]

    def emit(tgt, expr, guard):
        cnt[0] += 1
        stmts.append(dict(key=(pos, cnt[0]), target=tgt, expr=expr, guard=guard))

    def block(container, guard):
        for st in container:
            if st.tag != 'Statement':
                continue
            si = st.get('SI') or ''
            if si in ('STAss', 'STPlAss', 'STMinAss'):
                exprs = [c for c in st if c.tag == 'Expression']
                if len(exprs) < 2:
                    continue
                tgt = _scl_operand(exprs[0])
                if tgt is None:
                    continue
                e = scl_ast(exprs[1])
                if si == 'STPlAss':
                    e = ('fn', 'ADD', (('in1', ('op', tgt)), ('in2', e)))
                elif si == 'STMinAss':
                    e = ('fn', 'SUB', (('IN1', ('op', tgt)), ('IN2', e)))
                emit(tgt, e, guard)
            elif si.startswith('IF'):
                fold = st.find('Fold')
                prev, cur = ('c', False), None
                # le condizioni di IF/ELSIF si valutano all'ingresso dell'IF: le istruzioni scritte nel corpo (es.
                # IF FirstScan THEN FirstScan := FALSE; ...) non devono cambiare il valore letto dalla condizione
                entry = (pos, cnt[0] + 0.5)
                for c in (fold if fold is not None else []):
                    if c.tag == 'Expression':
                        cur = ('at', entry, scl_ast(c))
                    elif c.tag == 'Statements':
                        if cur is not None:
                            g_ = ('and', guard, ('and', ('not', prev), cur))
                            prev = ('or', prev, cur)
                            cur = None
                        else:
                            g_ = ('and', guard, ('not', prev))
                        block(c, g_)
            elif si in ('STFOR', 'STWHI', 'STREP', 'STCAS'):
                for sb in _child_blocks(st):
                    cnt[0] += 1
                    block(sb, ('and', guard, ('atom', 'scl%d_%d' % (pos, cnt[0]))))
            elif si in ('STSub',):
                # chiamata (istanza o funzione): Program_Alarm per la posizione, uscite non seguite
                ca = st.find('.//InstCa')
                if ca is not None:
                    sub = ca.find('Sub')
                    nm_ = _norm_name(sub.get('ODN') if sub is not None else '')
                    sig = None
                    for p in ca.iter('Param'):
                        sp = p.find('SymPa')
                        if sp is not None and (sp.get('FormalName') or sp.get('ODN')) == 'SIG':
                            sig = scl_ast(p.find('Expression'))
                    cnt[0] += 1
                    SCL_CALL_SITES.setdefault((pos, nm_), dict(key=(pos, cnt[0]), sig=sig, owner=owner,
                                                               guard=guard))
            else:
                for sb in _child_blocks(st):
                    block(sb, guard)

    block(rs, ('c', True))


SCL_CALL_SITES = {}
FC_NAMES = set()
ASSIGNED_TAILS = set()    # percorsi (e loro code, es. PRI.NrIstanza) scritti da qualche parte nel progetto


def build_assigned_tails():
    ASSIGNED_TAILS.clear()
    targets = set(SCL_ASSIGNS_BY_TARGET)
    for v in BLOCK_STMTS.values():
        for s_ in v:
            targets.add(_norm_name(s_['target']['text']))
    for t in targets:
        parts = re.sub(r'\[[^\]]*\]', '', t).split('.')
        for i in range(1, len(parts) - 1):
            ASSIGNED_TAILS.add('.'.join(parts[i:]))


# ---- valutazione
class Frame(object):
    """esecuzione simbolica di un blocco in un contesto di chiamata"""

    def __init__(self, fb, args, parent, inst, chain=None, level=None):
        self.fb, self.args, self.parent, self.inst = fb, args or {}, parent, inst
        self.chain, self.level = chain, level
        self.memo = {}
        self.sub = {}
        self.tag = '%s@%s' % (inst or fb, id(self) % 9973)
        self.by_t = {}
        for s_ in BLOCK_STMTS.get(fb, []):
            self.by_t.setdefault(_norm_name(s_['target']['text']), []).append(s_)
        for v in self.by_t.values():
            v.sort(key=lambda s_: s_['key'])

    # valore della variabile `name` subito prima dell'istruzione con chiave idx
    def read(self, name, idx=INF, depth=0):
        name = _norm_name(name)
        k = (name, idx)
        if k in self.memo:
            return self.memo[k]
        BUDGET[0] -= 1
        if BUDGET[0] < 0:
            raise _Budget()
        # protezione dai cicli (statica che dipende dal proprio valore precedente)
        self.memo[k] = [(True, Rt('ciclo:' + self.tag + ':' + name, init=True))]
        if depth > 60:
            return self.memo[k]
        sts = self.by_t.get(name, [])
        if len(sts) > MAX_ASSIGN:
            self.memo[k] = [(True, Rt(self.tag + ':' + name))]
            return self.memo[k]
        before = [s_ for s_ in sts if s_['key'] < idx]
        acc = self._accumulator(name, sts, before, depth) if before and len(before) == len(sts) else None
        if acc is not None:
            self.memo[k] = acc
            return acc
        if not before and sts and idx != INF:
            # statica scritta piu' avanti nel blocco: valore del ciclo precedente, oppure (primo ciclo) il
            # valore iniziale. Serve per le inizializzazioni del tipo FirstScan := FALSE in fondo al blocco.
            prev = self.read(name, INF, depth + 1)
            p_ = ('a', self.tag + ':primo ciclo')
            ini_ = self.initial(name, depth)
            if ((os.environ.get('ZLATCH') or static_false(self.fb, name))
                    and all(isinstance(x, Rt) and x.init for _, x in ini_)
                    and name != 'FirstScan'
                    and self.type_default(name) is False
                    and (BLOCK_IDENT.get(self.fb, {}).get(name) or (None, None))[1] in ('S', 'D')):
                ini_ = [(True, False)]       # statica Bool non a ritenzione: all'avvio vale FALSE
            if name == 'FirstScan' and rule_field(self.fb, 'statiche_false_nomi') and all(isinstance(x, Rt) and x.init for _, x in ini_):
                ini_ = [(True, True)]        # flag di primo ciclo: all'avvio vale TRUE
            v = A_norm([(F_and(p_, c), x) for c, x in ini_]
                       + [(F_and(F_not(p_), c), x) for c, x in prev])
        else:
            v = self.initial(name, depth)
            dead_set = False
            if (static_false(self.fb, name) and all(isinstance(x, Rt) and x.init for _, x in v)
                    and self.type_default(name) is False and name.split('.')[0] not in self.args
                    and name != 'FirstScan'
                    and (BLOCK_IDENT.get(self.fb, {}).get(name) or (None, None))[1] in ('S', 'D')):
                v = [(True, False)]          # statica Bool non a ritenzione: all'avvio vale FALSE
            for s_ in before:
                g_ = self.cond(s_['guard'], s_['key'], depth + 1)
                if g_ is False:
                    if s_['expr'] == ('c', True):
                        dead_set = True          # SET di un bistabile la cui condizione non e' mai vera
                    continue
                nv = self.eval(s_['expr'], s_['key'], depth + 1)
                if g_ is True:
                    v = nv
                else:
                    v = A_norm([(F_and(g_, c), x) for c, x in nv] + [(F_and(F_not(g_), c), x) for c, x in v])
            # booleano con condizione molto complessa (stati, temporizzatori...): lo si rappresenta con una sola
            # condizione col nome della variabile, uguale in tutte le letture tra due scritture. Cosi' SIG e
            # IF sullo stesso bit restano confrontabili (es. AL_XChiusoOff -> 'Off').
            if (os.environ.get('ZNEVERSET') and before and len(before) == len(sts) and any(x is False for _, x in v)
                    and all(x is False or (isinstance(x, Rt) and x.init and not x.label.startswith('ciclo:'))
                            for _, x in v)):
                v = [(True, False)]              # bit mai messo a TRUE: resta FALSE (valore iniziale)
            if (before and len(before) == len(sts) and not os.environ.get('ZNOFIRSTSCAN')
                    and (BLOCK_IDENT.get(self.fb, {}).get(name) or (None, None))[1] in ('S', 'D')):
                # (CtrlK: SsPresV risulta in sezione 'D' pur stando tra le statiche)
                fs = self.first_scan_value(name, v)
                if fs is not None:
                    v = fs
            # autoritenuta (bobina con il proprio contatto, es. AL.KVOff := set OR (AL.KVOff AND NOT reset)):
            # se senza il contributo del ciclo precedente non puo' mai diventare TRUE, resta al valore iniziale FALSE
            if before and (os.environ.get('ZLATCH') or LATCH['on']) and any(x is True for _, x in v) \
                    and self.type_default(name) is False:
                cyc = 'ciclo:' + self.tag + ':' + name
                tc = False
                for c_, x_ in v:
                    if x_ is True:
                        tc = F_or(tc, c_)
                if os.environ.get('ZLATCHDBG') and name == os.environ['ZLATCHDBG']:
                    sys.stderr.write('LATCH %s atoms=%r\n' % (name, sorted(F_atoms(tc, set()))[:12]))
                if cyc in F_atoms(tc, set()):
                    tc0 = F_subst(tc, cyc, False, {})
                    if tc0 is False or not F_sat(tc0, 4000):
                        v = [(True, False)]
            if (dead_set and before and len(before) == len(sts) and not os.environ.get('ZNODEADSET')
                    and not DEADSET['off']
                    and not any(x is True for _, x in v)
                    and all(x is False or (isinstance(x, Rt) and x.init and x.label.endswith(':' + name))
                            for _, x in v)
                    and (BLOCK_IDENT.get(self.fb, {}).get(name) or (None, None))[1] == 'S'
                    and self.type_default(name) is False
                    and not (self.inst and SCL_ASSIGNS_BY_TARGET.get('%s.%s' % (self.inst, name)))):
                # bistabile il cui SET non puo' mai scattare (es. Segnale collegato a un contatto FALSE, allarme
                # lasciato come promemoria): la statica resta al valore iniziale FALSE
                v = [(True, False)]
                DEADSET['hit'] = True
                if os.environ.get('ZDEADDBG'):
                    sys.stderr.write('DEADSET %s %s %s\n' % (self.fb, self.tag, name))
            elif (before and len(before) == len(sts) and os.environ.get('ZSTATICFALSE')
                    and any(x is False for _, x in v)
                    and all(x is False or (isinstance(x, Rt) and x.init and x.label.endswith(':' + name))
                            for _, x in v)
                    and (BLOCK_IDENT.get(self.fb, {}).get(name) or (None, None))[1] == 'S'
                    and self.type_default(name) is False):
                # statica Bool che nessuna scrittura puo' mettere a TRUE (es. CtrlK SsPresV con V non collegato):
                # in ogni ciclo resta al valore iniziale FALSE
                v = [(True, False)]
            elif (before and len(v) >= 2 and all(isinstance(x, bool) or isinstance(x, Rt) for _, x in v)
                    and any(x is True for _, x in v)):
                ft = F_or(next(c for c, x in v if x is True),
                          next((c for c, x in v if isinstance(x, Rt)), False))
                tc = next(c for c, x in v if x is True)
                if (not any(isinstance(x, Rt) and not x.init for _, x in v)) and not F_sat(tc, 4000):
                    # mai messa a TRUE (es. sensore assente da configurazione): resta al valore iniziale FALSE
                    v = [(True, False)]          # mai vero (es. sensore assente da configurazione)
                elif F_size(ft) > 60 or any(isinstance(x, Rt) for _, x in v):
                    at_ = ('a', '%s:%s@%s' % (self.tag, name, before[-1]['key']))
                    v = [(at_, True), (F_not(at_), False)]
        self.memo[k] = v
        return v

    def _accumulator(self, name, sts, before, depth):
        """Numero dell'allarme costruito sommando incrementi condizionati a una variabile Temp mai azzerata
        (RotK: PA_NrAl := PA_NrAl + k  se AL.<x>). Senza il valore di partenza l'interprete non saprebbe che numero
        e'; le Temp della S7-1500 partono dal valore di default (0) a ogni ciclo. Una variante per ogni condizione (quella dell'allarme che scatta):
        se due condizioni fossero vere insieme il numero sarebbe la somma, e il messaggio sbagliato."""
        if name in self.args or '.' in name:
            return None
        incs = []
        for s_ in sts:
            e = s_['expr']
            if e[0] != 'fn' or e[1] not in ('ADD', 'SUB') or len(e[2]) != 2:
                return None
            (p1, a1), (p2, a2) = e[2]
            if a1[0] != 'op' or a1[1].get('kind') != 'local' or _norm_name(a1[1].get('text')) != name:
                return None
            incs.append((s_, a2, -1 if e[1] == 'SUB' else 1))
        ini = self.initial(name, depth)
        if not all(isinstance(x, Rt) and x.init for _, x in ini):
            return None
        alts, none = [], True
        every = []
        for s_, a2, sg in incs:
            g_ = self.cond(s_['guard'], s_['key'], depth + 1)
            for _c, kv0 in self.eval(a2, s_['key'], depth + 1):
                if not isinstance(kv0, Rt):
                    every.append(sg * kv0)
            if g_ is False:
                continue
            none = F_and(none, F_not(g_))
            for c_, kv in self.eval(a2, s_['key'], depth + 1):
                cc = F_and(g_, c_)
                if cc is False:
                    continue
                alts.append((cc, Rt('incremento') if isinstance(kv, Rt) else sg * kv))
        if not alts:
            CURRENT['acc_dead'] = True      # nessuna condizione puo' incrementare il numero: allarme non generabile
            # valori possibili elencati comunque (testo descrittivo dell'allarme non generato)
            alts = [(('a', 'acc%s:%d' % (self.tag, i_)), v_) for i_, v_ in enumerate(every)] or [(True, 0)]
        return A_norm(alts)

    def first_scan_value(self, name, v):
        """Statica scritta solo al primo ciclo (es. CtrlK: SsPresV/SsPresK da GetSymbolName con FirstScan):
        nei cicli successivi nessuno la tocca e mantiene il valore preso al primo ciclo (regola di Oscar).
        Ritorna le alternative di regime, o None se la statica e' scritta anche dopo il primo ciclo."""
        own = self.tag + ':' + name
        fsat = [a for a in self._atoms_of(v) if a == self.tag + ':primo ciclo' or a.endswith(':FirstScan')]
        if not fsat:
            return None

        def sub(val):
            out = []
            for c, x in v:
                for a in fsat:
                    c = F_subst(c, a, val, {})
                if c is not False and F_sat(c, 4000):
                    out.append((c, x))
            return out
        later = sub(False)
        if not later or not all((isinstance(x, Rt) and x.init and x.label == own) or (x is False and bool(rule_field(self.fb, 'statiche_false_nomi'))) for _, x in later):
            return None            # scritta anche nei cicli normali
        first = [(c, x) for c, x in sub(True) if not (isinstance(x, Rt) and x.label == own)]
        if not first or any(isinstance(x, Rt) for _, x in first):
            return None
        return A_norm(first)

    @staticmethod
    def _atoms_of(v):
        acc = set()
        for c, _ in v:
            F_atoms(c, acc)
        return acc

    def instance_frame(self, text):
        """'DB_istanza.Multi[1].Sotto.var' -> (frame dell'istanza, 'var') usando le chiamate note"""
        parts = text.split('.')
        db = parts[0]
        c = INST_INDEX.get('by_db', {}).get(db)
        if not c:
            return None, None
        chain = [(c['callee'], c['args'], c['owner'], db)]
        cur = c['callee']
        k = 1
        while k < len(parts):
            m_ = INST_INDEX.get('multi', {}).get((cur, parts[k]))
            if not m_:
                break
            chain.append((m_['callee'], m_['args'], cur, parts[k]))
            cur = m_['callee']
            k += 1
        rest = '.'.join(parts[k:])
        if not rest:
            return None, None
        return frames_for_chain(chain), rest

    def global_value(self, text):
        fr_, rest_ = self.instance_frame(text)
        if fr_ is not None and fr_ is not self:
            v = fr_.read(rest_, INF)
            if any(not isinstance(x, Rt) for _, x in v):
                return v
        # variabile globale scritta dal codice di un blocco (es. nome HMI composto da RifSym nel chiamante)
        ws = global_writers().get(text)
        if ws and len(ws) == 1:
            blk = next(iter(ws))
            fr = GLOBAL_FRAMES.get(blk)
            if fr is None:
                fr = GLOBAL_FRAMES[blk] = Frame(blk, {}, None, None)
            if fr is not self:
                v = fr.read(text, INF)
                if any(not isinstance(x, Rt) for _, x in v):
                    return v
        root = text.split('.')[0]
        if root not in DB_DBNAMES and text.count('.') >= 2 and '.'.join(text.split('.')[:2]) in DB_DBNAMES:
            root = '.'.join(text.split('.')[:2])        # nome del DB con il punto (Carro01.DBM_Carro)
        if root in DB_DBNAMES and not is_runtime_db(root):
            v = db_value(text)
            if v is not None:
                if DBVAL['off'] and DBVAL_VARIABLE(root, v):
                    DBVAL.setdefault('roots', set()).add(text)
                    return [(True, Rt('g:' + text))]
                return [(True, v)]
            if not ws:
                # variabile di DB che nessun blocco scrive: resta al valore iniziale
                return [(True, Rt('g:' + text, init=True))]
        if text in COSTANTI and '.' not in text and '[' not in text:
            # costante utente (es. NumVasche) usata nel codice SCL: vale il suo valore, cosi' le condizioni
            # (IF NrVascaIni <= NumVasche) si decidono invece di lasciare aperti entrambi i rami
            return [(True, COSTANTI[text])]
        return [(True, Rt('g:' + text))]

    def initial(self, name, depth=0):
        root = name.split('.')[0]
        if (name.endswith('.Q') and self.by_t.get(name) and name not in self.args
                and not os.environ.get('ZNOTONINIT')):
            return [(True, False)]       # uscita Q di un temporizzatore (statica): all'avvio FALSE
        rest = name[len(root):]
        a = self.args.get(name)
        exact = a is not None
        if a is None:
            a = self.args.get(root)
        if a is not None:
            if isinstance(a, tuple) and a[0] == 'alts':
                return a[1] if exact else [(True, Rt(self.tag + ':' + name))]
            kd = a.get('kind')
            sfx = '' if exact else rest
            if kd == 'const':
                if a.get('constpin'):
                    CURRENT['constpin'] = True       # ingresso collegato a logica sempre FALSE (promemoria)
                v = parse_literal(str(a.get('lit', a.get('value'))))
                return [(True, v)] if not sfx else [(True, Rt(self.tag + ':' + name))]
            if kd == 'local' and self.parent is not None:
                # valore nel punto della chiamata (es. LNrIstanza riassegnata prima di ogni chiamata in Campo_ACC)
                ck = CALL_POS.get(id(self.args), INF) if not os.environ.get('ZNOCALLPOS') else INF
                return self.parent.read(a['text'] + sfx, ck, depth + 1)
            if kd in GLOBAL_KINDS:
                return self.global_value(_norm_name(a['text']) + sfx)
            if kd in ('AufDBBlock', 'DepDBBlock') and sfx:
                # DB passato come parametro (es. DBM_Carro := "Carro01.DBM_Carro"): valore iniziale del membro,
                # con la disposizione dell'accesso vista in questo blocco o in un blocco chiamato
                ent = BLOCK_IDENT.get(self.fb, {}).get(name)
                if not ent:
                    ent = next((v for b_, d_ in BLOCK_IDENT.items() for k_, v in d_.items() if k_ == name), None)
                v = db_value_at(_norm_name(a['text']), ent[0]) if ent else None
                if v is not None:
                    return [(True, v)]
                return self.global_value(_norm_name(a['text']) + sfx)
            if kd == 'none' and name in (rule_field(self.fb, 'default_ingressi') or {}):
                # ingresso non collegato: vale il valore iniziale dell'interfaccia del blocco (non sempre FALSE)
                return [(True, rule_field(self.fb, 'default_ingressi')[name])]
            if kd == 'logic':
                return [(True, Rt(self.tag + ':' + name))]
            if kd == 'none' and not os.environ.get('ZX3'):
                # ingresso non collegato: resta il valore iniziale dell'istanza (FALSE / 0 / '')
                dv = self.type_default(name)
                return [(True, dv if dv is not None else Unset(0))]
            return [(True, Rt(self.tag + ':' + name, init=True))]
        if rest and self.by_t.get(root):
            rv = self.read(root, INF, depth + 1)
            refs = [x for _, x in rv if isinstance(x, Ref)]
            if refs and len({(id(x.frame), x.op.get('text')) for x in refs}) == 1:
                ref = refs[0]
                o = ref.op
                if o['kind'] == 'local':
                    return ref.frame.read(_norm_name(o['text']) + rest, INF, depth + 1)
                if o['kind'] in GLOBAL_KINDS:
                    return self.global_value(_norm_name(o['text']) + rest)
        ov = self.overlay(name)
        if ov is not None:
            return ov
        if self.chain is not None and self.level is not None:
            v = scl_value(self.chain, self.level, name)
            if v is not None:
                return [(True, v)]
        if self.parent is not None and self.inst and not os.environ.get('ZNOPARENTSTAT'):
            # statica dell'istanza scritta dal chiamante (KOP: Ret_Val di SumRifSym -> UnitF_ChiApe.HMI.Stato.NomeXPos1)
            full = '%s.%s' % (self.inst, name)
            if self.parent.by_t.get(full):
                ck = CALL_POS.get(id(self.args), INF)
                v = self.parent.read(full, ck, depth + 1)
                if any(not isinstance(x, Rt) for _, x in v):
                    return v
        assigned_elsewhere = ((self.inst and SCL_ASSIGNS_BY_TARGET.get('%s.%s' % (self.inst, name)))
                              or ('.' in name and name in ASSIGNED_TAILS))
        if not assigned_elsewhere and not self.by_t.get(name) and '.' in name and root not in self.args:
            # membro di una statica che nessun codice scrive (es. PRI.CCtAll1): valore iniziale FALSE
            ent_ = BLOCK_IDENT.get(self.fb, {}).get(name)
            dv = self.type_default(name)
            if not os.environ.get('ZX2') and dv is not None and ent_ and ent_[1] not in ('I', 'U', 'O'):
                # (anche numerici: es. PRI.NrIstanza mai scritto -> 0, vale NrIstanza)
                return [(True, dv)]
        return [(True, Rt(self.tag + ':' + name, init=not assigned_elsewhere))]

    def type_default(self, name):
        ent = BLOCK_IDENT.get(self.fb, {}).get(name)
        if not ent:
            return None
        ty = (ent[0][-1][3] or '') if ent[0] else ''
        if ty.startswith('Bool'):
            return False
        if re.match(r'(U?S?D?L?Int|Byte|Word|DWord|LWord):', ty):
            return 0
        return None

    def overlay(self, name):
        """variabile AT sovrapposta a un parametro di ingresso (es. Conf.oXPos1Pr su Config: Word)"""
        if '.' not in name:
            return None
        ent = BLOCK_IDENT.get(self.fb, {}).get(name)
        if not ent:
            return None
        aol, sect = ent
        if sect not in ('I', None) or len(aol) != 2:
            return None
        (rn, rbo, rbs, rty), (mn, mbo, mbs, mty) = aol
        if not (rty or '').startswith('Struct') or mbs != 1 or name.split('.')[0] in self.args:
            return None
        cands = [a for a in self.args.values() if isinstance(a, dict) and a.get('kind') == 'const'
                 and (a.get('ctype') or '') in ({16: ('Word', 'Int', 'UInt'), 8: ('Byte', 'SInt', 'USInt'),
                                                  32: ('DWord', 'DInt', 'UDInt')}.get(rbs, ()))]
        cands = [a for a in cands if (a.get('ctype') or '') in ('Word', 'Byte', 'DWord')] or cands
        if len(cands) != 1:
            return None
        v = parse_literal(str(cands[0].get('value')))
        if isinstance(v, Rt):
            return None
        nbytes = rbs // 8
        byte, bit = mbo // 8, mbo % 8
        return [(True, bool((int(v) >> ((nbytes - 1 - byte) * 8 + bit)) & 1))]

    def inst_path(self):
        """nome completo dell'istanza (DB.istanza[.sotto-istanza]) come lo restituisce GetInstanceName"""
        if self.inst is None:
            return None
        if self.parent is None:
            return self.inst
        pp = self.parent.inst_path()
        return None if pp is None else '%s.%s' % (pp, self.inst)

    def sym_of(self, o, depth=0):
        if depth > 20 or o is None:
            return None
        if o['kind'] == 'SimpleAccess':
            return '"%s"' % _norm_name(o['text'])      # variabile PLC: il nome puo' contenere '.' (LV83.00)
        if o['kind'] in GLOBAL_KINDS:
            t = _norm_name(o['text'])
            root = t.split('.')[0]
            return '"%s"%s' % (root, t[len(root):])
        if o['kind'] == 'none':
            return ''
        if o['kind'] != 'local':
            return None
        name = _norm_name(o['text'])
        root = name.split('.')[0]
        a = self.args.get(root)
        if a is None:
            ent_ = BLOCK_IDENT.get(self.fb, {}).get(name) or BLOCK_IDENT.get(self.fb, {}).get(root)
            if ent_ and ent_[1] not in ('I', 'O', 'U') and not os.environ.get('ZNOLOCALSYM'):
                # variabile interna del blocco chiamante (statica/temp): non e' un I/O fisico, il nome non ha
                # riferimento allo schema (PosEV "virtuale" che segue un blocco MC: XPos = #ManipPosAva)
                return '#' + name
            return None
        if isinstance(a, tuple):
            return self.parent.sym_of(a[2], depth + 1) if len(a) > 2 and self.parent is not None else None
        if a['kind'] in ('none', 'logic'):
            return ''       # (logica: il riferimento allo schema non si ricava, avviso a parte)
        if a['kind'] in GLOBAL_KINDS or a['kind'] == 'local':
            sub = dict(a, text=a['text'] + name[len(root):])
            if a['kind'] in GLOBAL_KINDS:
                return self.sym_of(sub, depth + 1)
            return self.parent.sym_of(sub, depth + 1) if self.parent is not None else None
        return None

    def eval(self, ast, idx, depth=0):
        t = ast[0]
        if depth > 80:
            return [(True, Rt('profondita'))]
        if t == 'c':
            return [(True, ast[1])]
        if t == 'none':
            return [(True, Rt('non collegato', init=True))]
        if t == 'rt':
            return [(True, Rt(ast[1]))]
        if t == 'refpath':
            def lookup_(n):
                vs = self.read(n, idx, depth + 1) if n.split('.')[0] not in DB_DBNAMES else self.global_value(n)
                if len(vs) == 1 and not isinstance(vs[0][1], Rt):
                    return vs[0][1]
                return None
            pth = scl_ref_path(ast[1], lookup_)
            if not pth:
                return [(True, Rt('riferimento'))]
            kd_ = 'global' if pth.split('.')[0].split('[')[0] in DB_DBNAMES else 'local'
            return [(True, Ref(self, dict(kind=kd_, text=pth)))]
        if t == 'ref':
            if ast[1][0] == 'op':
                return [(True, Ref(self, ast[1][1]))]
            return [(True, Rt('riferimento'))]
        if t == 'instname':
            p_ = self.inst_path()
            return [(True, p_ if p_ is not None else Rt('nome istanza'))]
        if t == 'op':
            o = ast[1]
            if o['kind'] == 'const':
                return [(True, parse_literal(str(o.get('lit', o.get('value')))))]
            if o['kind'] == 'local':
                return self.read(o['text'], idx, depth + 1)
            if o['kind'] in GLOBAL_KINDS:
                return self.global_value(_norm_name(o['text']))
            return [(True, Rt('op ' + str(o.get('text'))))]
        if t in ('and', 'or', 'not', 'cmp', 'lit', 'atom'):
            return A_from_formula(self.cond(ast, idx, depth + 1))
        if t == 'sym':
            s_ = self.sym_of(ast[1])
            if s_ is None:
                root_ = _norm_name(ast[1].get('text')).split('.')[0]
                if self.args and root_ not in self.args and ast[1].get('kind') == 'local':
                    # chiamata nota ma ingresso collegato a logica (non a un tag): nessun riferimento
                    s_ = ''
                else:
                    return [(True, Rt('simbolo ' + str(ast[1].get('text'))))]
            res = []
            for c, n in self.eval(ast[2], idx, depth + 1):
                if isinstance(n, Rt):
                    res.append((c, s_))
                    continue
                n = int(_num(n))
                res.append((c, s_[:n] if n > 0 else (s_[n:] if n < 0 else s_)))
            return A_norm(res)
        if t == 'fn':
            return self.fn(ast[1], ast[2], idx, depth)
        if t == 'callout':
            return self.callout(ast, idx, depth)
        if t == 'legacy':
            def lookup(n):
                vs = self.read(n, idx, depth + 1) if n.split('.')[0] not in DB_DBNAMES else self.global_value(n)
                if len(vs) == 1 and not isinstance(vs[0][1], Rt):
                    return vs[0][1]
                return None
            v = scl_eval(ast[1], lookup)
            if v is None:
                # espressione non valutabile: simbolo proprio (a stesso testo, stesso simbolo); un simbolo unico per tutte
                # le espressioni fa risultare in contraddizione condizioni diverse (X e NOT Y)
                try:
                    lab_ = 'espressione:%x' % (hash(ET.tostring(ast[1])) & 0xffffffff)
                except Exception:
                    lab_ = 'espressione:%x' % id(ast[1])
                return [(True, Rt(lab_))]
            return [(True, v)]
        return [(True, Rt('?' + str(t)))]

    def fn(self, name, pins, idx, depth):
        vals = [(p, self.eval(a, idx, depth + 1)) for p, a in pins]
        if name in NARY:
            if not vals:
                return [(True, Rt(name))]
            acc = vals[0][1]
            for _, b in vals[1:]:
                acc = self._map2(acc, b, NARY[name])
            return acc
        f = STR_FUNCS.get(name)
        if f is None and re.fullmatch(r'[A-Z]+_TO_[A-Z]+', name):
            f = lambda p, nm=name: _conv(nm, p.get('IN', next(iter(p.values())) if p else None))
        if f is None:
            return [(True, Rt('fn ' + name))]
        combos = [(True, {})]
        for p, A in vals:
            new = []
            for c, d in combos:
                for c2, v in A:
                    cc = F_and(c, c2)
                    if cc is False:
                        continue
                    d2 = dict(d)
                    d2[p] = v
                    new.append((cc, d2))
            combos = new[:64]
        out = []
        for c, d in combos:
            rts = [v for v in d.values() if isinstance(v, Rt)]
            if rts:
                # valore non noto: si propaga (anche il contrassegno "mai assegnata")
                out.append((c, rts[0] if all(x.init for x in rts) or len(d) == 1 else Rt('fn ' + name)))
                continue
            try:
                r = f(d)
            except Exception:
                r = Rt('fn ' + name)
            out.append((c, r))
        return A_norm(out)

    def _map2(self, A, B, fn):
        out = []
        for ca, va in A:
            for cb, vb in B:
                c = F_and(ca, cb)
                if c is False:
                    continue
                if isinstance(va, Rt) or isinstance(vb, Rt):
                    out.append((c, va if isinstance(va, Rt) else vb))
                    continue
                try:
                    out.append((c, fn(va, vb)))
                except Exception:
                    out.append((c, Rt('op')))
        return A_norm(out)

    def callout(self, ast, idx, depth):
        _, callee, inst, pins, outpin = ast
        if callee not in BLOCK_STMTS:
            return [(True, Rt('chiamata ' + str(callee)))]
        key = (callee, inst, idx)
        fr = self.sub.get(key)
        if fr is None:
            args = {}
            for p, a in pins:
                args[p] = ('alts', self.eval(a, idx, depth + 1), a[1] if a[0] == 'op' else None)
            fr = Frame(callee, args, self, inst)
            self.sub[key] = fr
        tgt = callee if outpin == 'Ret_Val' and fr.by_t.get(callee) else outpin
        return fr.read(tgt, INF, depth + 1)

    def cond(self, ast, idx, depth=0):
        t = ast[0]
        if depth > 80:
            return ('a', 'profondita')
        if t == 'at':
            return self.cond(ast[2], ast[1], depth + 1)
        if t == 'c':
            return bool(ast[1]) if not isinstance(ast[1], Rt) else ('a', ast[1].label)
        if t == 'and':
            a = self.cond(ast[1], idx, depth + 1)
            if a is False:
                return False
            return F_and(a, self.cond(ast[2], idx, depth + 1))
        if t == 'or':
            a = self.cond(ast[1], idx, depth + 1)
            if a is True:
                return True
            return F_or(a, self.cond(ast[2], idx, depth + 1))
        if t == 'not':
            return F_not(self.cond(ast[1], idx, depth + 1))
        if t == 'atom':
            return ('a', self.tag + ':' + ast[1])
        if t == 'lit':
            return A_formula(self.eval(ast[1], idx, depth + 1))
        if t in ('rt', 'instname'):
            return A_formula(self.eval(ast, idx, depth + 1))
        if t == 'cmp':
            A = self.eval(ast[2], idx, depth + 1)
            B = self.eval(ast[3], idx, depth + 1)
            f = False
            for ca, va in A:
                for cb, vb in B:
                    c = F_and(ca, cb)
                    if c is False:
                        continue
                    if isinstance(va, Rt) or isinstance(vb, Rt):
                        lit = ('a', 'cmp:%s %s %s' % (va.label if isinstance(va, Rt) else va, ast[1],
                                                      vb.label if isinstance(vb, Rt) else vb))
                    else:
                        try:
                            lit = bool(_cmp_vals(ast[1], va, vb))
                        except Exception:
                            lit = ('a', 'cmp?')
                    f = F_or(f, F_and(c, lit))
            return f
        return A_formula(self.eval(ast, idx, depth + 1))


FRAME_CACHE = {}
NETWORKS = {}          # blocco -> posizioni delle sue reti (KOP/FUP e SCL): numero della rete = ordine
CALL_NET = {}          # id(argomenti di una chiamata) -> posizione della rete che la contiene
CALL_POS = {}          # id(argomenti di una chiamata KOP) -> chiave della rete: i parametri si leggono li'
GLOBAL_FRAMES = {}
INST_INDEX = {}
UNNAMED_USED = set()
_GW = {}


def global_writers():
    if not _GW.get('built'):
        _GW.clear()
        _GW['built'] = True
        for blk, sts in BLOCK_STMTS.items():
            for s_ in sts:
                if s_['target'].get('kind') in GLOBAL_KINDS:
                    _GW.setdefault(_norm_name(s_['target']['text']), set()).add(blk)
    return _GW


def frames_for_chain(chain):
    """Frame del blocco piu' interno della catena (fb, args, chiamante, istanza), con i genitori"""
    parent = None
    key = ()
    for lvl, el in enumerate(chain):
        fb, args, caller, inst = (tuple(el) + (None,))[:4]
        key = key + ((fb, id(args), inst),)
        fr = FRAME_CACHE.get(key)
        if fr is None:
            fr = Frame(fb, args, parent, inst, chain=chain[:lvl + 1], level=lvl)
            FRAME_CACHE[key] = fr
        parent = fr
    return parent


def interp_operand(op, chain, site):
    """valore di un operando SD_n con l'interprete: None se non determinabile staticamente"""
    if not chain or op is None:
        return None
    fr = frames_for_chain(chain)
    if fr is None or not fr.by_t and not BLOCK_STMTS.get(fr.fb):
        return None
    idx = site['key'] if site else INF
    if op['kind'] == 'const':
        return None
    if op['kind'] != 'local':
        return None
    BUDGET[0] = 20000
    try:
        alts = fr.read(op['text'], idx)
    except (RecursionError, _Budget):
        FRAME_CACHE.clear()          # memorie dei frame incomplete: si ricomincia
        GLOBAL_FRAMES.clear()
        return None
    known = [(c, v) for c, v in alts if not isinstance(v, Rt)]
    if not known:
        if alts and all(isinstance(v, Rt) and v.init for c, v in alts) \
                and 'string' in (CURRENT.get('sd_fmt') or '').lower():
            return [(True, '')]          # stringa mai scritta (es. simbolo di un ingresso non collegato)
        return None
    # valori mai assegnati (valore iniziale) esclusi; quelli di runtime restano come alternative non note
    if all(isinstance(v, str) for c, v in known):
        # stringa mai scritta su quel percorso: valore iniziale '' "debole", usato solo nelle combinazioni
        # dove nessun valore calcolato e' possibile (si conserva la correlazione tra i campi)
        alts = A_norm([(c, WeakStr('') if isinstance(v, Rt) and v.init else v) for c, v in alts])
    else:
        alts = [(c, v) for c, v in alts if not (isinstance(v, Rt) and v.init)]
    return alts


def interp_sig(chain, site):
    if not chain or not site or site.get('sig') is None:
        return True
    fr = frames_for_chain(chain)
    BUDGET[0] = 20000
    try:
        f = fr.cond(('lit', site['sig']) if site['sig'][0] not in ('and', 'or', 'not', 'cmp', 'lit', 'atom')
                    else site['sig'], site['key'])
    except (RecursionError, _Budget):
        FRAME_CACHE.clear()
        return True
    if (f is not False and f is not True and CURRENT.get('latch_check') and not os.environ.get('ZNOLATCHSIG')
            and 'ciclo:' in repr(f)):
        # condizione che dipende dal proprio valore nel ciclo precedente (autoritenuta, es. CtrlK AL.KVOff con K non
        # collegato): se il SET non puo' mai scattare resta FALSE. Si valuta a parte per non toccare i testi.
        LATCH['on'] = True
        FRAME_CACHE.clear()
        GLOBAL_FRAMES.clear()
        try:
            BUDGET[0] = 20000
            fr2 = frames_for_chain(chain)
            f3 = fr2.cond(('lit', site['sig']) if site['sig'][0] not in ('and', 'or', 'not', 'cmp', 'lit', 'atom')
                          else site['sig'], site['key'])
        except (RecursionError, _Budget):
            f3 = f
        finally:
            LATCH['on'] = False
            FRAME_CACHE.clear()
            GLOBAL_FRAMES.clear()
        if f3 is False:
            f = False
            CURRENT['latch_used'] = True
    if f is False and CURRENT.get('dbval_fallback') and not os.environ.get('ZNODBVALSIG'):
        LATCH['on'] = bool(CURRENT.get('latch_used'))
        # condizione falsa: si controlla che non dipenda solo dai valori iniziali dei DB (ricette, dati impostati
        # dall'operatore su HMI, es. DBJ.Testa7.C_NumPassate <= 0): in quel caso l'allarme resta
        DBVAL['off'] = True
        DBVAL['roots'] = set()
        FRAME_CACHE.clear()
        GLOBAL_FRAMES.clear()
        # la cache di scl_value conserva i valori letti dai DB nella prima valutazione: va isolata, altrimenti il
        # ricontrollo senza dati iniziali rilegge gli stessi valori (es. DM.Riscaldamento.Presente = FALSE)
        memo_old_ = CURRENT.get('memo')
        CURRENT['memo'] = {}
        try:
            BUDGET[0] = 20000
            fr2 = frames_for_chain(chain)
            f2 = fr2.cond(('lit', site['sig']) if site['sig'][0] not in ('and', 'or', 'not', 'cmp', 'lit', 'atom')
                          else site['sig'], site['key'])
        except (RecursionError, _Budget):
            f2 = False
        finally:
            if memo_old_ is None:
                CURRENT.pop('memo', None)
            else:
                CURRENT['memo'] = memo_old_
            DBVAL['off'] = False
            LATCH['on'] = False
            FRAME_CACHE.clear()
            GLOBAL_FRAMES.clear()
        if os.environ.get('ZDBVALDBG'):
            sys.stderr.write('DBVAL %s %s -> %r roots=%s\n' % (chain[-1][3:4], site.get('sig'), f2 is not False, sorted(DBVAL.get('roots', ()))))
        DBVAL['roots'] = set()
        if f2 is not False:
            CURRENT.setdefault('extra_warn', []).append(
                'condizione SIG falsa solo per i valori dei dati (DB): allarme mantenuto')
            return True
    if f is False:
        SIG_NEVER[0] = True       # SIG mai vero (es. CtrlK con V non collegato: SsPresV resta FALSE)
        return True
    return f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zap')
    ap.add_argument('-o', '--out')
    ap.add_argument('--segnaposto', choices=['doc', 'tag'], default='doc',
                    help="valori runtime nel testo: 'doc' = x.xx / ... (predefinito), 'tag' = nome variabile")
    ap.add_argument('--verificati', help="file JSON con gli avvisi gia' controllati (restano visibili come verificati)")
    ap.add_argument('--lingue', help="lingue da controllare, es. it-IT,en-US (predefinito: lingue attive del progetto)")
    a = ap.parse_args()
    global PLACEHOLDER_MODE, LANG_OVERRIDE
    PLACEHOLDER_MODE = a.segnaposto
    if a.lingue:
        inv = {v: k for k, v in LCID_NAMES.items()}
        LANG_OVERRIDE = [inv[x.strip()] for x in a.lingue.split(',') if x.strip() in inv]
    if a.verificati:
        load_verified(a.verificati)
    res = extract(a.zap)
    s = json.dumps(res, indent=1, ensure_ascii=False)
    if a.out:
        open(a.out, 'w', encoding='utf-8').write(s)
    else:
        print(s)


if __name__ == '__main__':
    main()
